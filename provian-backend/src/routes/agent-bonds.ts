/**
 * Commons institutions - Performance Bonds API Routes
 *
 * Mounted at /v1/bonds. Endpoints:
 * POST /post - Post a new performance bond
 * POST /renew - Renew an existing bond
 * POST /withdraw - Withdraw bond (blocked if claims pending)
 * GET /:agentId - Get bond details for an agent (public: Base facts; the bonded agent: the full record;
 *   a person signed in with their wallet: Base facts, and in full each claim their linked agent is party to)
 * POST /claim/file - File a claim against an agent's bond
 * POST /claim/:claimId/resolution - Observe the on-chain Court settlement
 * GET /claim/:claimId - Get claim status (public: Base facts; its parties, the people linked to
 *   them, and its panel: the full record)
 * GET /requirements/:autonomyLevel - Get bond requirements for a level
 * GET /status/:agentId - Check bond status
 *
 * History: previously mounted at /v1/insurance with a /bond/ sub-prefix
 * on the lookup/post/renew/withdraw routes. The institution name was
 * Insurance, withdrawn 2026-03-14 for regulatory reasons; the contract
 * is now ProvianBondPool and the institution is Performance Bonds.
 * URL renamed to match. Hard cutover with no deprecation stub: any
 * client still hitting /v1/insurance/* gets a 404 (Express default)
 * and updates.
 */

import { Router, Request, Response, NextFunction } from 'express';
import { createAgentAuthMiddleware } from './middleware/agent-auth';
import { verifyWalletAuthToken } from './middleware/wallet-auth';
import type { AgentBankDeps } from '../core/agent-bank/types';
import type { AgentWalletDocument } from '../core/agent-wallet/types';
import type {
  PostBondRequest,
  RenewBondRequest,
  WithdrawBondRequest,
  FileClaimRequest,
} from '../core/agent-bank/types';
import {
  postBond,
  renewBond,
  topUpBond,
  withdrawBond,
  fileClaim,
  getRequiredBond,
  agentWalletIdFor,
  getBondByAgent,
  getClaimsAgainst,
  getLatestBondByAgent,
  getBondDetails,
  findClaim,
  checkBondStatus,
  observeBondClaimSettlement,
} from '../core/agent-bank/bonds';
import { getGeneralDispute } from '../core/agent-bank/court';
import { publicBondClaimDetails, publicBondDetails } from '../core/commons/public-bonds';
import type { BondClaimDocument, TopUpBondRequest } from '../core/agent-bank/types';
import { ValidationError, NotFoundError, ForbiddenError, RateLimitError } from '../core/agent-bank/errors';
import { SAFETY_LIMITS } from '../core/agent-bank/types';
import { enqueueAgentBankEvent, twoPartyTargeting } from '../core/agent-bank/event-outbox';
import { assertLiveHandshake, RailHandshakeError, RAIL_COMMONS_AUDIENCE } from '../core/rail/handshake';

function handleError(res: Response, error: unknown): void {
  if (error instanceof RailHandshakeError) {
    res.status(error.status).json({ error: error.message, reason: error.reason });
  } else if (error instanceof RateLimitError) {
    res.status(429).json({ error: error.message });
  } else if (error instanceof ValidationError) {
    res.status(400).json({ error: error.message });
  } else if (error instanceof NotFoundError) {
    res.status(404).json({ error: error.message });
  } else if (error instanceof ForbiddenError) {
    res.status(403).json({ error: error.message });
  } else {
    console.error('[Bonds] Error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

/** A wallet token: a base64 payload and a sha256 HMAC. Any other bearer value identifies nobody here. */
const WALLET_TOKEN = /^[A-Za-z0-9+/=_-]+\.[0-9a-f]{64}$/;

export function createAgentBondsRouter(deps: AgentBankDeps): Router {
  const { db, cache } = deps;
  const router = Router();
  const authenticateAgent = createAgentAuthMiddleware(db);

  // Both reads are open. A caller that presents an agent key or a person's wallet token is checked in
  // full, each by its own check, and only a reader who belongs to the record gets more than the public
  // answer. An agent key sets req.agentWallet and a wallet token sets req.user, never both.
  const identifyReader = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    res.setHeader('Cache-Control', 'private, no-store');
    const credential = req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7) : '';
    if (credential.startsWith('pvn_live_')) {
      await authenticateAgent(req, res, next);
      return;
    }
    if (WALLET_TOKEN.test(credential)) {
      try {
        const result = await verifyWalletAuthToken(credential, req, { db, cache });
        if (!result.ok) {
          res.status(result.status).json({ error: result.error });
          return;
        }
        req.user = { id: result.userId, device_id: result.deviceId };
      } catch (error) {
        console.error('[Bonds] Wallet auth error:', error);
        res.status(503).json({ error: 'Authentication service temporarily unavailable' });
        return;
      }
    }
    next();
  };

  /** Whether this person is the linked human of an agent wallet now. Each wallet is read once per request. */
  function linkedAgentsOf(userId: string | undefined): (walletId: string) => Promise<boolean> {
    const checked = new Map<string, Promise<boolean>>();
    return async (walletId) => {
      if (!userId || !walletId) return false;
      let linked = checked.get(walletId);
      if (!linked) {
        linked = db.collection('agent_wallets').doc(walletId).get()
          .then((snap) => (snap.data() as AgentWalletDocument | undefined)?.linked_human_user_id === userId);
        checked.set(walletId, linked);
      }
      return linked;
    };
  }

  const linkedToParty = async (isLinked: (walletId: string) => Promise<boolean>, claim: BondClaimDocument): Promise<boolean> =>
    await isLinked(claim.respondent_wallet_id) || await isLinked(claim.claimant_wallet_id);

  /** Its claimant, its respondent, and the arbitrators seated on the dispute it was escalated to. */
  async function mayReadClaim(walletId: string | undefined, claim: BondClaimDocument): Promise<boolean> {
    if (!walletId) return false;
    if (walletId === claim.claimant_wallet_id || walletId === claim.respondent_wallet_id) return true;
    if (!claim.general_dispute_id) return false;
    try {
      const dispute = await getGeneralDispute(deps, claim.general_dispute_id);
      return dispute.panel_wallet_ids?.includes(walletId) ?? false;
    } catch (error) {
      if (error instanceof NotFoundError) return false;
      throw error;
    }
  }

  // =========================================================================
  // POST /post - Post a new performance bond
  // =========================================================================
  router.post('/post', authenticateAgent, async (req: Request, res: Response) => {
    try {
      // bond lifecycle: the acting wallet doc (set by authenticateAgent) rides into the
      // module so the machine's suspension-check-first gate runs before any I/O.
      const actingWallet = req.agentWallet;
      if (!actingWallet) {
        res.status(401).json({ error: 'Agent wallet authentication required' });
        return;
      }
      const walletId = actingWallet.id;
      const rateLimit = await cache.checkRateLimitStrict(`rl:bond:post:${walletId}`, 5, 60);
      if (rateLimit.error === 'rate_limit_unavailable') {
        res.status(503).json({ error: 'rate_limit_unavailable' });
        return;
      }
      if (!rateLimit.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded', retry_after: rateLimit.retryAfter });
        return;
      }

      // RAIL HANDSHAKE (burn-to-present, Part 1): posting a performance bond is a
      // rail-mediated commitment to the commons. The agent (seeking trust for the
      // bond) must hold a live commons handshake — a burn-backed presentation to
      // RAIL_COMMONS_AUDIENCE — before it commits. One commons handshake covers
      // the agent's commons commitments in the window. Throws 428 if none is live.
      await assertLiveHandshake(db, walletId, RAIL_COMMONS_AUDIENCE, Date.now());

      const body = req.body as PostBondRequest;
      const bond = await postBond(deps, walletId, actingWallet, body);

      // The insured-agent badge cursor was committed atomically by postBond.
      // Durably enqueue the reconciliation/notification pass; the scheduler drains
      // it, so a failure is recoverable from that row rather than a dropped promise.
      await enqueueAgentBankEvent(deps.db, { walletId, eventType: 'bond_posted', transactionAmount: 0, entityId: bond.bond_id, entityType: 'bond' });

      res.status(201).json({
        bond_id: bond.bond_id,
        status: bond.status,
        autonomy_level: bond.autonomy_level,
        amount_pvt: bond.amount_pvt,
        trust_discount_bps: bond.trust_discount_bps,
        renewal_deadline: bond.renewal_deadline,
        chain: bond.chain,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // POST /renew - Renew an existing bond
  // =========================================================================
  router.post('/renew', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const actingWallet = req.agentWallet;
      if (!actingWallet) {
        res.status(401).json({ error: 'Agent wallet authentication required' });
        return;
      }
      const walletId = actingWallet.id;
      const rateLimit = await cache.checkRateLimitStrict(`rl:bond:renew:${walletId}`, 5, 60);
      if (rateLimit.error === 'rate_limit_unavailable') {
        res.status(503).json({ error: 'rate_limit_unavailable' });
        return;
      }
      if (!rateLimit.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded', retry_after: rateLimit.retryAfter });
        return;
      }

      const body = req.body as RenewBondRequest;
      const bond = await renewBond(deps, walletId, actingWallet, body);

      await enqueueAgentBankEvent(deps.db, { walletId, eventType: 'bond_renewed', transactionAmount: 0, entityId: bond.bond_id, entityType: 'bond' });

      res.json({
        bond_id: bond.bond_id,
        status: bond.status,
        renewal_deadline: bond.renewal_deadline,
        last_renewal_at: bond.last_renewal_at,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // POST /topup - Top up bond collateral (bond lifecycle shortfall restore)
  // =========================================================================
  router.post('/topup', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const actingWallet = req.agentWallet;
      if (!actingWallet) {
        res.status(401).json({ error: 'Agent wallet authentication required' });
        return;
      }
      const walletId = actingWallet.id;
      const rateLimit = await cache.checkRateLimitStrict(`rl:bond:topup:${walletId}`, 5, 60);
      if (rateLimit.error === 'rate_limit_unavailable') {
        res.status(503).json({ error: 'rate_limit_unavailable' });
        return;
      }
      if (!rateLimit.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded', retry_after: rateLimit.retryAfter });
        return;
      }

      const body = req.body as TopUpBondRequest;
      const bond = await topUpBond(deps, walletId, actingWallet, body);

      await enqueueAgentBankEvent(deps.db, { walletId, eventType: 'bond_topped_up', transactionAmount: 0, entityId: bond.bond_id, entityType: 'bond' });

      res.json({
        bond_id: bond.bond_id,
        status: bond.status,
        collateral_atomic: bond.collateral_atomic,
        last_topup_at: bond.last_topup_at,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // POST /withdraw - Withdraw bond
  // =========================================================================
  router.post('/withdraw', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const actingWallet = req.agentWallet;
      if (!actingWallet) {
        res.status(401).json({ error: 'Agent wallet authentication required' });
        return;
      }
      const walletId = actingWallet.id;
      const rateLimit = await cache.checkRateLimitStrict(`rl:bond:withdraw:${walletId}`, 5, 60);
      if (rateLimit.error === 'rate_limit_unavailable') {
        res.status(503).json({ error: 'rate_limit_unavailable' });
        return;
      }
      if (!rateLimit.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded', retry_after: rateLimit.retryAfter });
        return;
      }

      const body = req.body as WithdrawBondRequest;
      const bond = await withdrawBond(deps, walletId, actingWallet, body);

      await enqueueAgentBankEvent(deps.db, { walletId, eventType: 'bond_withdrawn', transactionAmount: 0, entityId: bond.bond_id, entityType: 'bond' });

      res.json({
        bond_id: bond.bond_id,
        status: bond.status,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // GET /:agentId - Get bond details for an agent
  // =========================================================================
  // NOTE: Single-segment route. Express won't shadow the other GET handlers
  // because they're all two-segment (`/claim/:claimId`, `/requirements/:level`,
  // `/status/:agentId`). A GET to `/post`, `/renew`, or `/withdraw` would
  // fall through to this handler treating the verb as an agent ID and
  // return a clean 404 from getBondByAgent - acceptable for a misuse case.
  router.get('/:agentId', identifyReader, async (req: Request, res: Response) => {
    try {
      const reference = await agentWalletIdFor(deps, req.params.agentId);
      const isLinked = linkedAgentsOf(req.user?.id);

      // By agent first, then by bond id. The agent's own person also reaches a bond that has ended, and
      // the claims against the agent on every bond it has posted.
      const ownPerson = await isLinked(reference);
      const bond = await getBondByAgent(deps, reference)
        ?? (ownPerson ? await getLatestBondByAgent(deps, reference) : null);
      const details = await getBondDetails(deps, bond?.bond_id ?? reference);
      if (req.agentWallet?.id !== undefined && req.agentWallet.id === details.bond.agent_wallet_id) {
        res.json(details);
        return;
      }
      const answer = publicBondDetails(details);
      if (!answer) throw new NotFoundError('No bond found for this agent');
      if (!req.user) {
        res.json(answer);
        return;
      }
      if (ownPerson) {
        res.json({ ...answer, claims: await getClaimsAgainst(deps, reference) });
        return;
      }
      const claims = await Promise.all(details.claims.map(async (claim) =>
        (await linkedToParty(isLinked, claim) ? claim : publicBondClaimDetails(claim))));
      res.json({ ...answer, claims: claims.filter((claim) => claim !== null) });
    } catch (error) {
      if (error instanceof NotFoundError) {
        res.status(404).json({ error: 'No bond found for this agent' });
        return;
      }
      handleError(res, error);
    }
  });

  // =========================================================================
  // POST /claim/file - File a claim against an agent's bond
  // =========================================================================
  router.post('/claim/file', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const actingWallet = req.agentWallet;
      if (!actingWallet) {
        res.status(401).json({ error: 'Agent wallet authentication required' });
        return;
      }
      const walletId = actingWallet.id;
      const rateLimit = await cache.checkRateLimitStrict(`rl:claim:file:${walletId}`, 3, 60);
      if (rateLimit.error === 'rate_limit_unavailable') {
        res.status(503).json({ error: 'rate_limit_unavailable' });
        return;
      }
      if (!rateLimit.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded', retry_after: rateLimit.retryAfter });
        return;
      }

      const body = req.body as FileClaimRequest;
      const claim = await fileClaim(deps, walletId, actingWallet, body);

      // notify the RESPONDENT (their bond is now under claim); the claimant
      // is the actor (reconciled). entity = claim_id.
      await enqueueAgentBankEvent(deps.db, {
        walletId,
        eventType: 'bond_claim_filed',
        transactionAmount: 0,
        entityId: claim.claim_id,
        entityType: 'bond',
        data: { bond_id: claim.bond_id },
        ...(claim.respondent_wallet_id
          ? twoPartyTargeting(walletId, claim.respondent_wallet_id)
          : {}),
      });

      res.status(201).json({
        claim_id: claim.claim_id,
        bond_id: claim.bond_id,
        status: claim.status,
        respondent_wallet_id: claim.respondent_wallet_id,
        filing_fee_pvt: claim.filing_fee_pvt,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // POST /claim/:claimId/resolution - Observe the on-chain Court settlement
  //
  // agent directory: the SDK posts the resolving tx (the majority-landing on-chain
  // CourtV2.castBondClaimVote or the permissionless finalizeBondClaim), or
  // posts nothing and the relay recovers the BondSlashed/ClaimDismissed log
  // bounded from the filing block. Everything caller-supplied is a POINTER:
  // the verified on-chain EVENT decides the verdict, the machine's economic
  // filed→upheld|dismissed gate runs inside the resolution transaction, and
  // the backend never signs or drives a slash. Idempotent: re-posting a
  // recorded settlement returns the resolved claim with no second PE.
  // =========================================================================
  router.post('/claim/:claimId/resolution', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const actingWallet = req.agentWallet;
      if (!actingWallet) {
        res.status(401).json({ error: 'Agent wallet authentication required' });
        return;
      }
      const rateLimit = await cache.checkRateLimitStrict(`rl:claim:resolution:${actingWallet.id}`, 5, 60);
      if (rateLimit.error === 'rate_limit_unavailable') {
        res.status(503).json({ error: 'rate_limit_unavailable' });
        return;
      }
      if (!rateLimit.allowed) {
        res.status(429).json({ error: 'Rate limit exceeded', retry_after: rateLimit.retryAfter });
        return;
      }

      const { tx_hash } = req.body ?? {};
      if (tx_hash !== undefined && (typeof tx_hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(tx_hash))) {
        res.status(400).json({ error: 'tx_hash must be a 0x-prefixed 32-byte hex string when provided' });
        return;
      }

      const claim = await observeBondClaimSettlement(deps, {
        claimId: req.params.claimId,
        ...(tx_hash ? { txHash: tx_hash } : {}),
        actingWallet,
      });

      // notify BOTH parties (claimant + respondent) of a terminal claim.
      // bond_claim_resolved on any terminal state; bond_slashed additionally when
      // the claim was UPHELD (the respondent's bond was slashed). notify-only.
      if ((claim.status === 'upheld' || claim.status === 'dismissed' || claim.status === 'expired')
        && claim.claimant_wallet_id && claim.respondent_wallet_id) {
        const resolvedData = {
          bond_id: claim.bond_id,
          verdict: claim.status,
          ...(claim.slash_amount_pvt ? { slash_amount_pvt: claim.slash_amount_pvt } : {}),
        };
        await enqueueAgentBankEvent(deps.db, {
          walletId: claim.claimant_wallet_id,
          eventType: 'bond_claim_resolved',
          transactionAmount: 0,
          entityId: claim.claim_id,
          entityType: 'bond',
          data: resolvedData,
          notifyOnly: true,
          ...twoPartyTargeting(claim.claimant_wallet_id, claim.respondent_wallet_id),
        });
        if (claim.status === 'upheld') {
          await enqueueAgentBankEvent(deps.db, {
            walletId: claim.respondent_wallet_id,
            eventType: 'bond_slashed',
            transactionAmount: 0,
            entityId: claim.claim_id,
            entityType: 'bond',
            data: resolvedData,
            notifyOnly: true,
            ...twoPartyTargeting(claim.claimant_wallet_id, claim.respondent_wallet_id),
          });
        }
      }

      res.json({
        // The id the caller sent: a public claim id never answers with the relay's own.
        claim_id: req.params.claimId,
        bond_id: claim.bond_id,
        status: claim.status,
        fee_outcome: claim.fee_outcome ?? null,
        onchain_settlement: claim.onchain_settlement ?? null,
        resolution_tx_hash: claim.resolution_tx_hash ?? null,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // GET /claim/:claimId - Get claim status
  // =========================================================================
  router.get('/claim/:claimId', identifyReader, async (req: Request, res: Response) => {
    try {
      const { claimId } = req.params;
      const claim = await findClaim(deps, claimId);
      const mayRead = await mayReadClaim(req.agentWallet?.id, claim)
        || await linkedToParty(linkedAgentsOf(req.user?.id), claim);
      const answer = mayRead ? claim : publicBondClaimDetails(claim);
      if (!answer) throw new NotFoundError(`Claim not found: ${claimId}`);
      res.json(answer);
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // GET /requirements/:autonomyLevel - Get bond requirements
  // =========================================================================
  router.get('/requirements/:autonomyLevel', async (req: Request, res: Response) => {
    try {
      const level = parseInt(req.params.autonomyLevel, 10);
      if (level !== 2 && level !== 3) {
        res.status(400).json({ error: 'autonomyLevel must be 2 or 3' });
        return;
      }

      // If authenticated, include trust discount
      let walletId: string | undefined;
      if (req.agentWallet?.id) {
        walletId = req.agentWallet.id;
      }

      const requirements = await getRequiredBond(deps, level as 2 | 3, walletId);
      res.json({
        autonomy_level: level,
        ...requirements,
        filing_fee_pvt: SAFETY_LIMITS.BOND_CLAIM_FILING_FEE_PVT,
        claims_processing_fee_pvt: SAFETY_LIMITS.BOND_SLASH_PROCESSING_FEE_PVT,
        deposit_burn_pct: 2,
        deposit_fee_pct: 1,
        renewal_burn_pct: 1,
        renewal_fee_pct: 0.5,
        renewal_period_days: SAFETY_LIMITS.BOND_RENEWAL_PERIOD_DAYS,
      });
    } catch (error) {
      handleError(res, error);
    }
  });

  // =========================================================================
  // GET /status/:agentId - Check bond status
  // =========================================================================
  router.get('/status/:agentId', async (req: Request, res: Response) => {
    try {
      const status = await checkBondStatus(deps, await agentWalletIdFor(deps, req.params.agentId));
      res.json(status);
    } catch (error) {
      handleError(res, error);
    }
  });

  return router;
}
