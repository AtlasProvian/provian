/**
 * An agent's own gate-outcome routes: list their outcomes and contest one, once.
 *
 *   GET  /v1/agent/wallet/:wallet_id/outcomes                       agent API key
 *   GET  /v1/agent/wallet/:wallet_id/outcomes/:outcome_id           agent API key
 *   POST /v1/agent/wallet/:wallet_id/outcomes/:outcome_id/contest   agent API key
 */
import { Router, type Request, type RequestHandler, type Response } from 'express';
import type { Firestore } from 'firebase-admin/firestore';
import { contestGateOutcome, getGateOutcomeForPresenter, listGateOutcomes, toPresenterFacingOutcome, type OutcomePresenter } from '../core/gates/outcome';
import { decodeKeysetCursor, encodeKeysetCursor } from '../core/pagination/keyset-cursor';
import { sendOutcomeError, type GateOutcomeRouterDeps } from './gate-outcomes';

export async function listResponse(db: Firestore, walletId: string, rawCursor: unknown, res: Response): Promise<void> {
  const cursor = rawCursor === undefined ? null : decodeKeysetCursor(rawCursor);
  if (rawCursor !== undefined && !cursor) {
    res.status(400).json({ error: 'Invalid cursor' });
    return;
  }
  const page = await listGateOutcomes(db, walletId, cursor);
  res.json({
    outcomes: page.outcomes.map(toPresenterFacingOutcome),
    next_cursor: page.next_cursor ? encodeKeysetCursor(page.next_cursor.sortValue, page.next_cursor.documentId) : null,
  });
}

/** One of the presenter's own outcomes; another presenter's id answers exactly like an unknown one. */
export async function getOneResponse(db: Firestore, walletId: string, outcomeId: unknown, res: Response): Promise<void> {
  const row = await getGateOutcomeForPresenter(db, walletId, outcomeId);
  if (!row) { res.status(404).json({ error: 'outcome_not_found' }); return; }
  res.json({ outcome: toPresenterFacingOutcome(row) });
}

/** The agent's own outcome routes — mounted at `/v1/agent/wallet`. */
export function createAgentOutcomesRouter(deps: GateOutcomeRouterDeps & { readonly authenticateAgent: RequestHandler }): Router {
  const router = Router();
  const presenterOf = (req: Request): OutcomePresenter | null => {
    const aw = req.agentWallet;
    if (!aw || aw.id !== req.params.wallet_id) return null;
    return { kind: 'agent', walletId: aw.id, actorId: aw.agent_id, address: typeof aw.address === 'string' ? aw.address.toLowerCase() : null };
  };
  router.get('/:wallet_id/outcomes', deps.authenticateAgent, async (req: Request, res: Response): Promise<void> => {
    try {
      const presenter = presenterOf(req);
      if (!presenter) { res.status(403).json({ error: 'Access denied - wallet_id mismatch' }); return; }
      await listResponse(deps.db, presenter.walletId, req.query.cursor, res);
    } catch (err) {
      sendOutcomeError(res, err, 'agent list');
    }
  });
  router.get('/:wallet_id/outcomes/:outcome_id', deps.authenticateAgent, async (req: Request, res: Response): Promise<void> => {
    try {
      const presenter = presenterOf(req);
      if (!presenter) { res.status(403).json({ error: 'Access denied - wallet_id mismatch' }); return; }
      await getOneResponse(deps.db, presenter.walletId, req.params.outcome_id, res);
    } catch (err) {
      sendOutcomeError(res, err, 'agent get');
    }
  });
  router.post('/:wallet_id/outcomes/:outcome_id/contest', deps.authenticateAgent, async (req: Request, res: Response): Promise<void> => {
    try {
      const presenter = presenterOf(req);
      if (!presenter) { res.status(403).json({ error: 'Access denied - wallet_id mismatch' }); return; }
      const result = await contestGateOutcome(deps, presenter, req.params.outcome_id, (req.body as { statement?: unknown } | undefined)?.statement);
      res.status(201).json({ contested: true, ...result });
    } catch (err) {
      sendOutcomeError(res, err, 'agent contest');
    }
  });
  return router;
}

