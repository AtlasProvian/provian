/**
 * Gates as witnesses — the relay's outcome routes.
 *
 *   POST /v1/gates/outcomes                                   public: a gate posts a signed outcome record
 *   POST /v1/gates/outcomes/withdraw                          public: the filing gate withdraws its adverse outcome
 *   GET  /v1/agent/wallet/:wallet_id/outcomes                 agent API key: the agent's outcomes
 *   POST /v1/agent/wallet/:wallet_id/outcomes/:outcome_id/contest   agent API key: contest one, once
 *   GET  /v1/wallet/outcomes                                  wallet auth: the person's outcomes
 *   POST /v1/wallet/outcomes/:outcome_id/contest              wallet auth: contest one, once
 *
 * The presenter routes live in `outcomes-presenter.ts`. The public route is the gate's: it carries no account, only the record signed by the gate's
 * domain key. It is bounded per transport IP and per gate domain, and it reaches the gate's
 * well-known key document (SSRF-guarded, cached) only for a presentation actually issued to that gate.
 */
import { Router, type Request, type Response } from 'express';
import type { PeGenerationDeps } from '../core/agent-bank/pe-utils';
import { acceptGateOutcome, GateOutcomeError, withdrawGateOutcome } from '../core/gates/outcome';
import type { RequesterJwk } from '../core/presentation/challenge';
import { fetchRequesterKeysGuarded } from '../core/presentation/requester-keys';
import { rateLimitIpKey } from '../rate-limit-bucket';

/** Per transport IP and per gate domain, per minute. */
export const GATE_OUTCOME_IP_LIMIT_PER_MIN = 60;
export const GATE_OUTCOME_DOMAIN_LIMIT_PER_MIN = 120;

export interface GateOutcomeRateLimiter {
  checkRateLimit(key: string, limit: number, windowSeconds: number): Promise<{ allowed: boolean; retryAfter?: number }>;
}

export interface GateOutcomeRouterDeps extends PeGenerationDeps {
  readonly cache?: GateOutcomeRateLimiter | null;
  readonly fetchRequesterKeys?: (domain: string) => Promise<readonly RequesterJwk[]>;
  readonly env?: Record<string, string | undefined>;
}

export class GateOutcomeRateLimitedError extends GateOutcomeError {
  constructor(readonly retryAfterSeconds: number) {
    super(429, 'rate_limited');
  }
}

async function limited(deps: GateOutcomeRouterDeps, key: string, limit: number, res: Response): Promise<boolean> {
  if (!deps.cache) return false;
  try {
    const rl = await deps.cache.checkRateLimit(key, limit, 60);
    if (!rl.allowed) {
      res.set('Retry-After', String(rl.retryAfter || 60));
      res.status(429).json({ accepted: false, error: 'rate_limited' });
      return true;
    }
  } catch (err) {
    console.error('[GateOutcomes] rate-limit check failed (failing open):', err);
  }
  return false;
}

function domainRateLimiter(deps: GateOutcomeRouterDeps): ((gateDomain: string) => Promise<void>) | undefined {
  if (!deps.cache) return undefined;
  return async (gateDomain: string): Promise<void> => {
    try {
      const rl = await deps.cache!.checkRateLimit(`rl:gate-outcome:domain:${gateDomain.toLowerCase()}`, GATE_OUTCOME_DOMAIN_LIMIT_PER_MIN, 60);
      if (!rl.allowed) throw new GateOutcomeRateLimitedError(rl.retryAfter || 60);
    } catch (err) {
      if (err instanceof GateOutcomeRateLimitedError) throw err;
      console.error('[GateOutcomes] domain rate-limit check failed (failing open):', err);
    }
  };
}

export function sendOutcomeError(res: Response, err: unknown, where: string): void {
  if (err instanceof GateOutcomeRateLimitedError) {
    res.set('Retry-After', String(err.retryAfterSeconds));
    res.status(429).json({ accepted: false, error: err.reason });
    return;
  }
  if (err instanceof GateOutcomeError) {
    res.status(err.status).json({ accepted: false, error: err.reason });
    return;
  }
  console.error(`[GateOutcomes] ${where} error:`, err);
  res.status(500).json({ error: 'Internal server error' });
}

/** `POST /v1/gates/outcomes` — mounted at `/v1/gates`. */
export function createGateOutcomesRouter(deps: GateOutcomeRouterDeps): Router {
  const router = Router();
  const assertDomainRateLimit = domainRateLimiter(deps);
  router.post('/outcomes', async (req: Request, res: Response): Promise<void> => {
    try {
      const ip = rateLimitIpKey(req.ip || req.socket.remoteAddress || 'unknown');
      if (await limited(deps, `rl:gate-outcome:ip:${ip}`, GATE_OUTCOME_IP_LIMIT_PER_MIN, res)) return;
      const accepted = await acceptGateOutcome({
        db: deps.db,
        peBuffer: deps.peBuffer,
        recordPEAccrual: deps.recordPEAccrual,
        fetchRequesterKeys: deps.fetchRequesterKeys ?? ((d) => fetchRequesterKeysGuarded(d)),
        ...(assertDomainRateLimit ? { assertDomainRateLimit } : {}),
        ...(deps.env ? { env: deps.env } : {}),
      }, req.body);
      res.status(201).json({ accepted: true, ...accepted });
    } catch (err) {
      sendOutcomeError(res, err, 'accept');
    }
  });
  router.post('/outcomes/withdraw', async (req: Request, res: Response): Promise<void> => {
    try {
      const ip = rateLimitIpKey(req.ip || req.socket.remoteAddress || 'unknown');
      if (await limited(deps, `rl:gate-outcome:ip:${ip}`, GATE_OUTCOME_IP_LIMIT_PER_MIN, res)) return;
      const withdrawn = await withdrawGateOutcome({
        db: deps.db,
        peBuffer: deps.peBuffer,
        recordPEAccrual: deps.recordPEAccrual,
        fetchRequesterKeys: deps.fetchRequesterKeys ?? ((d) => fetchRequesterKeysGuarded(d)),
        ...(assertDomainRateLimit ? { assertDomainRateLimit } : {}),
        ...(deps.env ? { env: deps.env } : {}),
      }, req.body);
      res.status(201).json({ withdrawn: true, ...withdrawn });
    } catch (err) {
      sendOutcomeError(res, err, 'withdraw');
    }
  });
  return router;
}

