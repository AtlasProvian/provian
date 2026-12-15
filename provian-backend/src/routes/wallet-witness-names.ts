/**
 * POST /v1/wallet/witness-names — wallet auth.
 *
 * Body `{ "ids": ["<64-hex signer key or device id>", …] }`, 1 to 20 ids. Answer
 * `{ "names": { "<id>": "<public profile display name>" } }`: an id whose one owner has a public
 * Commons profile gets that profile's display name; any other id is simply absent. Nothing else is
 * ever returned (no addresses, wallet ids or user ids). A malformed body is 400; a read failure is
 * 503 and names nothing.
 */
import { Router, type Request, type RequestHandler, type Response } from 'express';
import { parseWitnessNameIds, resolveWitnessNames, WITNESS_NAMES_MAX_IDS, type WitnessNamesDeps } from '../core/commons/witness-names';

export interface WitnessNamesRateLimiter {
  checkRateLimit(key: string, limit: number, windowSeconds: number): Promise<{ allowed: boolean; retryAfter?: number }>;
}

export const WITNESS_NAMES_LIMIT_PER_MIN = 60;

export function createWalletWitnessNamesRouter(
  deps: WitnessNamesDeps & { readonly authenticate: RequestHandler; readonly cache?: WitnessNamesRateLimiter | null },
): Router {
  const router = Router();
  router.post('/witness-names', deps.authenticate, async (req: Request, res: Response): Promise<void> => {
    if (!req.user?.id) { res.status(401).json({ error: 'Authentication required' }); return; }
    if (deps.cache) {
      try {
        const rl = await deps.cache.checkRateLimit(`rl:witness-names:${req.user.id}`, WITNESS_NAMES_LIMIT_PER_MIN, 60);
        if (!rl.allowed) {
          res.set('Retry-After', String(rl.retryAfter || 60));
          res.status(429).json({ error: 'rate_limited' });
          return;
        }
      } catch {
        // Keep witness name lookup available on a transient cache outage.
      }
    }
    const ids = parseWitnessNameIds(req.body);
    if (ids === null) {
      res.status(400).json({ error: 'invalid_ids', detail: `ids must be 1 to ${WITNESS_NAMES_MAX_IDS} signer keys or device ids` });
      return;
    }
    try {
      const names = await resolveWitnessNames({ db: deps.db, ...(deps.isHidden ? { isHidden: deps.isHidden } : {}) }, ids);
      res.json({ names });
    } catch (err) {
      console.error('[WitnessNames] resolve failed:', err instanceof Error ? err.message : 'unknown');
      res.status(503).json({ error: 'witness_names_unavailable' });
    }
  });
  return router;
}
