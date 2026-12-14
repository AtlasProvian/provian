/**
 * A person's own gate-outcome routes: list their outcomes and contest one, once.
 *
 *   GET  /v1/wallet/outcomes                                        wallet auth
 *   GET  /v1/wallet/outcomes/:outcome_id                            wallet auth
 *   POST /v1/wallet/outcomes/:outcome_id/contest                    wallet auth
 */
import { Router, type Request, type RequestHandler, type Response } from 'express';
import { contestGateOutcome, type OutcomePresenter } from '../core/gates/outcome';
import { resolveHumanWallet } from '../core/presentation/principal';
import { sendOutcomeError, type GateOutcomeRouterDeps } from './gate-outcomes';
import { getOneResponse, listResponse } from './outcomes-agent';

/** The person's own outcome routes — mounted at `/v1/wallet`, wallet auth on each route. */
export function createWalletOutcomesRouter(deps: GateOutcomeRouterDeps & { readonly authenticate: RequestHandler }): Router {
  const router = Router();
  const presenterOf = async (req: Request, res: Response): Promise<OutcomePresenter | null> => {
    const userId = req.user?.id;
    if (!userId) { res.status(401).json({ error: 'Authentication required' }); return null; }
    const wallet = await resolveHumanWallet(deps.db, userId);
    if (!wallet.ok) { res.status(wallet.status).json({ error: wallet.error }); return null; }
    return { kind: 'human', walletId: wallet.walletId, actorId: userId, address: wallet.address };
  };
  router.get('/outcomes', deps.authenticate, async (req: Request, res: Response): Promise<void> => {
    try {
      const presenter = await presenterOf(req, res);
      if (!presenter) return;
      await listResponse(deps.db, presenter.walletId, req.query.cursor, res);
    } catch (err) {
      sendOutcomeError(res, err, 'wallet list');
    }
  });
  router.get('/outcomes/:outcome_id', deps.authenticate, async (req: Request, res: Response): Promise<void> => {
    try {
      const presenter = await presenterOf(req, res);
      if (!presenter) return;
      await getOneResponse(deps.db, presenter.walletId, req.params.outcome_id, res);
    } catch (err) {
      sendOutcomeError(res, err, 'wallet get');
    }
  });
  router.post('/outcomes/:outcome_id/contest', deps.authenticate, async (req: Request, res: Response): Promise<void> => {
    try {
      const presenter = await presenterOf(req, res);
      if (!presenter) return;
      const result = await contestGateOutcome(deps, presenter, req.params.outcome_id, (req.body as { statement?: unknown } | undefined)?.statement);
      res.status(201).json({ contested: true, ...result });
    } catch (err) {
      sendOutcomeError(res, err, 'wallet contest');
    }
  });
  return router;
}
