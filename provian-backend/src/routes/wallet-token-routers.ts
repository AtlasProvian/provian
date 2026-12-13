/**
 * The phone's wallet token is single-use: each request carries a fresh token that authenticate
 * accepts once. Every `/v1/wallet` router that relies on it is mounted behind ONE authenticate
 * here. Mounting a second router with its own authenticate would check the same token twice, and
 * every route in that second router would answer 401 to the phone.
 */
import type { Express, NextFunction, Request, Response, Router } from 'express';

export type WalletAuthenticate = (req: Request, res: Response, next: NextFunction) => unknown;

export function mountWalletTokenRouters(app: Express, authenticate: WalletAuthenticate, routers: readonly Router[]): void {
  app.use('/v1/wallet', authenticate as (req: Request, res: Response, next: NextFunction) => void, ...routers);
}
