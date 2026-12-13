/**
 * The phone's wallet token is single-use. Every /v1/wallet router that relies on it sits behind one
 * authenticate (mountWalletTokenRouters); a route in the second router must not see the token
 * checked twice. Binds to the real routers' paths and to server.ts's own mount.
 */
import { describe, it, expect } from '@jest/globals';
import { readFileSync } from 'fs';
import path from 'path';
import express, { Router, type NextFunction, type Request, type Response } from 'express';
import request from 'supertest';
import { mountWalletTokenRouters } from './wallet-token-routers';

/** A stand-in for the production authenticate: accepts a request's token once, 401 on a second check. */
function singleUseAuth(calls: { n: number }) {
  return (req: Request, res: Response, next: NextFunction): void => {
    calls.n += 1;
    const r = req as Request & { tokenSeen?: boolean };
    if (r.tokenSeen) { res.status(401).json({ error: 'wallet token already used' }); return; }
    r.tokenSeen = true;
    next();
  };
}

function routers(): Router[] {
  const presentation = Router();
  presentation.get('/approval-requests', (_req, res) => { res.json({ router: 'presentation' }); });
  const continuity = Router();
  continuity.post('/device-keys/bind', (_req, res) => { res.json({ router: 'continuity' }); });
  continuity.get('/continuity-approvals', (_req, res) => { res.json({ router: 'continuity' }); });
  return [presentation, continuity];
}

describe('wallet routers behind one authenticate', () => {
  it('a route in the second router is reached with the token checked once', async () => {
    const calls = { n: 0 };
    const app = express();
    mountWalletTokenRouters(app, singleUseAuth(calls), routers());
    const bind = await request(app).post('/v1/wallet/device-keys/bind').send({});
    expect(bind.status).toBe(200);
    expect(bind.body.router).toBe('continuity');
    expect(calls.n).toBe(1);
    const list = await request(app).get('/v1/wallet/continuity-approvals');
    expect(list.status).toBe(200);
    const first = await request(app).get('/v1/wallet/approval-requests');
    expect(first.status).toBe(200);
    expect(first.body.router).toBe('presentation');
  });

  it('RED control: each router behind its own authenticate refuses the second router (the defect)', async () => {
    const calls = { n: 0 };
    const app = express();
    const [presentation, continuity] = routers();
    app.use('/v1/wallet', singleUseAuth(calls), presentation);
    app.use('/v1/wallet', singleUseAuth(calls), continuity);
    const bind = await request(app).post('/v1/wallet/device-keys/bind').send({});
    expect(bind.status).toBe(401);
    expect(calls.n).toBe(2);
  });

  it('server.ts mounts both wallet-token routers through the helper and no /v1/wallet router behind its own authenticate', () => {
    const src = readFileSync(path.join(__dirname, '..', 'server.ts'), 'utf8');
    const separate = src.match(/app\.use\(\s*'\/v1\/wallet'\s*,\s*authenticate\s*,/g) ?? [];
    expect(separate).toEqual([]);
    const call = src.match(/mountWalletTokenRouters\(app, authenticate, \[([^\]]*)\]\)/);
    expect(call).not.toBeNull();
    expect(call?.[1]).toContain('createWalletPresentationRouter');
    expect(call?.[1]).toContain('createHumanContinuityRouter');
  });
});
