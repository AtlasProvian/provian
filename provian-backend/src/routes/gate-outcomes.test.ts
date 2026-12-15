/**
 * The outcome routes: the public gate route is bounded per IP and per gate and maps every refusal
 * to its named reason; the presenter routes only ever act on the caller's own wallet.
 */
import express, { type Request } from 'express';
import request from 'supertest';
import type { Firestore } from 'firebase-admin/firestore';
import { jest } from '@jest/globals';

const accept = jest.fn<(deps: unknown, body: unknown) => Promise<unknown>>();
const contest = jest.fn<(deps: unknown, presenter: unknown, id: string, statement: unknown) => Promise<unknown>>();
jest.mock('../core/gates/outcome', () => {
  const actual = jest.requireActual('../core/gates/outcome') as Record<string, unknown>;
  return { ...actual, acceptGateOutcome: (d: unknown, b: unknown) => accept(d, b), contestGateOutcome: (d: unknown, p: unknown, i: string, s: unknown) => contest(d, p, i, s), listGateOutcomes: async () => ({ outcomes: [], next_cursor: null }) };
});

import { createGateOutcomesRouter, GATE_OUTCOME_DOMAIN_LIMIT_PER_MIN, GATE_OUTCOME_IP_LIMIT_PER_MIN, GateOutcomeRateLimitedError } from './gate-outcomes';
import { createAgentOutcomesRouter } from './outcomes-agent';
import { GateOutcomeError } from '../core/gates/outcome';

const baseDeps = { db: {} as Firestore, peBuffer: {} as never, recordPEAccrual: (async () => undefined) as never };

describe('POST /v1/gates/outcomes', () => {
  beforeEach(() => { accept.mockReset(); contest.mockReset(); });

  it('201 on acceptance; a refusal answers its status and named reason', async () => {
    const app = express().use(express.json()).use('/v1/gates', createGateOutcomesRouter({ ...baseDeps, cache: { checkRateLimit: async () => ({ allowed: true }) } }));
    accept.mockResolvedValueOnce({ outcome_id: 'x__favorable' });
    const ok = await request(app).post('/v1/gates/outcomes').send({ gate: 'g.example.com' });
    expect(ok.status).toBe(201);
    expect(ok.body).toEqual({ accepted: true, outcome_id: 'x__favorable' });
    accept.mockRejectedValueOnce(new GateOutcomeError(403, 'gate_is_presenter'));
    const no = await request(app).post('/v1/gates/outcomes').send({ gate: 'g.example.com' });
    expect(no.status).toBe(403);
    expect(no.body).toEqual({ accepted: false, error: 'gate_is_presenter' });
  });

  it('RED: an exhausted IP bucket answers 429 before verification; per-domain limiting happens only via verified assertDomainRateLimit', async () => {
    const seen: string[] = [];
    const app = express().use(express.json()).use('/v1/gates', createGateOutcomesRouter({ ...baseDeps, cache: {
      checkRateLimit: async (key, limit) => { seen.push(`${key}@${limit}`); return { allowed: key.includes(':ip:'), retryAfter: 30 }; },
    } }));
    // Unverified call still hits IP bucket only, NOT the domain bucket before signature verification.
    accept.mockImplementationOnce(async (d: unknown) => {
      const { assertDomainRateLimit } = d as { assertDomainRateLimit?: (g: string) => Promise<void> };
      await assertDomainRateLimit?.('G.example.com');
      return { outcome_id: 'x__favorable' };
    });
    const res = await request(app).post('/v1/gates/outcomes').send({ gate: 'G.example.com' });
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('30');
    expect(seen).toHaveLength(2);
    expect(seen[0]).toMatch(new RegExp(`^rl:gate-outcome:ip:.*@${GATE_OUTCOME_IP_LIMIT_PER_MIN}$`));
    expect(seen[1]).toBe(`rl:gate-outcome:domain:g.example.com@${GATE_OUTCOME_DOMAIN_LIMIT_PER_MIN}`);

    // If verification throws BEFORE assertDomainRateLimit runs, the domain bucket is never touched.
    seen.length = 0;
    accept.mockRejectedValueOnce(new GateOutcomeError(403, 'outcome_bad_signature'));
    const badSig = await request(app).post('/v1/gates/outcomes').send({ gate: 'victim.example.com' });
    expect(badSig.status).toBe(403);
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatch(/^rl:gate-outcome:ip:/);

    // Exhausted IP limit blocks before calling acceptGateOutcome.
    const ipBlocked = express().use(express.json()).use('/v1/gates', createGateOutcomesRouter({ ...baseDeps, cache: {
      checkRateLimit: async () => ({ allowed: false, retryAfter: 15 }),
    } }));
    const blockedRes = await request(ipBlocked).post('/v1/gates/outcomes').send({ gate: 'g.example.com' });
    expect(blockedRes.status).toBe(429);
    expect(blockedRes.headers['retry-after']).toBe('15');
    expect(accept).toHaveBeenCalledTimes(2);
  });

  it('keeps unused helper import type sound', () => {
    expect(new GateOutcomeRateLimitedError(10).status).toBe(429);
  });
});

describe('agent outcome routes', () => {
  it('RED: another wallet id is refused 403; the own wallet reaches the contest', async () => {
    const auth = (req: Request, _res: unknown, next: () => void) => { req.agentWallet = { id: 'wallet_aw_1', agent_id: 'agent-ext', address: '0xAB' } as never; next(); };
    const app = express().use(express.json()).use('/v1/agent/wallet', createAgentOutcomesRouter({ ...baseDeps, authenticateAgent: auth as never }));
    expect((await request(app).post('/v1/agent/wallet/wallet_other/outcomes/x/contest').send({ statement: 's' })).status).toBe(403);
    expect((await request(app).get('/v1/agent/wallet/wallet_other/outcomes')).status).toBe(403);
    expect(contest).not.toHaveBeenCalled();
    contest.mockResolvedValueOnce({ outcome_id: 'x', pe_id: 'p', statement_sha256: 'h' });
    const ok = await request(app).post('/v1/agent/wallet/wallet_aw_1/outcomes/x/contest').send({ statement: 's' });
    expect(ok.status).toBe(201);
    expect(contest.mock.calls[0][1]).toEqual({ kind: 'agent', walletId: 'wallet_aw_1', actorId: 'agent-ext', address: '0xab' });
    expect((await request(app).get('/v1/agent/wallet/wallet_aw_1/outcomes')).body).toEqual({ outcomes: [], next_cursor: null });
  });
});
