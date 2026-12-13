import { openTestPrivateRequest } from './private-request.test-support';
/**
 * Gate-written approvals and gate outcomes, agent side: the gate's signed action rides verbatim to
 * the relay; the receipt is read by request id + action hash; outcomes are listed and contested.
 */
import { describe, expect, it } from 'vitest';
import { CommonsInstitutions, ProvianValidationError } from './commons-institutions';

const WALLET = 'wallet_aw_me';
interface Call { url: string; method: string; body: unknown }
function make(routes: Record<string, { status?: number; body: unknown }>): { c: CommonsInstitutions; calls: Call[] } {
  const calls: Call[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, method: String(init?.method ?? 'GET'), body: init?.body ? openTestPrivateRequest(JSON.parse(String(init.body)), url, init?.headers) : undefined });
    const p = url.replace('https://relay.test', '').split('?')[0];
    const r = routes[p];
    return r ? new Response(JSON.stringify(r.body), { status: r.status ?? 200 }) : new Response('{"error":"no route"}', { status: 404 });
  }) as typeof globalThis.fetch;
  return { c: new CommonsInstitutions({ relayUrl: 'https://relay.test', walletId: WALLET, apiKey: 'pvn_live_abc', apiSecret: 'pvns_' + 'x'.repeat(64), fetch, deviceStatementSource: null }), calls };
}

const GATE_ACTION = {
  v: 1, kind: 'provian-gate-action', gate: 'gate.example.com', kid: 'g1', action_class: 'payment',
  text: 'Pay 40 USDC to vendor 17', fields: { amount: '40', currency: 'USDC' },
  agent: { wallet_id: WALLET, address: '0x' + 'ab'.repeat(20) },
  approvers: { required: 2, from: ['linked_human', 'wallet:wallet_h_2'] },
  nonce: 'n'.repeat(32), iat: 1790000000, exp: 1790000600, sig: 'S'.repeat(86),
};

describe('requestHumanApproval({ gateAction })', () => {
  it('carries the gate-signed envelope verbatim and returns the gate fields', async () => {
    const { c, calls } = make({ [`/v1/agent/wallet/${WALLET}/request-approval`]: { status: 201, body: { request: {
      request_id: 'apr_1', action_description_sha256: 'sha256:' + 'a'.repeat(64), status: 'pending', expires_at_ms: 5,
      kind: 'gate_action', gate_domain: 'gate.example.com', action_sha256: 'sha256:' + 'a'.repeat(64), required: 2, approvals: 0,
    } } } });
    const out = await c.requestHumanApproval({ gateAction: GATE_ACTION });
    expect(calls[0].body).toEqual({ gate_action: GATE_ACTION });
    expect(out).toMatchObject({ request_id: 'apr_1', kind: 'gate_action', gate_domain: 'gate.example.com', required: 2, approvals: 0 });
  });

  it('RED: a non-object gate action is refused before any request', async () => {
    const { c, calls } = make({});
    await expect(c.requestHumanApproval({ gateAction: 'text the agent wrote' })).rejects.toBeInstanceOf(ProvianValidationError);
    await expect(c.requestHumanApproval({ gateAction: [GATE_ACTION] })).rejects.toBeInstanceOf(ProvianValidationError);
    expect(calls).toHaveLength(0);
  });

  it('the described path is unchanged', async () => {
    const { c, calls } = make({ [`/v1/agent/wallet/${WALLET}/request-approval`]: { body: { request: { request_id: 'apr_2', status: 'pending' } } } });
    const out = await c.requestHumanApproval({ actionDescription: 'deploy', subjectPeId: 'pe_1' });
    expect(calls[0].body).toEqual({ action_description: 'deploy', subject_pe_id: 'pe_1' });
    expect(out.kind).toBeUndefined();
  });
});

describe('getApprovalReceipt', () => {
  it('reads the receipt by request id and action hash', async () => {
    const { c, calls } = make({ '/v1/approvals/apr_1/receipt': { body: { receipt: 'h.p.s' } } });
    expect(await c.getApprovalReceipt('apr_1', 'a'.repeat(64))).toEqual({ receipt: 'h.p.s' });
    expect(calls[0].url).toBe(`https://relay.test/v1/approvals/apr_1/receipt?action_sha256=${encodeURIComponent('sha256:' + 'a'.repeat(64))}`);
  });

  it('a request the relay does not hold for that hash → null', async () => {
    const { c } = make({});
    expect(await c.getApprovalReceipt('apr_9', 'sha256:' + 'b'.repeat(64))).toBeNull();
  });

  it('RED: a malformed hash or id is refused before any request; a receipt that is not a JWS is refused', async () => {
    const { c, calls } = make({ '/v1/approvals/apr_1/receipt': { body: { receipt: 'not-a-jws' } } });
    await expect(c.getApprovalReceipt('apr_1', 'xyz')).rejects.toBeInstanceOf(ProvianValidationError);
    await expect(c.getApprovalReceipt('../x', 'a'.repeat(64))).rejects.toBeInstanceOf(ProvianValidationError);
    expect(calls).toHaveLength(0);
    await expect(c.getApprovalReceipt('apr_1', 'a'.repeat(64))).rejects.toThrow(/no receipt/);
  });
});

describe('gate outcomes', () => {
  it('lists outcomes and contests one with a statement', async () => {
    const { c, calls } = make({
      [`/v1/agent/wallet/${WALLET}/outcomes`]: { body: { outcomes: [{ outcome_id: 'go_1', gate: 'gate.example.com', outcome: 'exceeded_scope' }, 'junk'] } },
      [`/v1/agent/wallet/${WALLET}/outcomes/go_1/contest`]: { status: 201, body: { contest: { outcome_id: 'go_1', status: 'contested' } } },
    });
    expect(await c.listOutcomes()).toEqual([{ outcome_id: 'go_1', gate: 'gate.example.com', outcome: 'exceeded_scope' }]);
    expect(await c.contestOutcome('go_1', '  the scope was granted in writing  ')).toEqual({ contest: { outcome_id: 'go_1', status: 'contested' } });
    expect(calls[1]).toMatchObject({ method: 'POST', body: { statement: 'the scope was granted in writing' } });
  });

  it('RED: an empty statement or a malformed outcome id is refused before any request', async () => {
    const { c, calls } = make({});
    await expect(c.contestOutcome('go_1', '   ')).rejects.toBeInstanceOf(ProvianValidationError);
    await expect(c.contestOutcome('go/1', 'x')).rejects.toBeInstanceOf(ProvianValidationError);
    expect(calls).toHaveLength(0);
  });
});
