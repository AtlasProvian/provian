/**
 * GET /v1/bonds/:agentId and GET /v1/bonds/claim/:claimId.
 *
 * The public gets what the bond contract on Base already shows. A claim's words, its evidence, its
 * Court link and the relay's scoring go only to the claim's two parties and the arbitrators seated on
 * it. The bond's relay id stays public: renewing and topping up take it. Every private value below
 * carries PRIVATE or 4242, so an answer that serves one reddens here.
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';

jest.mock('../core/protocol/runtime', () => ({ currentProtocolDeployment: jest.fn(async () => { const fixture = require('../__test-helpers__/protocol-fixture').protocolDeploymentFixture; return { ...fixture, addresses: { ...fixture.addresses } }; }) }));

import { generateApiCredentials } from '../core/agent-wallet/api-key';
import type { AgentBankDeps } from '../core/agent-bank/types';
import { createFakeFirestore, type FakeFirestore } from '../core/pvt/__test-helpers__/fake-firestore';
import { createAgentBondsRouter } from './agent-bonds';

const AGENT = `0x${'a1'.repeat(20)}`;
const CLAIMANT = `0x${'b2'.repeat(20)}`;
const OPEN = `0x${'c3'.repeat(32)}`;
const PENDING = `0x${'d4'.repeat(32)}`;
const CLOSED = `0x${'e5'.repeat(32)}`;

const BOND = {
  bond_id: 'bond_1', agent_wallet_id: 'wallet_agent', agent_address: AGENT, autonomy_level: 2, amount_pvt: '4242', posted_locked_atomic: '750500000000000000001',
  total_deposited_pvt: 'PRIVATE', trust_discount_bps: 4242, status: 'active', chain: 'base', post_tx_hash: '0xPRIVATE', post_block_number: 1,
  renewal_deadline: 900, last_renewal_at: 5, pending_claims: 1, pe_ids: ['pe_PRIVATE'], created_at: 10, updated_at: 20,
};
const CLAIM = {
  claim_id: 'claim_PRIVATE_open', bond_id: 'bond_1', claimant_wallet_id: 'wallet_claimant', claimant_address: CLAIMANT,
  respondent_wallet_id: 'wallet_agent', respondent_address: AGENT, description: 'PRIVATE words about the work', evidence_pe_ids: ['pe_PRIVATE'],
  filing_fee_pvt: '15', status: 'filed', chain: 'base', filing_tx_hash: '0xfiled', filing_block_number: 7, onchain_claim_id: OPEN,
  general_dispute_id: 'gd_PRIVATE', resolution_summary: 'PRIVATE', court_finding: { verdict: 'PRIVATE' }, fee_outcome: 'PRIVATE',
  pe_ids: ['pe_PRIVATE'], created_at: 30, updated_at: 40,
};
const publicClaim = (id: string, status: string, created_at: number, extra: Record<string, unknown> = {}) => ({
  claim_id: id, claimant_address: CLAIMANT, respondent_address: AGENT, claimant_wallet_id: CLAIMANT, respondent_wallet_id: AGENT,
  status, filed_at: created_at, bond_id: 'bond_1', filing_fee_pvt: '15', filing_tx_hash: '0xfiled', created_at, description: '', evidence_pe_ids: [], ...extra,
});

let db: FakeFirestore;
let keys: Record<string, string>;

function app() {
  const server = express();
  server.use('/v1/bonds', createAgentBondsRouter({
    db,
    cache: {
      checkRateLimitStrict: async () => ({ allowed: true, current: 0, limit: 10 }), isEnabled: () => true,
      get: async () => null, set: async () => undefined, del: async () => undefined,
    },
  } as unknown as AgentBankDeps));
  return server;
}

const read = (path: string, wallet?: string) => {
  const call = request(app()).get(`/v1/bonds/${path}`);
  return wallet ? call.set('Authorization', keys[wallet]) : call;
};

beforeEach(() => {
  db = createFakeFirestore();
  keys = {};
  for (const id of ['wallet_agent', 'wallet_claimant', 'wallet_panel', 'wallet_stranger']) {
    const made = generateApiCredentials();
    db.store.set(`agent_wallets/${id}`, {
      id, agent_id: `agent_${id}`, address: `0x${id}`, status: 'active',
      api_key_hash: made.api_key_hash, api_key_salt: made.api_key_salt, api_key_prefix: made.api_key_prefix,
    });
    db.store.set(`api_key_index/${made.api_key_prefix}`, { wallet_id: id });
    keys[id] = `Bearer ${made.api_key}:${made.api_secret}`;
  }
  db.store.set('bonds/bond_1', BOND);
  db.store.set('bond_claims/claim_PRIVATE_open', CLAIM);
  db.store.set('bond_claims/claim_PRIVATE_pending', {
    ...CLAIM, claim_id: 'claim_PRIVATE_pending', onchain_claim_id: PENDING, status: 'upheld', onchain_settlement: 'pending', created_at: 29, resolved_at: 777,
  });
  db.store.set('bond_claims/claim_PRIVATE_closed', {
    ...CLAIM, claim_id: 'claim_PRIVATE_closed', onchain_claim_id: CLOSED, status: 'dismissed', onchain_settlement: 'confirmed', created_at: 28, resolved_at: 60,
  });
  db.store.set('bond_claims/claim_PRIVATE_never', { ...CLAIM, claim_id: 'claim_PRIVATE_never', onchain_claim_id: undefined, created_at: 27 });
  db.store.set('bond_renewals/r1', {
    renewal_id: 'renewal_PRIVATE', bond_id: 'bond_1', agent_wallet_id: 'wallet_agent', tx_hash: '0xrenewed', block_number: 3,
    new_deadline: 900, pe_id: 'pe_PRIVATE', renewed_at: 5,
  });
  db.store.set('general_disputes/gd_PRIVATE', { dispute_id: 'gd_PRIVATE', panel_wallet_ids: ['wallet_panel'] });
});

describe('GET /v1/bonds/:agentId', () => {
  it('gives the public what is on Base and nothing else', async () => {
    const { body } = await read('wallet_agent').expect(200);
    expect(JSON.stringify(body)).not.toMatch(/PRIVATE|4242/);
    expect(body).toStrictEqual({
      bond: {
        bond_id: 'bond_1', agent_address: AGENT, autonomy_level: 2, amount_pvt: '750.5', status: 'active', created_at: 10, renewal_due_at: 900,
        // Two claims are open on Base, though the relay has already decided one.
        chain: 'base', trust_discount_bps: null, renewal_deadline: 900, last_renewal_at: 5, pending_claims: 2,
      },
      claims: [
        publicClaim(OPEN, 'filed', 30),
        // Decided off-chain, still open on Base.
        publicClaim(PENDING, 'filed', 29),
        publicClaim(CLOSED, 'dismissed', 28, { resolved_at: 60 }),
      ],
      renewals: [{ renewal_id: '0xrenewed', tx_hash: '0xrenewed', new_deadline: 900, renewed_at: 5 }],
    });
  });

  it('gives the same answer by bond id, and to a signed-in agent the bond does not belong to', async () => {
    const open = (await read('wallet_agent').expect(200)).body;
    expect(JSON.stringify(open)).not.toMatch(/PRIVATE|4242/);
    expect((await read('bond_1').expect(200)).body).toStrictEqual(open);
    for (const other of ['wallet_stranger', 'wallet_claimant']) {
      expect((await read('wallet_agent', other).expect(200)).body).toStrictEqual(open);
    }
  });

  it('says what Base says of a late renewal and of the latest collateral', async () => {
    db.store.set('bonds/bond_1', { ...BOND, status: 'expired', collateral_atomic: '700000000000000000000' });
    const { bond } = (await read('bond_1').expect(200)).body;
    expect([bond.status, bond.amount_pvt]).toStrictEqual(['active', '700.0']);
    db.store.set('bonds/bond_1', { ...BOND, posted_locked_atomic: undefined });
    expect((await read('bond_1').expect(200)).body.bond.amount_pvt).toBeNull();
  });

  it('gives the status route the Base amount too', async () => {
    const { body } = await read('status/wallet_agent').expect(200);
    expect(body).toMatchObject({ has_bond: true, bond_id: 'bond_1', amount_pvt: '750.5' });
  });

  it('gives the bonded agent its whole record, uncached', async () => {
    const res = await read('wallet_agent', 'wallet_agent').expect(200);
    expect(res.body.bond).toStrictEqual(BOND);
    expect(res.body.claims[0]).toStrictEqual(CLAIM);
    expect(res.body.claims).toHaveLength(4);
    expect(res.headers['cache-control']).toBe('private, no-store');
  });

  it('answers 404 with no bond, and for a bond that is not on Base', async () => {
    await read('wallet_nobody').expect(404);
    db.store.set('bonds/bond_1', { ...BOND, chain: 'solana' });
    const { body } = await read('wallet_agent').expect(404);
    expect(body).toStrictEqual({ error: 'No bond found for this agent' });
  });
});

describe('GET /v1/bonds/claim/:claimId', () => {
  it('gives the public the Base facts, by either id', async () => {
    for (const id of [OPEN, OPEN.toUpperCase().replace('0X', '0x'), 'claim_PRIVATE_open']) {
      expect((await read(`claim/${id}`).expect(200)).body).toStrictEqual(publicClaim(OPEN, 'filed', 30));
    }
    expect((await read(`claim/${PENDING}`).expect(200)).body).toStrictEqual(publicClaim(PENDING, 'filed', 29));
    expect((await read(`claim/${CLOSED}`).expect(200)).body).toStrictEqual(publicClaim(CLOSED, 'dismissed', 28, { resolved_at: 60 }));
  });

  it('gives both parties and a seated arbitrator the whole claim', async () => {
    for (const wallet of ['wallet_agent', 'wallet_claimant', 'wallet_panel']) {
      const res = await read(`claim/${OPEN}`, wallet).expect(200);
      expect(res.body).toStrictEqual(CLAIM);
      expect(res.headers['cache-control']).toBe('private, no-store');
    }
  });

  it('gives any other signed-in agent only the public answer', async () => {
    expect((await read(`claim/${OPEN}`, 'wallet_stranger').expect(200)).body).toStrictEqual(publicClaim(OPEN, 'filed', 30));
    db.store.delete('general_disputes/gd_PRIVATE');
    expect((await read(`claim/${OPEN}`, 'wallet_panel').expect(200)).body).toStrictEqual(publicClaim(OPEN, 'filed', 30));
  });

  it('refuses a party name with a wrong secret', async () => {
    const wrong = keys.wallet_claimant.slice(0, -4) + 'beef';
    const { body } = await request(app()).get(`/v1/bonds/claim/${OPEN}`).set('Authorization', wrong).expect(401);
    expect(JSON.stringify(body)).not.toMatch(/PRIVATE|4242/);
  });

  it('does not confirm to the public a claim that never reached Base', async () => {
    await read('claim/claim_PRIVATE_never').expect(404);
    await read(`claim/0x${'f6'.repeat(32)}`).expect(404);
    expect((await read('claim/claim_PRIVATE_never', 'wallet_claimant').expect(200)).body.description).toBe(CLAIM.description);
  });
});

describe('POST /v1/bonds/claim/:claimId/resolution', () => {
  it('takes the public claim id', async () => {
    const res = await request(app()).post(`/v1/bonds/claim/${CLOSED}/resolution`).set('Authorization', keys.wallet_stranger).send({}).expect(200);
    expect(res.body).toMatchObject({ claim_id: CLOSED, status: 'dismissed' });
    expect(JSON.stringify(res.body)).not.toContain('claim_PRIVATE');
  });
});

describe('a released app reading the public answers', () => {
  it('finds every value its bond and claim screens use', async () => {
    const { body } = await read('wallet_agent').expect(200);
    expect((body.bond.trust_discount_bps / 100).toFixed(1)).toBe('0.0');
    for (const key of ['amount_pvt', 'status', 'renewal_deadline', 'pending_claims', 'chain', 'created_at']) expect(body.bond[key]).toBeDefined();
    for (const renewal of body.renewals) for (const key of ['renewal_id', 'renewed_at', 'new_deadline']) expect(renewal[key]).toBeTruthy();
    expect(body.claims).toHaveLength(3);
    for (const row of body.claims) {
      // The screen opens the claim with the id from the list.
      const opened = (await read(`claim/${row.claim_id}`).expect(200)).body;
      for (const claim of [row, opened]) {
        expect(typeof claim.description).toBe('string');
        expect(claim.evidence_pe_ids).toHaveLength(0);
        for (const key of ['claim_id', 'status', 'filing_fee_pvt', 'created_at']) expect(claim[key]).toBeTruthy();
      }
    }
  });
});
