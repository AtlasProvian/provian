import { describe, expect, it } from '@jest/globals';
import { ADVERSE_STANDING_TYPES } from '../pvt/actor-stats';
import { PE_CATEGORIES } from '../pvt/pe-weight-framework';
import { PRIVATE_OUTCOME_TYPES, publicActionTypes } from '../public-record/private-outcomes';
import { COURT_LOSS_TYPES, COURT_PENALTY_TYPES } from './live-record';

describe('every adverse event a proof counts is placed for the Commons court record', () => {
  // Adverse, but nothing was taken from the account and no Court ruled: these stay in its proofs.
  const NEITHER = [
    'bond_expired_processed', 'promise_defaulted', 'escrow_resolved', 'commons_challenge_resolved', 'gate_outcome_adverse',
  ];
  it('as a penalty, a loss or neither, once each', () => {
    const placed = [...COURT_PENALTY_TYPES, ...COURT_LOSS_TYPES, ...NEITHER];
    expect(placed.length).toBeGreaterThan(0);
    expect([...placed].sort()).toEqual([...ADVERSE_STANDING_TYPES].sort());
  });
});

describe('every off-chain Court and promise-dispute type is private', () => {
  it('a new general-dispute, evidence or broken-promise type must be placed here', () => {
    const named = Object.values(PE_CATEGORIES).flat().filter(type => /general_dispute|evidence_submitted|promise_(broken|disputed)/.test(type));
    expect(named).toHaveLength(5);
    expect([...PRIVATE_OUTCOME_TYPES].sort()).toEqual(named.sort());
    expect(Object.keys(publicActionTypes(Object.fromEntries(named.map(type => [type, 1]))))).toEqual(['other']);
  });
});
