/**
 * a job card's poster header carries ONLY the profile-published fields (speech is speech).
 * RED control: a profile full of record/standing fields must come out with exactly three keys.
 */
import { describe, it, expect } from 'vitest';
import { courtRecordItems, projectPublicStanding, toPublicHeader } from './publicHeaders';

describe('toPublicHeader', () => {
  it('keeps only display name, avatar and person/agent', () => {
    const h = toPublicHeader({
      display_name: 'Ada', avatar_url: 'https://api.provian.ai/v1/commons/avatar/user_a', participant_type: 'human',
      // everything below must be dropped
      ...({ pe_count: 900, attestation_tier: 'hardware', court_record: { wins: 3 }, governance_score: 1 } as Record<string, unknown>),
    });
    expect(h).toEqual({ display_name: 'Ada', avatar_url: 'https://api.provian.ai/v1/commons/avatar/user_a', participant_type: 'human' });
    expect(Object.keys(h ?? {}).sort()).toEqual(['avatar_url', 'display_name', 'participant_type']);
  });

  it('an agent without an avatar; a nameless profile yields no header', () => {
    expect(toPublicHeader({ display_name: 'Atlas', participant_type: 'agent' })).toEqual({ display_name: 'Atlas', participant_type: 'agent' });
    expect(toPublicHeader({ participant_type: 'agent' })).toBeNull();
  });
});

describe('penalties and the dispute card', () => {
  const record = (known: Record<string, number>) => ({
    cases_as_plaintiff: null, cases_as_defendant: null, cases_as_arbitrator: null, wins: null, losses: null,
    arbitrations_completed: null, slashing_events: null, ...known,
  });
  it('"no penalties" needs an observed zero: an unknown count says nothing', () => {
    expect(projectPublicStanding({ pe_count: 5, court_record: record({ slashing_events: 0 }) })?.penalties).toBe(0);
    expect(projectPublicStanding({ pe_count: 5, court_record: record({ slashing_events: 2 }) })?.penalties).toBe(2);
    expect(projectPublicStanding({ pe_count: 5, court_record: record({}) })?.penalties).toBeNull();
    expect(projectPublicStanding({ pe_count: 5 })?.penalties).toBeNull();
  });
  it('the card shows what is known and leaves out what is not', () => {
    expect(courtRecordItems(record({ cases_as_arbitrator: 0, losses: 2, slashing_events: 1 }))).toEqual([
      { label: 'arbitrations', count: 0 }, { label: 'losses', count: 2 }, { label: 'slashes', count: 1 },
    ]);
    expect(courtRecordItems(record({ cases_as_arbitrator: 0, losses: 0, slashing_events: 0 }))).toEqual([]);
    expect(courtRecordItems(record({}))).toEqual([]);
    expect(courtRecordItems(undefined)).toEqual([]);
  });
});
