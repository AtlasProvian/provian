import { describe, expect, it } from 'vitest';
import { evaluatePredicateLocally } from './humanPresentation';

const RATE = 'money.promise_fulfillment_rate_bps';
const ask = (field: string, op: 'gte' | 'lte', threshold: number, facts: Record<string, number>) =>
  evaluatePredicateLocally({ field, op, threshold }, facts);

describe('a promise rate question is answered before the burn', () => {
  it.each(['', '_30d', '_90d', '_365d'])('no history%s: the answer is no, at least and at most alike', (window) => {
    const facts = { [`money.promises_fulfilled${window}`]: 0, [`money.promises_defaulted${window}`]: 0 };
    expect(ask(`${RATE}${window}`, 'gte', 9500, facts)).toBe(false);
    expect(ask(`${RATE}${window}`, 'lte', 5000, facts)).toBe(false);
  });
  it('a rate missing for any other reason stays unknown, and a real rate is compared', () => {
    expect(ask(RATE, 'gte', 9500, {})).toBeNull();
    expect(ask(RATE, 'gte', 9500, { 'money.promises_fulfilled': 1, 'money.promises_defaulted': 0 })).toBeNull();
    expect(ask(RATE, 'gte', 9500, { 'money.promises_fulfilled_30d': 0, 'money.promises_defaulted_30d': 0 })).toBeNull();
    expect(ask(RATE, 'lte', 5000, { [RATE]: 0, 'money.promises_fulfilled': 0, 'money.promises_defaulted': 1 })).toBe(true);
  });
});
