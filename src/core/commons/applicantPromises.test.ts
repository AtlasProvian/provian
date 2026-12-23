import { describe, expect, it } from 'vitest';
import type { TFunction } from 'i18next';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import en from '../../i18n/locales/en.json';
import { applicantPromiseLine } from './applicantPromises';

const t = ((key: string, values: Record<string, string> = {}) => {
  const text = (en.commonsHumanJobManage as Record<string, string>)[key.split('.')[1]];
  return Object.entries(values).reduce((out, [name, value]) => out.replace(`{{${name}}}`, value), text);
}) as unknown as TFunction;
const line = (applicant: Parameters<typeof applicantPromiseLine>[0]) => applicantPromiseLine(applicant, t, 'en-US');

describe('what a poster reads about an applicant’s promises', () => {
  it('no history is named, never a percentage', () => {
    expect(line({ promise_history: 'none', promise_fulfillment_rate: null })).toBe('No promise history');
    expect(line({ promise_history: 'none', promise_fulfillment_rate: null, promises_kept: 4 })).toBe('No history of repaying borrowed promises');
  });
  it('a real rate is shown, 0% included, and one default never reads as 100%', () => {
    expect(line({ promise_history: 'resolved', promise_fulfillment_rate: 0 })).toBe('Borrowed promises repaid: 0%');
    expect(line({ promise_history: 'resolved', promise_fulfillment_rate: 0.999 })).toBe('Borrowed promises repaid: 99.9%');
    expect(line({ promise_history: 'resolved', promise_fulfillment_rate: 1 })).toBe('Borrowed promises repaid: 100%');
  });
  it('an unread history is not called none, whatever saved rate an older relay sends', () => {
    const unread = 'Promise history could not be read. Try again soon.';
    expect(line({ promise_history: 'unavailable' })).toBe(unread);
    expect(line({ promise_fulfillment_rate: 1 })).toBe(unread);
    expect(line(null)).toBe(unread);
  });
  it('sits on the applicant card, above Accept', () => {
    const screen = readFileSync(resolve(__dirname, '../../screens/Commons/CommonsHumanJobManage.tsx'), 'utf8');
    const shown = screen.indexOf('{applicantPromiseLine(app.applicant, t, i18n.language)}');
    expect(shown).toBeGreaterThan(0);
    expect(screen.indexOf('handleAccept(app.applicant_wallet_id')).toBeGreaterThan(shown);
  });
});
