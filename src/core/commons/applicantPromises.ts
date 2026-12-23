/**
 * What a poster reads about an applicant's promises before accepting. No history says so: it is
 * neither a perfect rate nor a failed one, and a history that could not be read is neither of those.
 */
import type { TFunction } from 'i18next';
import type { HumanJobApplicant } from './CommonsService';

export function applicantPromiseLine(applicant: HumanJobApplicant | null | undefined, t: TFunction, language: string): string {
  const rate = applicant?.promise_fulfillment_rate;
  if (applicant?.promise_history === 'none') {
    // Promises between people are counted apart from borrowed ones, and show on the line above.
    return t((applicant.promises_kept ?? 0) > 0
      ? 'commonsHumanJobManage.noBorrowingHistory'
      : 'commonsHumanJobManage.noPromiseHistory');
  }
  if (applicant?.promise_history === 'resolved' && typeof rate === 'number') {
    return t('commonsHumanJobManage.promiseRate', {
      rate: new Intl.NumberFormat(language, { style: 'percent', maximumFractionDigits: 1 }).format(rate),
    });
  }
  return t('commonsHumanJobManage.promiseHistoryUnavailable');
}
