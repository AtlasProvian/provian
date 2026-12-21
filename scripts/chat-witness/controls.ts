import type { Page } from './cdp';

type Target = { x: number; y: number; sel: string };

/** Only tap something the phone could actually hit. A textarea used for sizing may be offscreen. */
export function find(page: Page, selectors: readonly string[], editor = false): Promise<Target | null> {
  return page.evaluate(`(() => {
    if (${editor} && (document.readyState !== 'complete' || !window.__provianTurnWatch)) return null;
    for (const sel of ${JSON.stringify(selectors)}) {
      for (const el of document.querySelectorAll(sel)) {
        const r = el.getBoundingClientRect(), st = getComputedStyle(el);
        if (r.width <= 4 || r.height <= 4 || st.visibility !== 'visible' || st.opacity === '0' ||
            el.disabled || el.readOnly || el.getAttribute('aria-disabled') === 'true') continue;
        const x = r.left + r.width / 2, y = r.top + r.height / 2;
        if (el.contains(document.elementFromPoint(x, y))) return { x, y, sel };
      }
    }
    return null;
  })()`);
}

/** Allow the initial redirect and client-side editor replacement to finish before each tap. */
export async function waitForComposer(page: Page, selectors: readonly string[], timeout: number): Promise<Target | null> {
  const deadline = Date.now() + timeout;
  let previous: Target | null = null;
  let since = 0;
  while (Date.now() < deadline) {
    const current = await find(page, selectors, true).catch(() => null);
    if (!current || !previous || current.sel !== previous.sel ||
        Math.abs(current.x - previous.x) > 1 || Math.abs(current.y - previous.y) > 1) {
      since = Date.now();
      previous = current;
    } else if (Date.now() - since >= 1000) return current;
    await new Promise(r => setTimeout(r, 250));
  }
  return null;
}

/** Compare locally. Neither the draft nor the contents of any other field leave the page. */
export function focusedDraft(page: Page, selectors: readonly string[], expected: string): Promise<boolean> {
  return page.evaluate<boolean>(`(() => {
    const el = document.activeElement;
    if (!el || !el.matches(${JSON.stringify(selectors.join(','))}) || el.disabled || el.readOnly ||
        !(el.tagName === 'TEXTAREA' || el.isContentEditable)) return false;
    return (el.value ?? el.innerText ?? '').trim() === ${JSON.stringify(expected)};
  })()`).catch(() => false);
}

export function pageObstacle(page: Page): Promise<string | null> {
  return page.evaluate<string | null>(`(() => {
    if (/^just a moment/i.test(document.title) || document.querySelector('#challenge-running, #challenge-stage'))
      return 'provider browser verification screen before chat';
    return null;
  })()`).catch(() => null);
}
