import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { auditContrast, formatContrastFailures } from './contrast';
import { auditControlNames, formatControlNameFailures } from './control-names';
import { auditNonText } from './nontext';
import { NONTEXT_BASELINE } from './nontext-baseline';
import { assertThisLab } from './identity';

export const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/** A phone-width viewport, for the WCAG 1.4.10 reflow half of the gate. */
export const NARROW = { width: 380, height: 800 };
/**
 * A HEADROOM probe, deliberately narrower than the 320 CSS px WCAG 1.4.10 asks
 * for. Scanning AT 320 does not work: a sibling lab in this batch shipped a
 * defect whose min-content floor was 318px, so it fit at 320 and failed at 380
 * only once Linux font metrics in CI inflated it — a single-width check cannot
 * see a floor sitting just under that width. 280 asserts the floor is low
 * enough that no font-metric delta can push it back over 320.
 */
export const REFLOW = { width: 280, height: 800 };

/**
 * Shared machinery for the WCAG gate.
 *
 * Five rules govern everything here, and each one corrects something the gate
 * this replaces did:
 *
 *  1. NOTHING IS INJECTED INTO THE PAGE BEFORE A SCAN. The old spec pushed
 *     `animation:none!important; transition:none!important` through
 *     `addStyleTag`. That BYPASSES this lab's own
 *     `@media (prefers-reduced-motion: reduce)` block instead of exercising it,
 *     so the one rendering a reduced-motion reader actually gets — `.reveal`
 *     with its animation cancelled by the stylesheet's own rule — was never
 *     once the rendering that got scanned. This gate sets the
 *     preference through `emulateMedia`, asserts from inside the page that it
 *     took effect (`test.use({ reducedMotion })` silently does nothing on
 *     Playwright 1.61.1), and injects nothing.
 *
 *  2. IT FORCED EVERY PANEL VISIBLE FROM SCRIPT. The old drive stripped every
 *     `[hidden]` attribute and set every `<details>.open` by JS before its only
 *     scan. Stripping `hidden` puts all seven act panels on screen AT ONCE — a
 *     rendering no reader can reach and axe then scans instead of the real one
 *     — and script-opening the disclosures means the SHUT state, which is what
 *     every reader arrives at, was never scanned at all. This gate switches
 *     tabs by clicking them and opens each disclosure through its `<summary>`,
 *     which is the route a reader has, and scans before and after.
 *
 *  3. IT DROVE BLIND AND THEN THREW THE STATES AWAY. The old drive clicked
 *     every button whose label matched a regex, swallowed every failure with
 *     `.catch(() => {})`, waited a fixed 120ms per tab, and scanned ONCE at the
 *     end — so the dead-hop rendering, the REPLAY_DETECTED branch, the
 *     corrupted-payload panel and the builder's intermediate reveals were all
 *     overwritten before anything measured them, and a click that silently did
 *     nothing looked identical to one that worked. This drive names every
 *     control it touches, asserts a real completion signal after each, and
 *     scans after every step, at 1280 and at 380.
 *
 *  4. `violations` IS NOT THE WHOLE ORACLE. See `scan`. The surfaces that carry
 *     this lab's meaning — all four `.verdict-*` tones, all three `.pill`
 *     states, the `.callout-scope` and `.callout-neg` panels, the three
 *     `.hopnode` states and the shared top bar's `color-mix()` ink — are all
 *     `color-mix()` fills axe files under `incomplete` rather than judging. So
 *     is an `aria-label` on a role-less element.
 *
 *  5. IT HAD NO REFLOW, NON-TEXT-CONTRAST OR GENERATED-CONTENT ORACLE. The old
 *     spec hand-rolled one luminance check over two input selectors, reading
 *     the DECLARED `border-top-color` and `background-color` — blind to
 *     `color-mix()`, to composited backdrops, to every `.btn`, `.tab-btn`,
 *     `.check-opt`, `.hopnode` and `.pill`, and to all states past first paint.
 *     `nontext.ts` replaces it with a measured oracle over every control at
 *     every driven state, and `expectNoHorizontalOverflow` adds the 1.4.10
 *     check axe has no rule for.
 */

/**
 * Wait for every running animation and transition to drain.
 *
 * Two rAFs are not enough. A transition sampled mid-flight has a colour that
 * exists in no state of the page, and axe will happily report it: elsewhere in
 * this fleet that produced a phantom 2.00:1 failure on a button whose settled
 * ratio is 9:1. Transitions also drain in waves rather than in one batch, so a
 * poll for "nothing running right now" can exit through a gap between waves —
 * hence six consecutive quiet frames rather than one.
 *
 * Bounded three ways, because a gate that can hang is a gate nobody runs:
 * animations that never finish (`iterations: Infinity`) are excluded from the
 * quiescence test rather than waited on, a wall-clock budget inside the page
 * gives up and proceeds, and Playwright's own timeout is the backstop.
 *
 * Under the reduced motion this gate asserts, `style.css`'s reduced-motion
 * block cancels the `.reveal` animation and every transition, so
 * `getAnimations()` is normally empty and this returns on the sixth frame. It
 * stays because the shared top bar's `.cl-btn` transitions are declared
 * OUTSIDE the lab's `@media` block — `* { transition: none !important }` wins
 * today, but that is a property of the current stylesheet, not of the page.
 */
export async function settle(page: Page, budgetMs = 4000): Promise<void> {
  await page.waitForFunction(
    (budget: number) => {
      const w = window as unknown as { __quietFrames?: number; __settleStart?: number | undefined };
      if (w.__settleStart === undefined) w.__settleStart = performance.now();
      const done = (): boolean => {
        w.__quietFrames = 0;
        w.__settleStart = undefined;
        return true;
      };
      const running = document.getAnimations().filter((a) => {
        if (a.playState !== 'running') return false;
        const timing = a.effect?.getComputedTiming?.();
        // An infinite decorative animation never drains; waiting on it hangs.
        return timing?.iterations !== Infinity;
      });
      w.__quietFrames = running.length === 0 ? (w.__quietFrames ?? 0) + 1 : 0;
      if (w.__quietFrames >= 6) return done();
      if (performance.now() - (w.__settleStart ?? 0) > budget) return done();
      return false;
    },
    budgetMs,
    { timeout: 20_000, polling: 'raf' }
  );
}

/**
 * Assert that reduced motion left the page visible, not merely un-animated.
 *
 * The failure mode this guards against is an element whose only route to its
 * visible state is an animation, in a stylesheet whose reduced-motion block
 * cancels that animation without restoring its end state — the element then
 * renders at `opacity: 0` for every reader with the preference set. This lab
 * has EXACTLY that shape: `@keyframes reveal` starts `from { opacity: 0 }`,
 * and every freshly rendered result card in every act rides it. The
 * reduced-motion block cancels it with `animation: none !important` AND
 * restates `opacity: 1` on `.reveal` — correct today, and this assertion is
 * what makes that a measurement rather than a reading.
 *
 * `aria-hidden` subtrees are excluded; what this lab hides is the verdict mark
 * beside its own words and the act number inside each tab — see `contrast.ts`.
 */
async function expectNotBlank(page: Page, label: string): Promise<void> {
  const invisible = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll('body *'))) {
      const own = Array.from(el.childNodes)
        .filter((n) => n.nodeType === Node.TEXT_NODE)
        .map((n) => n.textContent ?? '')
        .join('')
        .trim();
      if (!own) continue;
      // Deliberately hidden subtrees are not "blank", they are closed.
      if (!(el as HTMLElement).checkVisibility?.({ checkVisibilityCSS: true })) continue;
      if (el.closest('[aria-hidden="true"]')) continue;
      let effective = 1;
      let node: Element | null = el;
      while (node) {
        effective *= parseFloat(getComputedStyle(node).opacity);
        node = node.parentElement;
      }
      if (effective === 0) {
        out.push(`${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}`);
      }
    }
    return Array.from(new Set(out));
  });
  expect(invisible, `no visible text may render at opacity 0 in state: ${label}`).toEqual([]);
}

/**
 * Uncaught page errors and console errors, collected from the moment the page
 * is created. Six of the seven panels here render synchronously at first
 * activation, so a renderer that throws leaves that tabpanel EMPTY — and an
 * empty region is exactly what a scan reports as perfectly accessible. The
 * sixth, act 6, builds real Sphinx packets asynchronously, so a throw there
 * leaves a half-rendered panel instead. Attach before `boot`, assert after the
 * drive.
 */
export function watchPageErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console.error: ${m.text()}`);
  });
  return errors;
}

/**
 * Exactly one banner landmark.
 *
 * The shared `.cl-topbar` carries an explicit `role="banner"`. This lab's hero
 * IS a `<header class="cl-hero">` — the template's own markup — sitting
 * directly inside `#app`, which is a plain `<div>` and therefore not
 * sectioning content. So it WOULD imply a second banner, and the shared bar's
 * `dedupeBanner()` is what demotes it to `role="group"` at load. That makes
 * this assertion load-bearing rather than vacuous: it checks that a script in
 * `index.html` ran and did its job, which no static reading of the markup can
 * tell you.
 */
export async function assertSingleBanner(page: Page): Promise<void> {
  const banners = await page.evaluate(() => {
    const scoped = new Set(['MAIN', 'ARTICLE', 'ASIDE', 'NAV', 'SECTION']);
    const isBanner = (el: Element): boolean => {
      if (el.getAttribute('role') === 'banner') return true;
      if (el.tagName !== 'HEADER') return false;
      if (el.getAttribute('role')) return false; // explicit non-banner role wins
      for (let p = el.parentElement; p; p = p.parentElement) if (scoped.has(p.tagName)) return false;
      return true;
    };
    return [...document.querySelectorAll('header,[role="banner"]')].filter(isBanner).length;
  });
  expect(banners, 'exactly one banner landmark').toBe(1);
}

/**
 * List semantics survive their styling.
 *
 * This lab builds its failure-code reference as a `<div role="list">` holding
 * `<div role="listitem">` cards, because each card carries a pill and a
 * paragraph rather than plain list content. That is the shape
 * `aria-required-children` polices: an explicit `role="list"` on an EMPTY
 * element fails the day the renderer emits nothing, and an explicit
 * non-`list` role on a real `ul`/`ol` silently orphans every `<li>` under it.
 * Both are asserted. Roles are assigned through `el()`'s attribute map, so ask
 * the DOM rather than grepping the source.
 */
export async function assertListSemantics(page: Page): Promise<void> {
  const broken = await page.$$eval('ul[role], ol[role]', (els) =>
    els
      .filter((e) => e.getAttribute('role') !== 'list' || e.children.length === 0)
      .map(
        (e) =>
          `${e.tagName.toLowerCase()}[role=${e.getAttribute('role')}] with ${e.children.length} children`
      )
  );
  expect(
    broken,
    'an explicit non-list role on a list deletes its semantics; an empty role="list" fails aria-required-children'
  ).toEqual([]);
}

/**
 * Load the page in the only theme it has, with reduced motion actually in
 * effect, and assert the content every scan relies on is really on the page --
 * including the lab's DEFAULTS, which are never assumed.
 *
 * `test.use({ reducedMotion })` silently does nothing on Playwright 1.61.x, so
 * the emulation is applied imperatively BEFORE the navigation and then
 * *asserted* from inside the page. Nothing in this lab's JS branches on
 * `matchMedia`, but the CSS reduced-motion block is the only thing standing
 * between a scan and the mid-flight `reveal` opacity, so the assertion is the
 * difference between scanning the reduced-motion rendering and merely
 * believing we did.
 *
 * The theme is not seeded: this lab pins `data-theme="dark"` on `<html>` in
 * the markup AND stamps `localStorage.theme = 'dark'` from the head script
 * before first paint, with no toggle anywhere. Asserting the attribute is
 * therefore a real check that the head script and the markup agree, rather
 * than a check that a value we ourselves planted came back.
 *
 * The defaults are asserted at length because `main.ts` renders each act
 * LAZILY on first activation, and the Build act constructs a real Sphinx
 * packet at mount. A navigation that resolves proves nothing: a renderer that
 * threw would leave `#panel-build` empty, and an empty region is exactly what
 * a scan reports as perfectly accessible.
 */
export async function boot(page: Page, theme: 'dark'): Promise<void> {
  // A click on a control that never becomes actionable otherwise burns the
  // whole test timeout and reports nothing useful. 20s turns that silent hang
  // into a named failure naming the locator.
  page.setDefaultTimeout(20_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  /* Not page.goto: a suite that navigates and starts asserting cannot
   * tell this lab's server from anyone else's. See e2e/identity.ts. */
  await assertThisLab(page, '.');
  expect(
    await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches),
    'reduced-motion emulation must actually be in effect'
  ).toBe(true);
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
  expect(
    await page.evaluate(() => {
      try {
        return localStorage.getItem('theme');
      } catch {
        return null;
      }
    }),
    "the head script's anti-flash stamp must agree with the markup"
  ).toBe('dark');
  await assertSingleBanner(page);
  await assertListSemantics(page);

  // -- The page really rendered -------------------------------------------
  await expect(page.locator('main')).toHaveCount(1);
  await expect(page.locator('h1')).toHaveCount(1);
  await expect(page.locator('.tab-btn')).toHaveCount(8);

  // The shared skip link points at an id that exists. axe's skip-link rule is
  // best-practice, not WCAG-tagged, so `withTags` never runs it -- a skip link
  // aimed at a missing element is exactly the kind of thing a green axe run
  // says nothing about.
  await expect(page.locator('a.cl-skip-link')).toHaveAttribute('href', '#app');
  await expect(page.locator('#app')).toHaveCount(1);

  // Dark is the only theme, so the page must carry no theme control at all --
  // not the shared bar's, which was removed fleet-wide, and not a lab-local
  // one. The shared CSS hides any lab toggle with `display:none !important`,
  // which would leave a dead-but-known element; asserting the count at zero
  // catches the day one is added without going through that list.
  await expect(
    page.locator('#theme-toggle, #themeToggle, .theme-toggle, .theme-toggle-btn, [data-theme-toggle]')
  ).toHaveCount(0);

  // -- The arrival state: act 1 active, six acts unrendered ----------------
  // `renderBuild` builds a real packet at mount and parks the stepper at step
  // 0. The Challenge has its own tests in challenge.spec.ts.
  // The other six panels are lazily rendered: hidden AND EMPTY until their
  // tab is first activated -- asserted, because "empty" is this lab's tell
  // that a renderer threw (see `watchPageErrors`).
  await expect(page.locator('#build-progress')).toHaveText('Step 0 / 3');
  await expect(page.locator('#panel-build .hopnode')).toHaveCount(3);
  await expect(page.locator('#panel-build .verdict-info')).toContainText('The packet has been built');
  await expect(page.getByRole('button', { name: 'Next ›' })).toBeEnabled();
  await expect(page.getByRole('button', { name: '‹ Back' })).toBeDisabled();
  for (const id of ['peel', 'length', 'replay', 'tagging', 'timing', 'leak']) {
    await expect(page.locator(`#panel-${id}`)).toBeHidden();
    await expect(page.locator(`#panel-${id}`)).toBeEmpty();
  }

  // -- Every shipped control default ---------------------------------------
  await expect(page.locator('#build-msg')).toHaveValue('the pool flushes at midnight');
  await expect(page.getByRole('tab', { name: /Build a path/ })).toHaveAttribute(
    'aria-selected',
    'true'
  );

  // -- Disclosures ship shut ------------------------------------------------
  // The learner check, the failure-code reference and the parameters panel all
  // arrive closed; the retired template gate opened every one from script
  // before its only scan, so the state every reader actually arrives at was
  // never scanned.
  await expect(page.locator('details[open]')).toHaveCount(0);
  await expect(page.locator('details:not(#challenge *)')).toHaveCount(3);

  await settle(page);
  await expectNotBlank(page, 'first paint');
}

/**
 * Assert the page does not require horizontal scrolling.
 *
 * WCAG 1.4.10 (Reflow, AA). axe has no rule for this at all. This lab's long
 * values are 64-byte hex runs — every `.field-value` and `.eq-derivation`
 * relies on `overflow-wrap: anywhere` instead of a scroll region, and the
 * `.sig-pair` grid collapses to one column at 640px — so the shapes at risk
 * are a new unwrapped `<code>` run or a grid item whose automatic minimum size
 * is the min-content of a 128-char line. At 380px that is precisely what this
 * check exists to catch.
 */
export async function expectNoHorizontalOverflow(page: Page, label: string): Promise<void> {
  const overflow = await page.evaluate(() => {
    const doc = document.documentElement;
    if (doc.scrollWidth <= doc.clientWidth) return null;

    // Only elements that actually push the DOCUMENT sideways are culprits. A
    // wide box inside an `overflow: auto` wrapper has a huge bounding rect but
    // is clipped by its scroller and contributes nothing to the document's
    // scroll width — naming it sends you off fixing the wrong element.
    const clipped = (el: Element): boolean => {
      // An absolutely positioned box is clipped by its CONTAINING BLOCK, not by
      // the nearest scroller, so skip ancestors that do not establish one.
      const pos = getComputedStyle(el).position;
      if (pos === 'fixed') return false;
      let needPositioned = pos === 'absolute';
      let n = el.parentElement;
      while (n && n !== doc) {
        const style = getComputedStyle(n);
        if (needPositioned) {
          if (
            style.position === 'static' &&
            style.transform === 'none' &&
            style.filter === 'none' &&
            style.perspective === 'none' &&
            !style.contain.includes('paint') &&
            !style.contain.includes('layout')
          ) {
            n = n.parentElement;
            continue;
          }
          needPositioned = false;
        }
        const ox = style.overflowX;
        if (ox === 'auto' || ox === 'scroll' || ox === 'hidden' || ox === 'clip') return true;
        n = n.parentElement;
      }
      return false;
    };

    const over = Array.from(document.querySelectorAll('body *'))
      .map((el) => ({ el, r: el.getBoundingClientRect() }))
      .filter((x) => x.r.width > 0 && x.r.right > doc.clientWidth + 1)
      .sort((a, b) => b.r.right - a.r.right);
    const widest = over.filter((x) => !clipped(x.el))[0] ?? over[0];
    return {
      scrollWidth: doc.scrollWidth,
      clientWidth: doc.clientWidth,
      widest: widest
        ? `${clipped(widest.el) ? '[clipped] ' : ''}${widest.el.tagName.toLowerCase()}${widest.el.id ? '#' + widest.el.id : ''}` +
          `${widest.el.getAttribute('class') ? '.' + widest.el.getAttribute('class')!.trim().split(/\s+/).join('.') : ''}` +
          ` @${Math.round(widest.r.width)}px right=${Math.round(widest.r.right)}`
        : '(none identified)',
    };
  });
  expect(overflow, `page must not scroll horizontally in state: ${label}`).toBeNull();
}

/**
 * Every scrolling container must be operable from the keyboard (WCAG 2.1.1).
 * If it holds no focusable content it needs `tabindex="0"`, so it becomes a
 * focus target arrow keys can then scroll.
 *
 * This lab currently avoids scrollers on purpose — long hex wraps via
 * `overflow-wrap: anywhere` — so the assertion is usually vacuous here. It
 * runs at every state anyway, because the requirement MATERIALISES the moment
 * someone reaches for `overflow-x: auto` on a wide value or table (the
 * stylesheet already carries an unused `.table-wrap` rule inviting exactly
 * that), and a scroller born without a keyboard route is invisible to axe.
 */
export async function expectScrollersReachable(page: Page, label: string): Promise<void> {
  const unreachable = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';
    return Array.from(document.querySelectorAll<HTMLElement>('body *'))
      .filter((el) => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
      .filter((el) => {
        const cs = getComputedStyle(el);
        return ['auto', 'scroll'].includes(cs.overflowX) || ['auto', 'scroll'].includes(cs.overflowY);
      })
      .filter((el) => el.tabIndex < 0 && !el.querySelector(FOCUSABLE))
      .map(
        (el) =>
          `${el.tagName.toLowerCase()}.${(el.getAttribute('class') ?? '').trim()}` +
          ` (${el.scrollWidth}x${el.scrollHeight} in ${el.clientWidth}x${el.clientHeight})`
      );
  });
  expect(
    Array.from(new Set(unreachable)),
    `scrolling regions with no keyboard route in state: ${label}`
  ).toEqual([]);
}

/**
 * Nothing may be focusable while it paints nothing (WCAG 2.4.3 / 2.4.7).
 *
 * `opacity: 0` with `pointer-events: none` is NOT hiding: the element keeps
 * `tabIndex: 0`, so a keyboard reader tabs to a control that is not on screen
 * and the focus ring lands nowhere. `display: none` and `visibility: hidden`
 * DO remove an element from the tab order, so those are skipped rather than
 * flagged — the failure is specifically the invisible-but-tabbable pair. The
 * `hidden` act panels here take the `display: none` route
 * (`.tab-panel[hidden] { display: none }`), which is why six acts' worth of
 * buttons are legitimately absent from the tab order.
 *
 * Off-screen-but-focusable is the WCAG-sanctioned skip-link idiom and is
 * deliberately not flagged: the shared skip link parks at `top:-3rem` with
 * full opacity and slides in on focus. The drive scans it focused.
 */
export async function expectNoInvisibleFocusTargets(page: Page, label: string): Promise<void> {
  const bad = await page.evaluate(() => {
    const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll<HTMLElement>(FOCUSABLE))) {
      if (el.tabIndex < 0) continue;
      // display:none / visibility:hidden already remove it from the tab order.
      if (!el.checkVisibility?.({ checkVisibilityCSS: true })) continue;
      let effective = 1;
      for (let n: Element | null = el; n; n = n.parentElement) {
        effective *= parseFloat(getComputedStyle(n).opacity);
      }
      const r = el.getBoundingClientRect();
      if (effective !== 0 && r.width > 0 && r.height > 0) continue;
      // Confirm it really is reachable rather than inferring it.
      const before = document.activeElement;
      el.focus();
      const took = document.activeElement === el;
      (before as HTMLElement | null)?.focus?.();
      if (took) {
        out.push(
          `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}.${(el.getAttribute('class') ?? '').trim()}` +
            ` (opacity ${effective}, ${Math.round(r.width)}x${Math.round(r.height)})`
        );
      }
    }
    return Array.from(new Set(out));
  });
  expect(bad, `focusable elements that paint nothing in state: ${label}`).toEqual([]);
}

/**
 * When `A11Y_COLLECT` is set, `scan` records failures instead of throwing.
 *
 * A strict gate reports the first failing assertion in the first failing state
 * and stops, so a page with defects in several states needs one full run per
 * defect to enumerate them. The collection pass turns that into a single run.
 * It is a debugging aid only: `A11Y_COLLECT` is never set in CI, and a run
 * with it set prints every finding as it happens and then fails at the end, so
 * a green collection run cannot be mistaken for a green gate.
 */
const COLLECTING = !!process.env.A11Y_COLLECT;
const collected: string[] = [];

function record(entry: string): void {
  collected.push(entry);
  // Printed as it happens, not only at the end: a hard assertion later in the
  // drive would otherwise abort the test before anything collected so far was
  // ever shown.
  console.log(`\n[A11Y_COLLECT #${collected.length}] ${entry}`);
}

export function softExpect(actual: unknown, message: string, expected: unknown): void {
  if (!COLLECTING) {
    expect(actual, message).toEqual(expected);
    return;
  }
  try {
    expect(actual, message).toEqual(expected);
  } catch {
    record(`${message}\n  ${JSON.stringify(actual, null, 2)}`);
  }
}

/**
 * Fail the test if the collection pass recorded anything. Without this a
 * collection run would end green, and a green collection run is
 * indistinguishable from a green gate — which is the exact confusion the whole
 * exercise exists to remove.
 */
export function reportCollected(): void {
  if (!COLLECTING) return;
  expect(collected, `A11Y_COLLECT recorded ${collected.length} failure(s)`).toEqual([]);
}

async function soft(fn: () => Promise<void>): Promise<void> {
  if (!COLLECTING) return fn();
  try {
    await fn();
  } catch (e) {
    // Generous, not 900: a truncated oracle dump is how a second and third
    // finding in the same state get missed on a collection pass.
    record(String(e).slice(0, 6000));
  }
}

/**
 * WCAG 1.4.11 and generated content, ratcheted against a per-repo baseline.
 *
 * Neither class has ANY other oracle: axe has no rule for non-text contrast,
 * and the arithmetic text walk cannot reach a control's boundary or a
 * `::before` glyph, because a pseudo-element is not an element and owns no
 * text node.
 *
 * IT IS CALLED FROM `scan()`, deliberately and not by accident. Fleet-wide
 * this oracle had been called from inside a soft wrapper AFTER its
 * `if (!COLLECTING) return` guard — so in a strict run, which is every run in
 * CI and every run anyone reads as a pass, the guard returned first and
 * `nontext.ts` never executed at all. Thirteen repos certified themselves
 * clean on an oracle that had never looked. Calling it here means it runs at
 * every driven state, including `:hover`, and this repo's baseline was
 * captured by that live path.
 *
 * A check that merely logs is not a gate, so it ratchets: anything NOT in the
 * baseline fails, anything in the baseline that got WORSE fails, and anything
 * in the baseline that has been FIXED fails until its entry is deleted. That
 * last rule is what stops the allowlist becoming a permanent exemption.
 */
const nonTextSeen = new Set<string>();

export async function expectNoNewNonTextFailures(page: Page, label: string): Promise<void> {
  const found = await auditNonText(page);
  // Capture mode: emit every finding and assert nothing, so a baseline can be
  // generated by the SAME path that checks it.
  if (process.env.NT_BASELINE_CAPTURE) {
    for (const f of found) {
      console.log(`NTCAP|${f.kind}|${f.selector}|${f.ratio}|${f.required}|${/POSITIONED/.test(f.detail)}`);
    }
    return;
  }
  const problems: string[] = [];
  for (const f of found) {
    const key = `${f.kind}|${f.selector}`;
    nonTextSeen.add(key);
    const base = NONTEXT_BASELINE[key];
    if (!base) {
      problems.push(`NEW ${f.ratio}:1 (needs ${f.required}:1) [${f.kind}] ${f.selector} — ${f.detail}`);
    } else if (f.ratio < base.ratio - 0.01) {
      problems.push(`WORSE ${f.selector}: ${f.ratio}:1, baseline recorded ${base.ratio}:1`);
    }
  }
  expect(problems, `new or worsened non-text contrast in state: ${label}`).toEqual([]);
}

/**
 * Fail if a baselined finding never appeared during the whole drive.
 *
 * It has either been fixed — in which case delete the entry, which is the
 * point — or the drive stopped reaching the state that shows it, which is a
 * coverage regression worth knowing about. Call once, after `driveAllStates`.
 */
export function expectBaselineNotStale(): void {
  const unseen = Object.keys(NONTEXT_BASELINE).filter((k) => !nonTextSeen.has(k));
  expect(
    unseen,
    'baselined non-text findings that no longer appear — delete them from nontext-baseline.ts (or restore the drive state that showed them)'
  ).toEqual([]);
}

/**
 * Scan the page as it currently stands.
 *
 * Nine assertions, because axe's `violations` array alone is not a complete
 * oracle:
 *
 *  - reduced-motion end state — see `expectNotBlank`.
 *  - `violations` — the usual WCAG A/AA rule failures, plus four landmark
 *    best-practice rules `withTags` does not run on its own.
 *  - `incomplete` — axe's "could not decide" bucket, which never reaches the
 *    violations array. The one rule id allowed to remain incomplete is
 *    `color-contrast`, and only because the next assertion computes those
 *    ratios arithmetically — which matters here because the surfaces carrying
 *    this lab's meaning are `color-mix()` fills axe cannot resolve: all four
 *    verdict tones, all three pill states, the scope and negative-claim
 *    callouts, the three hopnode states, `.btn-danger`, the hero aside and the
 *    shared bar's ink. Everything else in that bucket is a real result axe
 *    simply could not finish — including `aria-prohibited-attr`, which is
 *    where an `aria-label` on a role-less element hides. This page leans on
 *    getting that right: the byte histogram, the routing-block composition bar
 *    and the entropy meter are `role="img"` elements whose `aria-label`
 *    carries the numbers a sighted reader takes off the bars, and both
 *    `.table-wrap` scrollers are `role="region"` with a label. Drop any of
 *    those roles and the label is silently discarded.
 *  - arithmetic contrast — composite-aware WCAG 1.4.3 over every text node.
 *  - the same walk over `aria-hidden` content with the exemption lifted —
 *    SC 1.4.3 is about what a reader SEES; see `contrast.ts` for what this
 *    lab hides and why it is measured anyway.
 *  - non-text contrast and generated content — SC 1.4.11, ratcheted; see
 *    `expectNoNewNonTextFailures`. This is the only oracle that judges a
 *    control's boundary against the surface OUTSIDE it.
 *  - keyboard reachability of scrolling regions — WCAG 2.1.1.
 *  - no focusable element that paints nothing — WCAG 2.4.3/2.4.7.
 *  - reflow — WCAG 1.4.10, which axe has no rule for at all.
 */
export async function scan(page: Page, label: string): Promise<void> {
  await settle(page);
  await expectNotBlank(page, label);
  // TWO axe runs, deliberately, and this is not a style choice.
  //
  // `AxeBuilder.withTags()` and `AxeBuilder.withRules()` both write the same
  // `options.runOnly` field, so the second call SILENTLY REPLACES the first —
  // the axe-core/playwright source says so in as many words on `withRules`
  // ("Cannot be used with AxeBuilder#withTags"). Chained as
  // `.withTags(TAGS).withRules([...4 landmark rules])`, axe runs those FOUR
  // best-practice rules and NOT ONE WCAG RULE, while a green result reads
  // exactly like a full A/AA pass. For scale, `withTags(TAGS)` selects 69 of
  // axe-core 4.12's 105 rule definitions; the chained form executes 4.
  //
  // The landmark four are still wanted because they are best-practice rather
  // than WCAG-tagged, so `withTags` alone does not reach them — and this page
  // has exactly the shape they catch: a sticky `<header role="banner">` above
  // a `<div id="app">` whose first child is ANOTHER `<header>` (the hero,
  // demoted to `role="group"` at load) holding an `<aside class="cl-hero-why">`,
  // plus three `<nav>`s (the shared actions, the exhibit strip's tablist
  // wrapper and Related demos), one `<main>` and a footer.
  const wcag = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const landmarks = await new AxeBuilder({ page })
    .withRules([
      'landmark-no-duplicate-banner',
      'landmark-unique',
      'landmark-one-main',
      'landmark-complementary-is-top-level',
    ])
    .analyze();
  const results = {
    violations: [...wcag.violations, ...landmarks.violations],
    incomplete: [...wcag.incomplete, ...landmarks.incomplete],
  };

  const violations = results.violations.map((v) => ({
    state: label,
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 8),
  }));
  softExpect(violations, `axe violations in state: ${label}`, []);

  // The `incomplete` bucket is asserted, not skimmed. `aria-prohibited-attr`
  // and `aria-required-children` appear ONLY here — never in `violations` — so
  // a gate that ignores this bucket cannot see either. Only `color-contrast`
  // is allowed to remain, and only because the arithmetic walk below judges
  // those ratios for real; no other rule is filtered out.
  const unexplainedIncomplete = results.incomplete
    .filter((v) => v.id !== 'color-contrast')
    .map((v) => ({
      state: label,
      id: v.id,
      nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 8),
    }));
  softExpect(unexplainedIncomplete, `axe incomplete results in state: ${label}`, []);

  const contrast = Array.from(new Set(formatContrastFailures(await auditContrast(page))));
  softExpect(contrast, `measured contrast failures in state: ${label}`, []);

  // axe's `label` rule accepts a bare `placeholder` as an accessible name, so a
  // deleted label can leave this gate green. See `control-names.ts`.
  const unnamed = formatControlNameFailures(await auditControlNames(page));
  softExpect(unnamed, `form controls named only by placeholder/title in state: ${label}`, []);

  // The aria-hidden walk, exemption lifted — axe skips this text entirely and
  // the default walk honours the same boundary, so this second call is the
  // ONLY thing that ever measures it. See `contrast.ts` for the inventory.
  const hiddenContrast = Array.from(
    new Set(
      formatContrastFailures(
        await auditContrast(page, '[aria-hidden="true"], [aria-hidden="true"] *', true)
      )
    )
  );
  softExpect(hiddenContrast, `measured aria-hidden contrast failures in state: ${label}`, []);

  await soft(() => expectNoNewNonTextFailures(page, label));
  await soft(() => expectScrollersReachable(page, label));
  await soft(() => expectNoInvisibleFocusTargets(page, label));
  await soft(() => expectNoHorizontalOverflow(page, label));
}

// -- The drive ---------------------------------------------------------------

/** Switch to an act by clicking its tab, and prove the switch happened. */
async function openTab(page: Page, name: RegExp, panelId: string): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator(panelId)).toBeVisible();
  await expect(page.locator(panelId)).not.toBeEmpty();
}

/** Open one `<details>` through its summary, the way a reader opens it. */
async function openDisclosure(page: Page, summaryText: RegExp): Promise<void> {
  const summary = page.locator('summary', { hasText: summaryText }).first();
  await summary.click();
  // Assert the OUTCOME, not the click: a <summary> whose <details> failed to
  // open looks identical to one that worked, and the whole point of driving the
  // real control is that the shut state and the open state both get scanned.
  await expect(summary.locator('xpath=..')).toHaveAttribute('open', '');
}

/**
 * Drive the lab through the states that render content, scanning each.
 *
 * Five things shape this drive:
 *
 *  - THE ARRIVAL STATE IS SCANNED FIRST, exactly as a reader gets it: act 1
 *    active with its stepper at zero, six acts hidden and unrendered, every
 *    disclosure shut. The retired template gate force-revealed all of it
 *    before its only scan.
 *
 *  - EVERY ACT IS RENDERED LAZILY, so a tab that is never clicked is a panel
 *    that is never even IN the DOM. Each of the seven is activated through its
 *    real tab button and scanned in its own driven states.
 *
 *  - EVERY FAILURE STATE. A packet that dies at a hop repaints that hop
 *    `.hopnode-dead` and prints a `.pill-bad` failure code; the second
 *    transmission of the same packet takes the REPLAY_DETECTED branch; the
 *    tagging act renders a corrupted-payload verdict beside an all-green one.
 *    None of these is reachable without breaking something on purpose, and on
 *    this fleet none of them had ever been scanned.
 *
 *  - HOVER IS A STATE, AND IT PERSISTS AFTER A CLICK. `:hover` stays on the
 *    element under the pointer after `page.click()` resolves, so it is the
 *    state a reader occupies the instant after pressing a button -- and
 *    `.tab-btn:hover`, `.btn:hover`, `.check-opt:hover` and `.cl-btn:hover`
 *    all repaint their fill or their border. Each is scanned explicitly.
 *
 *  - NO FIXED TIMEOUTS. Every wait is on a real DOM completion signal: a
 *    verdict appearing, a step counter, a failure pill, `aria-selected`, the
 *    entropy meter that act 6 only paints once its real packets are built.
 */
export async function driveAllStates(page: Page, theme: string): Promise<void> {
  const scanAt = (s: string): Promise<void> => scan(page, `${theme} / ${s}`);

  await scanAt('arrival: act 1 at step 0, six acts unrendered, disclosures shut');

  // -- The shared skip link, focused ---------------------------------------
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur?.());
  await page.keyboard.press('Tab');
  await expect(page.locator('a.cl-skip-link')).toBeFocused();
  await scanAt('the shared skip link focused, slid in from top:-3rem');

  // -- The page-level disclosures ------------------------------------------
  await openDisclosure(page, /Check yourself/);
  await scanAt('learner check open, unanswered');

  await page.getByRole('button', { name: 'The relay authenticated the whole packet.' }).click();
  await expect(page.locator('#app .pill-bad').first()).toContainText('Not quite');
  await scanAt('learner check answered wrong — the Not quite pill');

  await page.getByRole('button', { name: 'The routing block passed. Payload format is checked separately.' }).click();
  await expect(page.locator('#app .pill-ok').first()).toContainText('Correct');
  await scanAt('learner check answered right — the Correct pill');

  await openDisclosure(page, /ways a packet dies/);
  await expect(page.locator('[role="listitem"]')).toHaveCount(5);
  await scanAt('the failure-code reference open — all five codes as pills');

  await openDisclosure(page, /parameters this lab runs at/);
  await scanAt('the parameters disclosure open');

  // -- Act 1: Build a path --------------------------------------------------
  await page.getByRole('button', { name: 'Next ›' }).click();
  await expect(page.locator('#build-progress')).toHaveText('Step 1 / 3');
  await expect(page.locator('#panel-build .hopnode-active')).toHaveCount(1);
  await scanAt('Build: step 1 — the innermost layer being written');

  for (const step of [2, 3]) {
    await page.getByRole('button', { name: 'Next ›' }).click();
    await expect(page.locator('#build-progress')).toHaveText(`Step ${step} / 3`);
  }
  await expect(page.locator('#panel-build').getByRole('heading', { name: 'Header complete' })).toBeVisible();
  await expect(page.locator('#panel-build .verdict-pass')).toContainText('224 bytes');
  await expect(page.getByRole('button', { name: 'Next ›' })).toBeDisabled();
  await scanAt('Build: stepped to the end — header complete, Next disabled');

  // 6a00af6 retitled this from "Why the header is exactly (2r + 1)·κ bytes":
  // (2r + 1)·κ is the routing block, not the whole header, which also carries
  // the group element and the integrity tag.
  await openDisclosure(page, /Why the routing block is/);
  await scanAt('Build: the routing-block-size disclosure open');

  await page.getByRole('button', { name: '‹ Back' }).click();
  await expect(page.locator('#build-progress')).toHaveText('Step 2 / 3');
  await scanAt('Build: stepped back to layer 2');

  await page.fill('#build-msg', 'a different message entirely');
  await page.getByRole('button', { name: 'Build the packet' }).click();
  await expect(page.locator('#build-progress')).toHaveText('Step 0 / 3');
  await scanAt('Build: a fresh packet resets the stepper, still hovered');

  // -- Act 2: Peel ----------------------------------------------------------
  await openTab(page, /Peel/, '#panel-peel');
  await expect(page.locator('#peel-progress')).toContainText('no hop taken yet');
  await scanAt('Peel: at the sender, before any hop');

  await page.getByRole('button', { name: 'Peel one hop' }).click();
  await expect(page.locator('#peel-progress')).toHaveText('Hop 1 / 3: Mix A forwarded the packet.');
  await expect(page.locator('#panel-peel .verdict-pass')).toContainText('MAC verified');
  await expect(page.locator('#panel-peel .histo')).toHaveCount(1);
  await scanAt('Peel: hop 1 — the measurement panel, hex diff and byte histogram');

  await openDisclosure(page, /they share no bytes/);
  await scanAt('Peel: the shared-bytes disclosure open');

  await page.getByRole('button', { name: 'Peel one hop' }).click();
  await expect(page.locator('#peel-progress')).toHaveText('Hop 2 / 3: Mix B forwarded the packet.');
  await scanAt('Peel: hop 2');

  await page.getByRole('button', { name: 'Peel one hop' }).click();
  await expect(page.locator('#peel-progress')).toHaveText('Hop 3 / 3: Mix C delivered the sample. The identifier and 17 message bytes match.');
  await expect(page.getByRole('button', { name: 'Peel one hop' })).toBeDisabled();
  // 8488ca3 replaced the exit's "This was the exit" pass verdict with the
  // delivery itself: the heading, the delivery identifier, the recovered
  // message, and the note that the marker and length checks establish format
  // rather than authenticity. The last pass verdict in the panel is now the
  // MAC check, so assert the delivery block instead.
  await expect(page.locator('#peel-out')).toContainText('Routing completed at the exit');
  await expect(page.locator('#peel-out')).toContainText('Delivery identifier');
  await expect(page.locator('#peel-out')).toContainText('They do not authenticate the message.');
  await scanAt('Peel: the exit hop — the delivery block, the END marker branch');

  await page.getByRole('button', { name: 'New packet' }).click();
  await expect(page.locator('#peel-progress')).toContainText('no hop taken yet');

  // -- Act 3: Fixed length --------------------------------------------------
  await openTab(page, /Fixed length/, '#panel-length');
  await expect(page.locator('#panel-length .verdict-pass')).toContainText('3 hops');
  await scanAt('Length: the default three-hop path');

  await page.selectOption('#len-hops', '5');
  await expect(page.locator('#panel-length .verdict-pass')).toContainText('5 hops');
  await expect(page.locator('#panel-length .hopnode')).toHaveCount(5);
  await scanAt('Length: five hops — same header size, a longer filler');

  await page.selectOption('#len-hops', '1');
  await expect(page.locator('#panel-length .hopnode')).toHaveCount(1);
  await expect(page.locator('#panel-length .status-line').last()).toContainText('needs no filler');
  await scanAt('Length: one hop — the no-filler branch');

  await page.selectOption('#len-hops', '3');
  await openDisclosure(page, /filler recurrence/);
  await scanAt('Length: the filler-recurrence disclosure open');

  // -- Act 4: Replay --------------------------------------------------------
  await openTab(page, /Replay/, '#panel-replay');
  await expect(page.locator('#panel-replay .verdict-info')).toContainText('A fresh packet is ready');
  await scanAt('Replay: a fresh packet, nothing sent');

  await page.getByRole('button', { name: 'Send it' }).click();
  await expect(page.locator('#panel-replay .verdict-pass')).toContainText('Delivered through all three');
  await scanAt('Replay: first transmission delivered');

  await page.getByRole('button', { name: 'Send it' }).click();
  await expect(page.locator('#panel-replay .pill-bad').first()).toContainText('REPLAY_DETECTED');
  await expect(page.locator('#panel-replay .verdict-fail').first()).toContainText('already processed');
  await scanAt('Replay: second transmission refused — REPLAY_DETECTED');

  await page.getByRole('button', { name: /Forge a copy, then send the real one/ }).click();
  await expect(page.locator('#replay-forge-out .verdict-pass')).toContainText('delivered normally');
  await expect(page.locator('#replay-forge-out .pill-bad')).toHaveText('HMAC_FAIL');
  await scanAt('Replay: a forged copy refused, the genuine packet behind it delivered');

  await openDisclosure(page, /What exactly does a mix remember/);
  await scanAt('Replay: the seen-tag disclosure open');

  await page.getByRole('button', { name: /Clear every mix/ }).click();
  await expect(page.locator('#panel-replay .verdict-alarm')).toContainText('forgotten every tag');
  await scanAt('Replay: every mix’s memory cleared — the alarm state');

  // -- Act 5: Tagging -------------------------------------------------------
  await openTab(page, /Tagging/, '#panel-tagging');
  await expect(page.locator('#panel-tagging .verdict-fail').first()).toContainText('per-hop HMAC');
  await expect(page.locator('#panel-tagging .verdict-alarm').first()).toContainText('Every mix accepted it');
  await expect(page.locator('#panel-tagging .hopnode-dead')).toHaveCount(1);
  await scanAt('Tagging: header flip killed at hop 1 beside a payload flip nobody caught');

  await page.fill('#tag-payload-idx', '17');
  await page.fill('#tag-header-idx', '3');
  await page.getByRole('button', { name: 'Flip both and send' }).click();
  await expect(page.locator('#panel-tagging .hopnode-dead')).toHaveCount(1);
  await scanAt('Tagging: different byte offsets, same two outcomes');

  await openDisclosure(page, /how does the recipient know/);
  await scanAt('Tagging: the authenticity disclosure open');

  // -- Act 6: Timing correlation --------------------------------------------
  // The act builds REAL Sphinx packets on mount, so the wait is on the meter
  // it only paints once they exist -- not on a timeout.
  await openTab(page, /Timing correlation/, '#panel-timing');
  await expect(page.locator('#panel-timing .meter')).toBeVisible({ timeout: 90_000 });
  await expect(page.locator('#panel-timing .verdict-alarm')).toContainText('identifies a sender for every delivery');
  await expect(page.locator('#panel-timing .pill-ok').first()).toContainText('ALL PERFORMED PACKET CHECKS PASSED');
  await scanAt('Timing: one sender, immediate forwarding — all green and fully traced');

  await page.getByRole('button', { name: /eight senders, pool of 6/ }).click();
  await expect(page.locator('#panel-timing .verdict-info')).toBeVisible({ timeout: 120_000 });
  await scanAt('Timing: eight senders behind a pool mix — the ambiguous state');

  await openDisclosure(page, /How the entropy is computed/);
  await scanAt('Timing: the adversary-model disclosure open');

  await page.getByRole('button', { name: /one sender, immediate/ }).click();
  await expect(page.locator('#panel-timing .verdict-alarm')).toBeVisible({ timeout: 120_000 });
  await scanAt('Timing: back to the negative claim’s own fixture');

  // -- Act 7: Path length leak ---------------------------------------------
  // Mounts with one real three-hop packet under ZERO padding: the alarm
  // state, with the exit's decrypted block and its underlined run of zeros.
  await openTab(page, /Path length leak/, '#panel-leak');
  await expect(page.locator('#leak-out .verdict-pass')).toContainText('Delivered');
  await expect(page.locator('#leak-out .verdict-alarm')).toContainText('read the path length off the padding: 3');
  await expect(page.locator('#leak-out .hopnode')).toHaveCount(3);
  await scanAt('Leak: zero padding, three hops — the exit counts the run');

  await page.selectOption('#leak-hops', '1');
  await expect(page.locator('#leak-out .hopnode')).toHaveCount(1);
  await expect(page.locator('#leak-out .verdict-alarm')).toContainText('padding: 1');
  await scanAt('Leak: zero padding, one hop — the longest run, no filler');

  await page.selectOption('#leak-hops', '5');
  await page.selectOption('#leak-pad', 'random');
  await expect(page.locator('#leak-out .hopnode')).toHaveCount(5);
  await expect(page.locator('#leak-out .verdict-pass').last()).toContainText('No run to count');
  await expect(page.locator('#leak-out .verdict-alarm')).toHaveCount(0);
  await scanAt('Leak: random padding, five hops — delivered, nothing to count');

  await page.getByRole('button', { name: /Run \d+ packets in each mode/ }).click();
  await expect(page.locator('#leak-trials-table')).toBeVisible({ timeout: 120_000 });
  await expect(page.locator('#leak-trials-out .verdict-alarm')).toContainText('Zero padding');
  await expect(page.locator('#leak-trials-out .verdict-pass')).toContainText('Random padding');
  await scanAt('Leak: the trial table — every length recovered beside chance, button still hovered');

  await page.getByRole('button', { name: 'Mark it and deliver all three' }).click();
  await expect(page.locator('#leak-tag-table tbody tr')).toHaveCount(3);
  await expect(page.locator('#leak-tag-out .verdict-alarm')).toContainText('Exactly one arrival failed its check');
  await scanAt('Leak: one marked payload — the single failed integrity check');

  await openDisclosure(page, /What the fix costs/);
  await scanAt('Leak: the fix-cost disclosure open');

  await page.locator('#leak-pad').focus();
  await expect(page.locator('#leak-pad')).toBeFocused();
  await scanAt('Leak: the padding select focused');

  // Back to act 6 for the hover and focus states below, which name its controls.
  await openTab(page, /Timing correlation/, '#panel-timing');
  await expect(page.locator('#panel-timing .meter')).toBeVisible({ timeout: 90_000 });

  // -- Hover, which persists after a click ----------------------------------
  await page.getByRole('button', { name: 'Run the network' }).hover();
  await scanAt('a primary button hovered');

  await page.getByRole('tab', { name: /Peel/ }).hover();
  await scanAt('an inactive tab hovered — its surface repainted');

  await page.locator('.cl-topbar .cl-btn').first().hover();
  await scanAt('a shared top bar control hovered');

  // -- Focus rings on the controls that take them ---------------------------
  await page.locator('#tc-strategy').focus();
  await expect(page.locator('#tc-strategy')).toBeFocused();
  await scanAt('the custom select focused, showing its focus-visible outline');

  await page.locator('#tc-senders').focus();
  await scanAt('a range input focused');

  await page.getByRole('tab', { name: /Timing correlation/ }).focus();
  await scanAt('the active tab focused');
}
