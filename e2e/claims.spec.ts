import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { settle } from './gate';

/**
 * The claims suite: does the page tell the truth?
 *
 * The rule that makes these tests worth anything is that they COMPARE TWO
 * VALUES THE PAGE ITSELF PRINTED, or RE-DERIVE a claim from the page's raw
 * inputs by a different route than the source takes -- never assert against a
 * hardcoded string, and never recompute the same expression the source used.
 * A test that re-derives the source's own expression will happily agree with a
 * bug.
 *
 * Internal consistency alone is not enough either: a page can be consistently
 * wrong, and a mutation that corrupts the underlying maths is reported
 * consistently everywhere. So the mix below is deliberate:
 *
 *  - CROSS-CHECKS: the failure-code reference against the codes the acts
 *    actually emit; the hero's stated packet size against the size the length
 *    act prints; the entropy figure against the effective-set-size figure.
 *  - INDEPENDENT RE-DERIVATIONS: the Hamming distance recomputed IN THE TEST
 *    from the two hex dumps on screen, by parsing them and counting bits --
 *    a completely different route from `hammingDistance()` in the source;
 *    2^H recomputed from H; the filler length recomputed from the path length
 *    by the paper's formula rather than by the source's recurrence.
 *  - PARTS-SUM-TO-WHOLE: header + payload = packet; instructions + filler =
 *    the routing block.
 *  - RETIREMENT: changing an input clears the stale verdict.
 *  - A NO-OP GUARD: re-selecting the same value must NOT retire a fresh
 *    verdict.
 *
 * NEG-1 -- the negative claim the page prints in prose -- is an assertion
 * here, with act 6's one-sender fixture as its evidence. That is the point of
 * putting it in this file rather than in a document: a negative claim with an
 * evidence fixture IS a test.
 */

test('the learner check distinguishes the routing MAC and delivery format', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  const question = page.locator('details').filter({ hasText: 'what does a valid routing-block MAC establish?' });
  await question.locator('summary').press('Enter');
  const result = question.getByRole('status');
  await question.getByRole('button', { name: 'The relay authenticated the whole packet.' }).press('Enter');
  await expect(result).toContainText('The payload is outside that check.');
  const correct = question.getByRole('button', { name: 'The routing block passed. Payload format is checked separately.' });
  await correct.press('Enter');
  await expect(result).toContainText('Passing those format checks gives no evidence of who sent the message.');
  await expect(correct).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('details').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.getByRole('tab', { name: 'Peel', exact: true }).press('Enter');
  const step = page.getByRole('button', { name: 'Peel one hop' });
  for (let i = 0; i < 3; i++) await step.press('Enter');
  const output = page.locator('#peel-out');
  await expect(output).toContainText('MAC verified — this routing block passed the check');
  await expect(output).toContainText('all 17 message bytes match this sample');
  await expect(output).toContainText('They do not authenticate the message.');
});

test('Build preserves keyboard focus at both ends of the layer walkthrough', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 844 });
  await boot(page);
  await openAct(page, /Build a path/, '#panel-build');
  const build = page.locator('#panel-build');
  const message = 'Café\n🔐';
  const input = build.getByRole('textbox', { name: 'Message', exact: true });
  await input.fill(message);
  await expect(input).toHaveValue(message);
  await build.getByRole('button', { name: 'Build the packet' }).press('Enter');
  const next = build.getByRole('button', { name: /Next/ });
  const back = build.getByRole('button', { name: /Back/ });
  await next.focus();
  for (let i = 0; i < 3; i++) await page.keyboard.press('Enter');
  await expect(next).toBeDisabled();
  const result = build.getByRole('heading', { name: 'Header complete' });
  await expect(result).toBeFocused();
  await expect(result).toBeInViewport();
  await expect(build.getByText(`${Buffer.byteLength(message, 'utf8')} UTF-8 bytes`, { exact: true })).toBeVisible();

  await back.focus();
  for (let i = 0; i < 3; i++) await page.keyboard.press('Enter');
  await expect(back).toBeDisabled();
  await expect(next).toBeFocused();
  await expect(build.locator('#build-progress')).toHaveText('Step 0 / 3');
  await expect(result).toHaveCount(0);
  await page.keyboard.press('Enter');
  await expect(build.locator('#build-progress')).toHaveText('Step 1 / 3');
  const scan = await new AxeBuilder({ page }).include('#panel-build')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the introductory scope agrees with honest packet measurements', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 844 });
  await boot(page);
  const scope = page.getByRole('region', { name: 'What this does not prove' });
  await expect(scope.getByRole('link', { name: 'Read the 2024 Sphinx security analysis' }))
    .toHaveAttribute('href', 'https://doi.org/10.56553/popets-2024-0140');
  await expect(scope).toContainText('under Gap Diffie–Hellman');
  const intro = page.getByRole('region', { name: 'What this is' });
  await expect(intro).toContainText('the source and destination in exposed network headers');
  await expect(intro).toContainText('On the sender-to-first-mix link, the visible destination is the first relay.');
  await expect(intro.getByRole('link', { name: 'IETF privacy considerations for traffic analysis' }))
    .toHaveAttribute('href', 'https://www.rfc-editor.org/rfc/rfc6973.html#section-5.1.1');
  await expect(intro).toContainText('Individual bytes can still match after a wide-block change.');
  await expect(intro).toContainText('Passing those checks establishes format only.');
  await expect(page.getByRole('complementary', { name: 'Why it matters' })).toContainText('This lesson uses its own teaching profile.');
  const validation = page.locator('#packet-validation-scope');
  await expect(validation).toContainText('individual primitives against published reference values');
  await expect(validation).toContainText('Complete classroom packets are checked by building them, peeling each hop and comparing the recovered message.');
  await expect(validation.getByRole('link', { name: 'Lightning BOLT #4' }))
    .toHaveAttribute('href', 'https://github.com/lightning/bolts/blob/master/04-onion-routing.md#test-vector');

  await openAct(page, /Build a path/, '#panel-build');
  const build = page.locator('#panel-build');
  for (let i = 0; i < 3; i++) await build.getByRole('button', { name: /Next/ }).click();
  await expect(build.getByText(/Header complete/)).toBeVisible();
  await build.getByRole('textbox', { name: 'Message' }).fill('garden 🍋');
  await expect(build.getByText(/The Peel panel creates its own three-hop sample/)).toBeVisible();
  await expect(build.getByText(/Header complete/)).toHaveCount(0);
  await expect(build.getByRole('button', { name: /Next/ })).toBeDisabled();

  await openAct(page, /^Peel$/, '#panel-peel');
  const peel = page.locator('#panel-peel');
  const step = peel.getByRole('button', { name: 'Peel one hop' });
  await expect(peel.getByText('Recovered message')).toHaveCount(0);
  await step.focus();
  for (let i = 0; i < 3; i++) await page.keyboard.press('Enter');
  await expect(step).toBeDisabled();
  await expect(peel.getByRole('heading', { name: 'Routing completed at the exit' })).toBeFocused();
  await expect(peel.locator('dt:text-is("Recovered message") + dd')).toHaveText('meet at the docks');
  await expect(peel.getByText(/They do not authenticate the message/)).toBeVisible();
  await peel.getByRole('button', { name: 'New packet' }).click();
  await expect(peel.getByText('Recovered message')).toHaveCount(0);

  await openAct(page, /Fixed length/, '#panel-length');
  const lengthPanel = page.locator('#panel-length');
  const sizes = lengthPanel.locator('.verdict-pass');
  const path = lengthPanel.getByLabel('Path length', { exact: true });
  await expect(path.getByRole('option')).toHaveCount(5);
  await expect(lengthPanel).toContainText('This control offers paths from 1 to 5 hops');
  await expect(lengthPanel).toContainText('The exit identifies its role from the END instruction');
  await expect(lengthPanel).toContainText("This teaching profile uses the original paper's zero-padding rule");
  for (const n of ['1', '5']) {
    await path.selectOption(n);
    const line = await sizes.innerText();
    const header = intFrom(line, /Header (\d+) bytes/);
    const payload = intFrom(line, /payload (\d+) bytes/);
    const packet = intFrom(line, /packet (\d+) bytes/);
    expect(header).toBe(32 + 11 * 16 + 16);
    expect(packet).toBe(header + payload);
    expect(packet).toBe(1248);
    const filler = 2 * (Number(n) - 1) * KAPPA;
    await expect(lengthPanel.getByRole('img', { name: /Routing block composition/ }))
      .toHaveAccessibleName(`Routing block composition at the last hop: ${176 - filler} bytes of instructions and padding, ${filler} bytes of filler, of 176 total`);
  }
  const scan = await new AxeBuilder({ page }).include('.callout-neg')
    .include('.intro')
    .include('#packet-validation-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  const lengthScan = await new AxeBuilder({ page }).include('#panel-length')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(lengthScan.violations).toEqual([]);
});

const KAPPA = 16;
const MAX_HOPS = 5;

async function boot(page: Page): Promise<void> {
  page.setDefaultTimeout(20_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await expect(page.locator('h1')).toHaveText('Sphinx Mix');
}

async function openAct(page: Page, name: RegExp, panel: string): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.locator(panel)).toBeVisible();
  await expect(page.locator(panel)).not.toBeEmpty();
}

/** Pull an integer out of the page's own text. Fails loudly rather than NaN. */
function intFrom(text: string, re: RegExp): number {
  const m = re.exec(text);
  expect(m, `expected ${re} in: ${text.slice(0, 400)}`).not.toBeNull();
  const v = Number(m![1]);
  expect(Number.isFinite(v), `not a number: ${m![1]}`).toBe(true);
  return v;
}

function floatFrom(text: string, re: RegExp): number {
  const m = re.exec(text);
  expect(m, `expected ${re} in: ${text.slice(0, 400)}`).not.toBeNull();
  return Number.parseFloat(m![1]!);
}

/**
 * Read a hex dump off the page and turn it back into bytes.
 *
 * The Peel act paints its diff as one <span> per byte with spaces every two
 * bytes, so the visible text is the hex with whitespace in it. Stripping the
 * whitespace is the only transformation; nothing here re-uses the source's
 * formatting logic.
 */
async function bytesFromDump(page: Page, selector: string): Promise<number[]> {
  const text = (await page.locator(selector).innerText()).split('…')[0]!;
  const hex = text.replace(/[^0-9a-fA-F]/g, '');
  expect(hex.length % 2, `odd hex length in ${selector}`).toBe(0);
  const out: number[] = [];
  for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));
  return out;
}

/** Popcount of a XOR b, written here rather than imported from src/. */
function bitsDiffering(a: number[], b: number[]): number {
  let n = 0;
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    let v = a[i]! ^ b[i]!;
    while (v) {
      n += v & 1;
      v >>= 1;
    }
  }
  return n;
}

/**
 * Assert that the page's printed 2^H agrees with its printed H.
 *
 * The tolerance is DERIVED from the precision each figure is printed at, not
 * picked to make the test pass. The page prints H to `hDp` decimals and the
 * effective set size to `effDp`, so:
 *
 *   |2^H_true − effPrinted|   <= 0.5 * 10^-effDp        (rounding of the answer)
 *   |2^H_printed − 2^H_true|  <= 2^H * ln2 * 0.5*10^-hDp (rounding of the input)
 *
 * and the two add. Anything outside that band is a real disagreement between
 * the two numbers on screen; anything inside it is display rounding.
 */
function expectPowerOfTwoConsistent(effPrinted: number, hPrinted: number, hDp: number, effDp: number): void {
  const fromH = Math.pow(2, hPrinted);
  const band = 0.5 * Math.pow(10, -effDp) + fromH * Math.LN2 * 0.5 * Math.pow(10, -hDp);
  expect(
    Math.abs(effPrinted - fromH),
    `2^${hPrinted} = ${fromH.toFixed(6)}, page printed ${effPrinted} (display-rounding band ${band.toFixed(6)})`
  ).toBeLessThanOrEqual(band);
}

test.describe('the page tells the truth', () => {
  test('every failure code in the reference is a code the lab actually exports', async ({ page }) => {
    await boot(page);
    await page.locator('summary', { hasText: /ways a packet dies/ }).click();
    const pills = await page.locator('[role="listitem"] .pill-bad').allInnerTexts();
    expect(pills.sort()).toEqual(
      ['HMAC_FAIL', 'MALFORMED_HEADER', 'PATH_TOO_LONG', 'REPLAY_DETECTED', 'UNKNOWN_ROUTING_BLOCK'].sort()
    );
    // The summary's own count must agree with the number of cards behind it.
    const summary = await page.locator('summary', { hasText: /ways a packet dies/ }).innerText();
    expect(intFrom(summary, /The (\d+) ways/)).toBe(pills.length);
  });

  test('the builder distinguishes the routing block from the header and retires old layers on edit', async ({ page }) => {
    await page.goto('.');
    const out = page.locator('#build-out');
    const next = page.locator('#build-next');
    await expect(out).toContainText('The packet has been built.');
    await next.click();
    await expect(out).toContainText('inspecting this layer');
    const inner = out.locator('.card').filter({ hasText: 'the routing block for Mix C' });
    await expect.soft(inner).toContainText('the preceding mixes append');
    await expect.soft(inner).toContainText('The filler is appended after that XOR');
    const innerFields = await inner.locator('.kv').innerText();
    expect.soft(innerFields).toMatch(/Zero padding\s*80 bytes/);
    expect.soft(innerFields).toMatch(/Filler φ₂\s*64 bytes/);
    await next.click();
    await page.locator('#build-back').click();
    expect(await inner.locator('.kv').innerText()).toBe(innerFields);
    await next.click();
    await next.click();
    await expect.soft(out.locator('.kv').first()).toContainText('0 bytes (the first mix has no preceding hops)');
    await expect(out.locator('.verdict-pass')).toContainText('224 bytes');
    const sizes = out.locator('details').filter({ hasText: 'Why the routing block is' });
    await sizes.locator('summary').click();
    await expect(sizes).toContainText('176 bytes');
    await expect(sizes).toContainText('224-byte header');
    await expect(sizes).toContainText('At a forwarding hop');
    await expect(sizes).toContainText('the END marker and delivery ID');
    // The step cards fade in (.reveal, 0.22s). Scanning mid-fade samples a
    // colour no reader sees settled (2.8-3.9:1 here); scan the end state.
    await settle(page);
    const scan = await new AxeBuilder({ page }).include('#panel-build')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
    await page.locator('#build-msg').fill('A new book');
    await expect(out.locator('.verdict-pass')).toHaveCount(0);
    await expect(next).toBeDisabled();
    await expect(page.locator('#build-back')).toBeDisabled();
    await expect(page.locator('#build-progress')).toHaveAttribute('role', 'status');
    await expect(page.locator('#build-progress')).toContainText('Message changed. Build the packet to inspect its layers.');
    await expect(page.locator('#build-msg')).toBeFocused();
    await page.locator('#build-run').click();
    await expect(next).toBeEnabled();
    await expect(page.locator('#build-progress')).toHaveText('Step 0 / 3');
  });

  test('the header sizes the hero implies and the length act prints agree, and sum', async ({ page }) => {
    await boot(page);
    await openAct(page, /Fixed length/, '#panel-length');
    await expect(page.locator('#panel-length .verdict-pass')).toContainText('Measured from the current sample');
    const verdict = await page.locator('#panel-length .verdict-pass').innerText();
    const header = intFrom(verdict, /Header (\d+) bytes/);
    const payload = intFrom(verdict, /payload (\d+) bytes/);
    const packet = intFrom(verdict, /packet (\d+) bytes/);
    // parts-sum-to-whole
    expect(header + payload).toBe(packet);

    const kvText = await page.locator('#panel-length .kv').innerText();
    const beta = intFrom(kvText, /Routing block β\s*(\d+) bytes/);
    const gamma = intFrom(kvText, /MAC γ\s*(\d+) bytes/);
    const alpha = intFrom(kvText, /Group element α\s*(\d+) bytes/);
    // The header is exactly its three fields, cross-checked against the verdict.
    expect(alpha + beta + gamma).toBe(header);

    // Independent re-derivation of beta from the paper's formula, using r and
    // kappa read off the page rather than the source's own BETA_LEN constant.
    const r = intFrom(kvText, /Maximum r\s*(\d+)/);
    expect(r).toBe(MAX_HOPS);
    expect(beta).toBe((2 * r + 1) * KAPPA);
    expect(gamma).toBe(KAPPA);
  });

  test('the header size does not change with the path length — every value on the control', async ({ page }) => {
    await boot(page);
    await openAct(page, /Fixed length/, '#panel-length');
    const seen = new Set<string>();
    for (const hops of ['1', '2', '3', '4', '5']) {
      await page.selectOption('#len-hops', hops);
      await expect(page.locator('#panel-length .hopnode')).toHaveCount(Number(hops));
      const verdict = await page.locator('#panel-length .verdict-pass').innerText();
      seen.add(`${intFrom(verdict, /Header (\d+) bytes/)}/${intFrom(verdict, /packet (\d+) bytes/)}`);

      // Independent re-derivation: |phi| = 2*(nu-1)*kappa, from the paper,
      // not from the source's recurrence.
      const kvText = await page.locator('#panel-length .kv').innerText();
      const filler = intFrom(kvText, /Filler φ[^\n]*\s(\d+) bytes/);
      expect(filler, `filler at ${hops} hops`).toBe(2 * (Number(hops) - 1) * KAPPA);

      // parts-sum-to-whole: the composition bar's two halves are the block.
      const beta = intFrom(kvText, /Routing block β\s*(\d+) bytes/);
      const legend = await page.locator('#panel-length .legend').innerText();
      const instructions = intFrom(legend, /instructions \+ padding: (\d+) B/);
      const fillerLegend = intFrom(legend, /filler φ: (\d+) B/);
      expect(instructions + fillerLegend).toBe(beta);
      expect(fillerLegend).toBe(filler);

      const recurrence = page.locator('#panel-length details').filter({ hasText: 'The filler recurrence' });
      if (hops === '1') await recurrence.locator('summary').click();
      await expect(recurrence).toHaveAttribute('open', '');
      await expect(recurrence).toContainText('(2r+3)κ−1');
      const block = await recurrence.getByRole('group', { name: 'routing block arriving at the exit' }).innerText();
      const blockHex = block.replace(/\s/g, '');
      expect(blockHex).toHaveLength(2 * beta);
      if (filler > 0) {
        const tail = await page.getByRole('group', { name: 'filler bytes in the block arriving at the exit' }).innerText();
        const tailHex = tail.replace(/\s/g, '');
        expect(tailHex).toHaveLength(2 * filler);
        expect(blockHex.slice(-2 * filler)).toBe(tailHex);
      }
    }
    expect(seen.size, 'the header size must be identical at every path length').toBe(1);
    const boundary = page.locator('#length-boundary');
    await expect(boundary).toBeVisible();
    await expect(boundary).toContainText('Packet size alone cannot distinguish these route lengths');
    await expect(boundary).toContainText('when packets are sent and received');
    await expect(boundary).toContainText('exit’s decrypted routing block');
    const scan = await new AxeBuilder({ page }).include('#panel-length')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('the Hamming distance the Peel act prints is the distance between the two dumps it shows', async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 800 });
    await boot(page);
    await openAct(page, /Peel/, '#panel-peel');
    await page.getByRole('button', { name: 'Peel one hop' }).click();
    await expect(page.locator('#peel-progress')).toHaveText('Hop 1 / 3: Mix A forwarded the packet.');

    const dumps = page.locator('#panel-peel .grid2 .hexblock');
    await expect(dumps).toHaveCount(2);
    const inBytes = await bytesFromDump(page, '#panel-peel .grid2 > div:nth-child(1) .hexblock');
    const outBytes = await bytesFromDump(page, '#panel-peel .grid2 > div:nth-child(2) .hexblock');
    expect(inBytes).toHaveLength(176);
    expect(outBytes.length).toBe(inBytes.length);

    const kvText = await page.locator('#panel-peel .card').last().locator('.kv').innerText();
    const printedBits = intFrom(kvText, /Hamming distance\s*(\d+) of/);
    const totalBits = intFrom(kvText, /of (\d+) bits/);

    expect(bitsDiffering(inBytes, outBytes)).toBe(printedBits);

    // The printed percentage must be the printed distance over the printed total.
    const pct = floatFrom(kvText, /\(([\d.]+)%\)/);
    expect(pct).toBeCloseTo((printedBits / totalBits) * 100, 1);

    const shared = intFrom(kvText, /Bytes that happen to match\s*(\d+) of/);
    const blockLen = intFrom(kvText, /match\s*\d+ of (\d+)/);
    expect(blockLen).toBe(inBytes.length);
    expect(totalBits).toBe(blockLen * 8);
    expect(inBytes.filter((b, i) => b === outBytes[i])).toHaveLength(shared);
    const expected = floatFrom(kvText, /expected about ([\d.]+)/);
    expect(expected).toBeCloseTo(blockLen / 256, 2);
    const width = await page.locator('#panel-peel').evaluate(panel => ({
      available: panel.clientWidth,
      rendered: panel.scrollWidth,
    }));
    expect(width.rendered).toBeLessThanOrEqual(width.available);
    const scan = await new AxeBuilder({ page }).include('#panel-peel')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('the Peel act’s histogram label carries the same counts as its bars', async ({ page }) => {
    await boot(page);
    await openAct(page, /Peel/, '#panel-peel');
    await page.getByRole('button', { name: 'Peel one hop' }).click();
    const label = await page.locator('#panel-peel .histo').getAttribute('aria-label');
    expect(label).toBeTruthy();
    const counts = [...label!.matchAll(/bin (\d+) (\d+)/g)].map((m) => Number(m[2]));
    expect(counts).toHaveLength(16);
    const outBytes = await bytesFromDump(page, '#panel-peel .grid2 > div:nth-child(2) .hexblock');
    const observedCounts = Array.from({ length: 16 }, (_, i) =>
      outBytes.filter((byte) => (byte >> 4) === i).length
    );
    expect(counts).toEqual(observedCounts);
    const kvText = await page.locator('#panel-peel .card').last().locator('.kv').innerText();
    const blockLen = intFrom(kvText, /match\s*\d+ of (\d+)/);
    // parts-sum-to-whole: the bins are a partition of the block.
    expect(counts.reduce((a, b) => a + b, 0)).toBe(blockLen);
  });

  test('each failure path is reached and the page names the actual cause', async ({ page }) => {
    await boot(page);

    // HMAC_FAIL and the untouched-payload contrast, from the tagging act.
    await openAct(page, /Tagging/, '#panel-tagging');
    await expect(page.locator('#panel-tagging .pill-bad').first()).toHaveText('HMAC_FAIL');
    const deadHop = await page.locator('#panel-tagging .hopnode-dead .hopnode-title').innerText();
    const namedAt = await page.locator('#panel-tagging .card').first().innerText();
    // Cross-check: the mix the panel says it died at is the mix drawn dead.
    expect(namedAt).toContain(`at ${deadHop}`);

    // REPLAY_DETECTED, reached by sending the same packet twice.
    await openAct(page, /Replay/, '#panel-replay');
    const tagCount = async (): Promise<number> =>
      intFrom(await page.locator('#replay-seen').innerText(), /remembering (\d+) shared-secret tag/);

    // The absolute count is NOT asserted: the tagging act above already routed
    // accepted packets through Mix A, and those tags are legitimately still
    // there -- a mix that forgot them between page tabs would be the bug. What
    // is asserted is the DELTA, which is the actual claim: a mix remembers
    // exactly what it accepted, and remembers nothing it refused.
    const before = await tagCount();
    await page.getByRole('button', { name: 'Send it' }).click();
    await expect(page.locator('#panel-replay .verdict-pass')).toBeVisible();
    const afterAccept = await tagCount();
    expect(afterAccept - before).toBe(1);

    await page.getByRole('button', { name: 'Send it' }).click();
    await expect(page.locator('#panel-replay .pill-bad').first()).toHaveText('REPLAY_DETECTED');
    await expect(page.locator('#panel-replay .verdict-fail').first()).toContainText(
      'already processed a packet with this shared-secret tag'
    );
    expect(await tagCount(), 'a refused packet must not be remembered').toBe(afterAccept);

    // The check ORDERING, exercised from the page. A forged copy of a packet
    // derives the SAME shared secret and therefore the same replay tag, so a
    // mix that recorded the tag before verifying the MAC would refuse the
    // genuine packet behind it. This is the one claim that internal
    // consistency cannot establish: both branches print confidently either
    // way, and only driving the real pair separates them.
    const beforeForge = await tagCount();
    await page.getByRole('button', { name: /Forge a copy, then send the real one/ }).click();
    const forgeCard = page.locator('#replay-forge-out');
    await expect(forgeCard.locator('.pill-bad')).toHaveText('HMAC_FAIL');
    await expect(forgeCard.locator('.verdict-pass')).toContainText('delivered normally');
    // Exactly one tag added: the genuine packet's. The forged copy left none.
    expect(await tagCount(), 'a forged copy must not be remembered').toBe(beforeForge + 1);

    // ...and clearing the memory really clears it.
    await page.getByRole('button', { name: /Clear every mix/ }).click();
    await expect(page.locator('#panel-replay .verdict-alarm')).toContainText('forgotten every tag');
    expect(await tagCount()).toBe(0);
  });

  test('the sample payload change passes routing checks and fails the exit format check', async ({ page }) => {
    await boot(page);
    await openAct(page, /Tagging/, '#panel-tagging');
    const rows = await page.locator('#panel-tagging table').innerText();
    // The comparison table is the page's own claim; each column is cross-checked
    // against the verdicts rendered above it.
    expect(rows).toContain('Detected on the path');
    const payloadCard = page.locator('#panel-tagging .grid2 > div').nth(1);
    await expect(payloadCard.locator('.verdict-alarm')).toContainText('Every mix accepted it');
    await expect(payloadCard.locator('.verdict-fail')).toContainText('Payload format rejected');

    // Independent re-derivation: the page says one bit was flipped and prints
    // how many plaintext bits changed. Under a wide-block permutation that must
    // be close to half the block, so recompute the ratio from the two printed
    // counts rather than trusting the percentage beside them.
    const kvText = await payloadCard.locator('.kv').innerText();
    const changed = intFrom(kvText, /Plaintext bits changed\s*(\d+) of/);
    const total = intFrom(kvText, /changed\s*\d+ of (\d+)/);
    const flipped = intFrom(kvText, /Bits the attacker flipped\s*(\d+)/);
    expect(flipped).toBe(1);
    expect(total).toBe(1024 * 8);
    expect(changed / total).toBeGreaterThan(0.4);
    expect(changed / total).toBeLessThan(0.6);
    const pct = floatFrom(kvText, /\(([\d.]+)%\)/);
    expect(pct).toBeCloseTo((changed / total) * 100, 1);
  });

  /**
   * NEG-1, as an executable claim.
   *
   * "Sphinx provides bitwise unlinkability, hidden path position and tagging
   * resistance. It does NOT provide anonymity." The evidence fixture is act
   * 6's one-sender preset: every check green, one possible sender per delivery.
   */
  test('NEG-1: one sender, immediate forwarding — all checks green, anonymity set 1', async ({ page }) => {
    await boot(page);
    await openAct(page, /Timing correlation/, '#panel-timing');
    await expect(page.locator('#panel-timing .meter')).toBeVisible({ timeout: 120_000 });

    await expect(page.locator('#panel-timing .pill-ok').first()).toHaveText(
      'ALL PERFORMED PACKET CHECKS PASSED'
    );
    await expect(page.locator('#panel-timing .pill-bad').first()).toHaveText('SENDER CERTAIN FOR EVERY DELIVERY');
    await expect(page.locator('#panel-timing .verdict-alarm')).toContainText('identifies a sender for every delivery');

    const kvText = await page.locator('#panel-timing .kv').innerText();
    const h = floatFrom(kvText, /Mean entropy H\s*([\d.]+) bits/);
    const effective = floatFrom(kvText, /Effective anonymity set 2\^H\s*([\d.]+) of/);
    const senders = intFrom(kvText, /of (\d+)\n?/);
    expect(h).toBe(0);
    // Independent re-derivation of the effective set size from the entropy.
    expectPowerOfTwoConsistent(effective, h, 3, 2);
    expect(effective).toBe(1);
    expect(senders).toBe(1);

    // Every row has one modeled sender, and each row's
    // "candidates" cell must be 2 to the power of its own H cell.
    const rows = page.locator('#panel-timing tbody tr');
    const count = await rows.count();
    expect(count).toBeGreaterThan(0);
    for (let i = 0; i < count; i++) {
      const cells = await rows.nth(i).locator('td').allInnerTexts();
      const rowH = Number.parseFloat(cells[2]!);
      const rowCandidates = Number.parseFloat(cells[3]!);
      expectPowerOfTwoConsistent(rowCandidates, rowH, 2, 2);
      expect(await rows.nth(i).locator('.pill-bad').innerText()).toBe('CERTAIN');
    }

    // The page's prose claim and the fixture must agree.
    const claim = await page.locator('.callout-neg').innerText();
    expect(claim).toContain('Several packets can share that sender');
    expect(claim).toContain('0 bits');
  });

  test('mixing, not cryptography, is what moves the meter — and the ceiling is log2(senders)', async ({ page }) => {
    await boot(page);
    await openAct(page, /Timing correlation/, '#panel-timing');
    await expect(page.locator('#panel-timing .meter')).toBeVisible({ timeout: 120_000 });

    await page.getByRole('button', { name: /eight senders, pool of 6/ }).click();
    await expect(page.locator('#panel-timing .verdict-info')).toBeVisible({ timeout: 180_000 });

    const kvText = await page.locator('#panel-timing .kv').innerText();
    const h = floatFrom(kvText, /Mean entropy H\s*([\d.]+) bits/);
    const ceiling = floatFrom(kvText, /ceiling for \d+ senders: ([\d.]+)/);
    const senders = intFrom(kvText, /ceiling for (\d+) senders/);
    const effective = floatFrom(kvText, /Effective anonymity set 2\^H\s*([\d.]+) of/);

    expect(senders).toBe(8);
    // Independent re-derivation of the ceiling the page prints.
    expect(ceiling).toBeCloseTo(Math.log2(senders), 2);
    expect(h).toBeGreaterThan(0);
    expect(h).toBeLessThanOrEqual(ceiling + 1e-6);
    expectPowerOfTwoConsistent(effective, h, 3, 2);

    // The cryptography did not change: it is still all green.
    await expect(page.locator('#panel-timing .pill-ok').first()).toHaveText(
      'ALL PERFORMED PACKET CHECKS PASSED'
    );

    // parts-sum-to-whole: delivered + still-held cannot exceed what was built.
    const delivered = intFrom(kvText, /Delivered\s*(\d+) of/);
    const injected = intFrom(kvText, /Delivered\s*\d+ of (\d+) packets/);
    const stranded = intFrom(kvText, /Still held in a pool\s*(\d+)/);
    expect(delivered + stranded).toBe(injected);
  });

  test('retirement: changing the path length clears the stale filler figure', async ({ page }) => {
    await boot(page);
    await openAct(page, /Fixed length/, '#panel-length');
    const panel = page.locator('#panel-length');
    const status = panel.getByRole('status');
    const details = panel.locator('details').filter({
      has: page.locator('summary').filter({ hasText: /^The filler recurrence/ }),
    });
    await details.locator('summary').press('Enter');
    const fillerAt = async (): Promise<number> =>
      intFrom(await page.locator('#panel-length .kv').innerText(), /Filler φ[^\n]*\s(\d+) bytes/);

    await page.selectOption('#len-hops', '2');
    const two = await fillerAt();
    await page.selectOption('#len-hops', '5');
    const five = await fillerAt();
    expect(five).not.toBe(two);
    expect(five).toBe(2 * 4 * KAPPA);
    await expect(status.getByRole('img')).toHaveCount(0);
    await expect(status.locator('.verdict-pass')).toContainText('5 hops');
    await expect(status.locator('.verdict-pass')).not.toContainText('2 hops');
    await expect(details).toHaveJSProperty('open', true);
    const rebuild = panel.getByRole('button', { name: 'Rebuild with fresh packet randomness' });
    await rebuild.press('Enter');
    await expect(rebuild).toBeFocused();
    await expect(details).toHaveJSProperty('open', true);
    const scan = await new AxeBuilder({ page }).include('#panel-length')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
  });

  test('no-op guard: re-selecting the same path length does not retire a fresh result', async ({ page }) => {
    await boot(page);
    await openAct(page, /Fixed length/, '#panel-length');
    await page.selectOption('#len-hops', '4');
    const before = await page.locator('#panel-length .kv').innerText();
    await page.selectOption('#len-hops', '4');
    const after = await page.locator('#panel-length .kv').innerText();
    // Same selection, same figures. (The filler and lengths are deterministic
    // in the path length; only the hex, which is not compared here, is fresh.)
    expect(after).toBe(before);
    await expect(page.locator('#panel-length .verdict-pass')).toContainText('4 hops');
  });

  test('the honest-scoping notice says what is real and what is simulated', async ({ page }) => {
    await boot(page);
    const scope = await page.locator('.callout-scope').innerText();
    expect(scope).toContain('NOT PRODUCTION CRYPTO');
    expect(scope).toMatch(/What is real/);
    expect(scope).toMatch(/What is simulated/);
    expect(scope).toContain('the traffic, relay scheduling, and observer');
    expect(scope).toContain('timing and sender uncertainty come from the configured model');
    expect(scope).toMatch(/nothing here is constant-time/i);
  });

  test('the parameters panel and the length act agree on kappa and r', async ({ page }) => {
    await boot(page);
    await page.locator('summary', { hasText: /parameters this lab runs at/ }).click();
    const params = await page.locator('details', { hasText: /parameters this lab runs at/ }).innerText();
    expect(params).toContain('Successive X25519 calls still compose as group operations');
    expect(params).toContain('clamps the encoded product again and generally uses a different scalar');
    expect(params).toContain('ristretto255 (RFC 9496) for ordinary scalar multiplication');
    expect(params).toContain('RFC 8439 ChaCha20 uses a 32-byte key');
    expect(params).toContain('The original ChaCha design also specified 16-byte keys');
    const kappa = intFrom(params, /κ = (\d+) bytes/);
    const r = intFrom(params, /r = (\d+) \(maximum path length\)/);
    const header = intFrom(params, /Header = (\d+) bytes/);
    const payload = intFrom(params, /Payload = (\d+) bytes/);
    const packet = intFrom(params, /Whole packet = (\d+) bytes/);
    expect(kappa).toBe(KAPPA);
    expect(header + payload).toBe(packet);
    // Independent re-derivation from the paper's formula.
    expect(header).toBe(32 + (2 * r + 1) * kappa + kappa);

    await openAct(page, /Fixed length/, '#panel-length');
    const kvText = await page.locator('#panel-length .kv').innerText();
    expect(intFrom(kvText, /Maximum r\s*(\d+)/)).toBe(r);
    const verdict = await page.locator('#panel-length .verdict-pass').innerText();
    expect(intFrom(verdict, /Header (\d+) bytes/)).toBe(header);
  });

  /**
   * Act 3 used to say of the last mix's block that "the mix has no way to
   * tell which is which" (padding from filler). The lab's own header code pads
   * with zeros, so the last mix can tell exactly, and the length of the run
   * is the path length (Kuhn, Beck and Strufe, arXiv:1910.13772, §IV-A). The
   * sentence must not come back, on any act, and the correction must be there.
   * c984e9d reworded act 3 (the leak is still named, against new phrases
   * below); bff7d18 had softened the callout to "may learn", which understates
   * a leak the code makes certain, so the page now says "learns".
   */
  test('no act denies the padding leak, and act 3 names it', async ({ page }) => {
    await boot(page);
    for (const [name, panel] of [
      [/Build a path/, '#panel-build'],
      [/Peel/, '#panel-peel'],
      [/Fixed length/, '#panel-length'],
      [/Replay/, '#panel-replay'],
      [/Tagging/, '#panel-tagging'],
      [/Path length leak/, '#panel-leak'],
    ] as const) {
      await openAct(page, name, panel);
      const text = await page.locator(panel).innerText();
      expect(text, panel).not.toMatch(/no way to tell/i);
      expect(text, panel).not.toMatch(/cannot tell (which|where|the padding)/i);
    }
    // Act 3 must say both halves: THIS panel pads with zeros, and the zero
    // boundary reveals the route length to the exit. Either half alone would
    // let the page imply the leak belongs to some other design.
    const length = await page.locator('#panel-length').innerText();
    expect(length).toMatch(/uses the original paper's zero-padding rule in this panel/);
    expect(length).toMatch(/zero-padding boundary can reveal the route length to the exit/);
    expect(length).toContain('arXiv:1910.13772');
    // The negative-claim box states it as a certainty, not a possibility:
    // under zero padding the exit always recovers the length (pathleak.ts).
    const neg = await page.locator('.callout-neg').innerText();
    expect(neg).toMatch(/With zero padding the exit learns the path length/);
    expect(neg).not.toMatch(/exit may learn/);
  });

  /**
   * Act 7, zero padding: the path length the page says the exit computed is
   * RE-DERIVED HERE from the hex dump on screen -- parse the bytes, count the
   * zeros after byte 2κ, apply the paper's pad length -- and compared with
   * both the page's printed figure and the path length on the control.
   */
  test('zero padding: the exit’s path length is the one on the control, for every length, from the bytes on screen', async ({ page }) => {
    await boot(page);
    await openAct(page, /Path length leak/, '#panel-leak');
    await expect(page.locator('#leak-pad')).toHaveValue('zero');
    for (let nu = 1; nu <= MAX_HOPS; nu++) {
      await page.selectOption('#leak-hops', String(nu));
      await expect(page.locator('#leak-out .hopnode')).toHaveCount(nu);
      const block = await bytesFromDump(page, '#leak-out .hexblock');
      expect(block.length).toBe((2 * MAX_HOPS + 1) * KAPPA);

      let run = 0;
      while (2 * KAPPA + run < block.length && block[2 * KAPPA + run] === 0) run++;
      // The pad is (2(r − ν) + 1)·κ zero bytes; a coincidental zero at the
      // head of the filler can lengthen the run, never by a whole block.
      const blocks = Math.floor(run / KAPPA);
      expect(blocks % 2, `ν=${nu}: run ${run}`).toBe(1);
      const derived = MAX_HOPS - (blocks - 1) / 2;
      expect(derived, `ν=${nu}: run ${run}`).toBe(nu);
      // END marker: the first κ bytes are zero by definition.
      expect(block.slice(0, KAPPA).every((b) => b === 0)).toBe(true);

      const kvText = await page.locator('#leak-out .kv').innerText();
      expect(intFrom(kvText, /Zero run\s*(\d+) bytes, counted from byte 32/)).toBe(run);
      expect(intFrom(kvText, /Whole blocks\s*(\d+) of 16 bytes/)).toBe(blocks);
      expect(intFrom(kvText, /Exit computes\s*ν = r − \(blocks − 1\)\/2 = (\d+)/)).toBe(nu);
      expect(intFrom(kvText, /Sender chose\s*ν = (\d+)/)).toBe(nu);
      // parts-sum-to-whole: END + I + pad + filler is the routing block.
      const pad = intFrom(kvText, /Padding\s*(\d+) bytes of zeros/);
      const filler = intFrom(kvText, /Filler\s*(\d+) bytes/);
      expect(2 * KAPPA + pad + filler).toBe(block.length);
      expect(run).toBeGreaterThanOrEqual(pad);

      await expect(page.locator('#leak-out .verdict-alarm')).toContainText(`padding: ${nu}.`);
      await expect(page.locator('#leak-out .verdict-pass')).toContainText('Delivered');
    }
  });

  test('random padding: the run is gone, the page claims no reading, and the packet is still delivered', async ({ page }) => {
    await boot(page);
    await openAct(page, /Path length leak/, '#panel-leak');
    await page.selectOption('#leak-pad', 'random');
    for (let nu = 1; nu <= MAX_HOPS; nu++) {
      await page.selectOption('#leak-hops', String(nu));
      await expect(page.locator('#leak-out .hopnode')).toHaveCount(nu);
      const block = await bytesFromDump(page, '#leak-out .hexblock');
      let run = 0;
      while (2 * KAPPA + run < block.length && block[2 * KAPPA + run] === 0) run++;
      // κ consecutive zero bytes of random pad is a 2^-128 event.
      expect(run, `ν=${nu}`).toBeLessThan(KAPPA);
      const kvText = await page.locator('#leak-out .kv').innerText();
      expect(intFrom(kvText, /Zero run\s*(\d+) bytes, counted from byte 32/)).toBe(run);
      expect(kvText).toMatch(/Exit computes\s*no run to read/);
      expect(kvText).toMatch(/Padding\s*\d+ bytes of random bytes/);
      await expect(page.locator('#leak-out .verdict-alarm')).toHaveCount(0);
      await expect(page.locator('#leak-out .verdict-pass').first()).toContainText('Delivered');
      await expect(page.locator('#leak-out .verdict-pass').last()).toContainText('No run to count');
    }
    // Retirement: back to zeros and the alarm returns for the length on screen.
    await page.selectOption('#leak-pad', 'zero');
    await expect(page.locator('#leak-out .verdict-alarm')).toContainText(`padding: ${MAX_HOPS}.`);
  });

  /**
   * The "partially" disclosure explains the paper's title. The title says
   * "(Partially)" because Kuhn, Beck and Strufe re-prove their fix for ONE
   * protocol of the family (abstract: "showing our improved properties for one
   * protocol, thus partially fixing the family"), NOT because random padding
   * fails to stop payload tagging — Sphinx answers tagging separately. The old
   * misattribution ("the paper's title says 'partially' for that reason", after
   * the marked-payload clause) must not return.
   */
  test('the “partially” disclosure gives the paper’s real reason, not the tagging one', async ({ page }) => {
    await boot(page);
    await openAct(page, /Path length leak/, '#panel-leak');
    // textContent includes the collapsed <details> body.
    const panel = (await page.locator('#panel-leak').textContent()) ?? '';
    expect(panel).toContain('one protocol');
    expect(panel).toContain('partially fixing the family');
    expect(panel).not.toMatch(/says\s*[“"]partially[”"]\s*for that reason/);
    expect(panel).not.toContain('needs the payload’s integrity to be checked at every hop');
  });

  test('many packets: every length recovered under zero padding, chance under random, all delivered', async ({ page }) => {
    await boot(page);
    await openAct(page, /Path length leak/, '#panel-leak');
    await page.getByRole('button', { name: /Run \d+ packets in each mode/ }).click();
    await expect(page.locator('#leak-trials-table')).toBeVisible({ timeout: 120_000 });

    const rows = await page.locator('#leak-trials-table tbody tr').allInnerTexts();
    expect(rows).toHaveLength(MAX_HOPS + 1);
    let zeroSum = 0;
    let randomSum = 0;
    let perRow = 0;
    for (let i = 0; i < MAX_HOPS; i++) {
      const m = /(\d+) of (\d+)\s+(\d+) of (\d+)/.exec(rows[i]!);
      expect(m, rows[i]).not.toBeNull();
      perRow = Number(m![2]);
      expect(Number(m![4])).toBe(perRow);
      // Zero padding: the exit is right on every single packet.
      expect(Number(m![1]), `row ${i + 1}`).toBe(perRow);
      zeroSum += Number(m![1]);
      randomSum += Number(m![3]);
    }
    const total = perRow * MAX_HOPS;
    // parts-sum-to-whole: the totals row is the sum of the rows above it.
    const totals = /(\d+) of (\d+)\s+(\d+) of (\d+)/.exec(rows[MAX_HOPS]!)!;
    expect(Number(totals[1])).toBe(zeroSum);
    expect(Number(totals[3])).toBe(randomSum);
    expect(Number(totals[2])).toBe(total);
    expect(Number(totals[4])).toBe(total);

    // Chance is 1/r. Five binomial standard deviations either side: a real
    // leak (rate 1.0) is twenty sigma out, a fair guess stays in > 0.999999.
    const p = 1 / MAX_HOPS;
    const sigma = Math.sqrt(total * p * (1 - p));
    expect(randomSum).toBeGreaterThan(total * p - 5 * sigma);
    expect(randomSum).toBeLessThan(total * p + 5 * sigma);

    const kvText = await page.locator('#leak-trials-out .kv').innerText();
    expect(intFrom(kvText, /Delivered, zeros\s*(\d+) of/)).toBe(total);
    expect(intFrom(kvText, /Delivered, random\s*(\d+) of/)).toBe(total);
    expect(floatFrom(kvText, /Recovered, random\s*\d+ of \d+ \(([\d.]+)%\)/)).toBeCloseTo(
      (randomSum / total) * 100,
      1
    );
    expect(floatFrom(kvText, /guess\s*expects ([\d.]+) of/)).toBeCloseTo(total * p, 1);
    expect(floatFrom(kvText, /standard deviation ([\d.]+)/)).toBeCloseTo(sigma, 2);
  });

  test('a marked payload: exactly one arrival fails its check and it is the sender on the control', async ({ page }) => {
    await boot(page);
    await openAct(page, /Path length leak/, '#panel-leak');
    for (const sender of ['Sender 3', 'Sender 1']) {
      await page.selectOption('#leak-tag-sender', sender);
      await page.getByRole('button', { name: 'Mark it and deliver all three' }).click();
      await expect(page.locator('#leak-tag-out .verdict-alarm')).toContainText(`it is ${sender}’s`);
      const rows = await page.locator('#leak-tag-table tbody tr').allInnerTexts();
      expect(rows).toHaveLength(3);
      const failed = rows.filter((r) => /FAILED/.test(r));
      const marked = rows.filter((r) => /yes — 1 bit/.test(r));
      expect(failed).toHaveLength(1);
      expect(marked).toHaveLength(1);
      expect(failed[0]).toBe(marked[0]);
      expect(failed[0]).toContain(sender);
      // No mix noticed: every row, the marked one included, verified all 3 MACs.
      for (const r of rows) expect(r).toMatch(/all 3/);
      expect(rows.filter((r) => /passed/.test(r))).toHaveLength(2);
    }
  });

  test('a closed disclosure really is hidden — the [hidden] cascade probe', async ({ page }) => {
    await boot(page);
    // A class rule setting `display` outranks the UA `[hidden]` rule, so an
    // element can paint while the code believes it is hidden. Ask the browser.
    const leaks = await page.evaluate(() => {
      const bad: string[] = [];
      for (const el of Array.from(document.querySelectorAll('[hidden]'))) {
        if ((el as HTMLElement).checkVisibility?.({ checkVisibilityCSS: true })) {
          bad.push(`${el.tagName.toLowerCase()}#${el.id}`);
        }
      }
      for (const d of Array.from(document.querySelectorAll('details:not([open])'))) {
        const body = d.querySelector('.detail-body');
        if (body && (body as HTMLElement).checkVisibility?.({ checkVisibilityCSS: true })) {
          bad.push(`closed details body: ${d.querySelector('summary')?.textContent?.slice(0, 40)}`);
        }
      }
      return bad;
    });
    expect(leaks).toEqual([]);
  });
});

test('research boundary is visible in the rendered lesson',async({page})=>{
 await page.goto('./');
 await page.locator('#tab-peel').click(); await page.locator('#peel-step').click(); await expect(page.locator('#peel-out')).toContainText('diffusion/format diagnostics only'); await expect(page.locator('#peel-out')).toContainText('forward-only'); await expect(page.locator('#peel-out')).not.toContainText('the claim it supports');
});

test('a fresh Peel sample preserves the tags recorded in Replay', async ({ page }) => {
  await boot(page);
  await openAct(page, /^Replay$/, '#panel-replay');
  await page.locator('#replay-send').click();
  await expect(page.locator('#replay-seen')).toContainText('remembering 1 shared-secret tag');

  await openAct(page, /^Peel$/, '#panel-peel');
  await page.locator('#peel-new').click();
  await page.locator('#peel-step').click();

  await openAct(page, /^Replay$/, '#panel-replay');
  await page.locator('#replay-new').click();
  await expect(page.locator('#replay-seen')).toContainText('remembering 1 shared-secret tag');
  await page.locator('#replay-send').click();
  await expect(page.locator('#replay-seen')).toContainText('remembering 2 shared-secret tags');
});

test('a separate timing run preserves the Replay panel cache', async ({ page }) => {
  await boot(page);
  await openAct(page, /Timing correlation/, '#panel-timing');
  await expect(page.locator('#tc-run')).toBeEnabled();
  await openAct(page, /^Replay$/, '#panel-replay');
  const seen = page.locator('#replay-seen');
  const startingCount = intFrom(await seen.innerText(), /remembering (\d+) shared-secret/);
  for (let i = 0; i < 3; i++) {
    await page.locator('#replay-new').click();
    await page.locator('#replay-send').click();
  }
  await expect(seen).toContainText(`remembering ${startingCount + 3} shared-secret tags`);

  await openAct(page, /Timing correlation/, '#panel-timing');
  const timing = page.locator('#panel-timing');
  await timing.getByLabel('Mix strategy').selectOption('pool');
  await timing.locator('#tc-threshold').fill('8');
  await timing.getByRole('button', { name: 'Run the network' }).click();
  await expect(timing.getByRole('heading', { name: 'No packets delivered' })).toBeVisible();

  await openAct(page, /^Replay$/, '#panel-replay');
  await page.locator('#replay-new').click();
  await expect(seen).toContainText(`remembering ${startingCount + 3} shared-secret tags`);
  await page.locator('#replay-send').click();
  await expect(seen).toContainText(`remembering ${startingCount + 4} shared-secret tags`);
});

test('the exit recognises its role and the length panel identifies what a rebuild changes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  // `boot`, not a bare goto: it emulates the reduced-motion preference, which
  // the stylesheet answers by cancelling `.reveal`. Without it the axe scan
  // below lands mid-fade and measures 16 contrast failures off blended
  // colours -- #464c55 and #575b62 at 2.16 and 2.74 against #0e121a -- none of
  // which is the page's settled palette. 1.4.3 is about the steady state.
  await boot(page);
  await page.locator('#tab-peel').click();
  await expect(page.locator('#panel-peel')).toContainText('An exit sees END and the delivery identifier');
  await expect(page.locator('#panel-peel')).toContainText('checks each relay’s replay cache without recording new tags');
  const result = page.locator('#peel-out');
  const progress = page.locator('#peel-progress');
  await expect(progress).toHaveAttribute('role', 'status');
  await expect(result).not.toHaveAttribute('role', 'status');
  const expectedId = result.locator('dt:text-is("Expected delivery identifier") + dd');
  const expectedMessage = result.locator('dt:text-is("Expected sample message") + dd');
  await expect(expectedId).toHaveText(/^[0-9a-f]{32}$/, { timeout: 3000 });
  const firstId = await expectedId.innerText();
  await expect(expectedMessage).toHaveText('meet at the docks');
  for (let i = 0; i < 3; i++) await page.locator('#peel-step').click();
  await expect(result).toContainText('END — this mix is the exit');
  await expect(result).toContainText('Routing completed at the exit');
  await expect(result).toContainText('meet at the docks');
  await expect(result.locator('dt:text-is("Delivery identifier") + dd')).toHaveText(firstId);
  await expect(result.getByText('The delivery identifier and all 17 message bytes match this sample.')).toBeVisible();
  await expect(progress).toHaveText('Hop 3 / 3: Mix C delivered the sample. The identifier and 17 message bytes match.');
  await expect(result).toContainText('END is a routing instruction.');
  await expect(result).toContainText('1024 bytes, a 16-byte zero prefix, and a declared message length of at most 1006 bytes');
  await expect(result).toContainText('They do not authenticate the message.');
  const scan = await new AxeBuilder({ page }).include('#panel-peel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.locator('#peel-new').click();
  await expect(progress).toHaveText('At the sender — no hop taken yet');
  await expect(result).not.toContainText('Recovered message');
  await expect(result).not.toContainText('message bytes match this sample');
  await expect(expectedId).not.toHaveText(firstId);
  await page.locator('#tab-length').click();
  await expect(page.locator('#len-rebuild')).toHaveAccessibleName('Rebuild with fresh packet randomness');
  await expect(page.locator('#panel-length')).toContainText('keeps the relay keys for this page session');
});

test('timing actions retain keyboard focus while a run is busy', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.clock.install();
  await boot(page);
  await openAct(page, /Timing correlation/, '#panel-timing');
  const panel = page.locator('#panel-timing');
  const run = panel.getByRole('button', { name: 'Run the network' });
  const preset = panel.getByRole('button', { name: /Preset: eight senders/ });
  await expect(run).toBeEnabled();
  await panel.getByLabel('Mix strategy').selectOption('pool');
  await panel.locator('#tc-threshold').fill('8');
  await panel.getByLabel('Cover packets per real message').fill('2');
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await run.focus();
  await page.keyboard.press('Enter');
  await expect(panel.locator('#tc-status')).toContainText('Building real Sphinx packets');
  await expect(run).toBeFocused();
  await expect(run).toBeDisabled();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  await expect(preset).toBeFocused();
  await expect(preset).toBeDisabled();
  await page.keyboard.press('Enter');
  await expect(panel.getByLabel('Senders')).toHaveValue('1');
  await expect(panel.getByLabel('Cover packets per real message')).toHaveValue('2');
  await expect(panel.locator('#tc-threshold')).toHaveValue('8');
  await expect(panel.locator('#tc-out').locator('.verdict-pass, .meter')).toHaveCount(0);
  await page.clock.resume();
  await expect(panel.getByRole('heading', { name: 'No packets delivered' })).toBeVisible();
  await expect(preset).toBeFocused();
  await expect(run).toBeEnabled();
  await expect(preset).toBeEnabled();
  const scan = await new AxeBuilder({ page }).include('#panel-timing')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('timing results retire on edit and empty delivery has no entropy verdict', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.getByRole('tab', { name: /Timing correlation/ }).click();
  const panel = page.locator('#panel-timing');
  const result = panel.locator('#tc-out');
  await expect(result.locator('.meter')).toBeVisible();
  await expect(result).toContainText('SENDER CERTAIN FOR EVERY DELIVERY');
  await panel.locator('#tc-preset-neg').click();
  await expect(result).toContainText('2 of 2 packets');

  await panel.locator('#tc-strategy').selectOption('pool');
  await panel.locator('#tc-threshold').fill('8');
  await expect(result.locator('.meter')).toHaveCount(0);
  await expect(panel.locator('#tc-status')).toContainText('Settings changed');
  await panel.getByRole('button', { name: 'Run the network' }).click();
  await expect(result).toContainText('No packets delivered');
  await expect(result).toContainText('0 of 2 packets');
  await expect(result).toContainText('No delivered packet was available for an entropy calculation');
  await expect(result.locator('.meter, .verdict-pass, .pill-ok')).toHaveCount(0);
  const { violations } = await new AxeBuilder({ page }).include('#tc-out')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);

  await panel.locator('#tc-strategy').selectOption('immediate');
  await panel.getByRole('button', { name: 'Run the network' }).click();
  await expect(result.locator('.meter')).toBeVisible();
  await expect(result).toContainText('2 of 2 packets');
  await expect(result.locator('thead')).toContainText('Effective size (2^H)');
});

test('timing evidence separates simulator labels from modeled uncertainty and missing deliveries', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await boot(page);
  await openAct(page, /Timing correlation/, '#panel-timing');
  const panel = page.locator('#panel-timing');
  const out = panel.locator('#tc-out');
  await expect(out.getByRole('columnheader', { name: 'True sender (simulation)' })).toBeVisible();
  await expect(panel.locator('#tc-status')).toHaveText(
    '2 packets were queued at the first mixes before round 1. The scheduler ran for 4 rounds.'
  );
  await expect(out.locator('caption')).toContainText('simulator annotation');
  await expect(out.locator('caption')).toContainText('summarize the modeled observer’s uncertainty');
  const packets = Number(await panel.getByLabel('Real messages per sender').inputValue());
  expect(packets).toBe(2);
  await expect(out.locator('tbody tr')).toHaveCount(packets);
  for (const row of await out.locator('tbody tr').all()) {
    const cells = await row.getByRole('cell').allTextContents();
    expect(Number(cells[2])).toBe(0);
    expect(Number(cells[3])).toBe(1);
  }
  const axe = await new AxeBuilder({ page }).include('#tc-out')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);

  await panel.getByLabel('Mix strategy').selectOption('pool');
  await expect(out.locator('table')).toHaveCount(0);
  await panel.getByRole('button', { name: 'Run the network' }).click();
  await expect(out.getByRole('heading', { name: 'No packets delivered' })).toBeVisible();
  await expect(out).toContainText('0 of 2 packets');
  await expect(panel.locator('#tc-status')).toHaveText(
    '2 packets were queued at the first mixes before round 1. The scheduler ran for 1 round.'
  );
  await expect(out.locator('.meter')).toHaveCount(0);

  await panel.getByLabel('Mix strategy').selectOption('immediate');
  await panel.getByLabel('Cover packets per real message').fill('2');
  await panel.getByRole('button', { name: 'Run the network' }).click();
  await expect(out).toContainText('6 of 6 packets');
  await expect(out.locator('tbody tr').filter({ hasText: '(cover)' })).toHaveCount(4);
  await expect(out).toContainText('SENDER CERTAIN FOR EVERY DELIVERY');
  await expect(out).toContainText('leaves open which of that person’s messages');
});
