import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    const original = crypto.getRandomValues.bind(crypto);
    let unavailable = false;
    window.addEventListener('stop-classroom-randomness', () => { unavailable = true; });
    crypto.getRandomValues = (...args) => {
      if (unavailable) throw new Error('Classroom randomness unavailable');
      return original(...args);
    };
    window.addEventListener('resume-classroom-randomness', () => { unavailable = false; });
  });
  await page.setViewportSize({ width: 380, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
});

test('Build retires old layers when a fresh packet cannot be built', async ({ page }) => {
  const out = page.locator('#build-out');
  const next = page.locator('#build-next');
  const build = page.locator('#build-run');
  const status = page.locator('#build-progress');
  await page.locator('#build-msg').fill('Café\n🔒');
  await build.click();
  for (let step = 0; step < 3; step += 1) await next.click();
  await expect(out).toContainText('Header complete');
  await expect(out).toContainText('10 UTF-8 bytes');

  await page.evaluate(() => window.dispatchEvent(new Event('stop-classroom-randomness')));
  await build.click();
  await expect(status).toContainText('Could not build a fresh packet');
  await expect(status).toHaveAttribute('role', 'status');
  await expect(out).not.toContainText('Header complete');
  await expect(build).toBeFocused();
  await expect(next).toBeDisabled();
  await expect(page.locator('#build-back')).toBeDisabled();
  await page.evaluate(() => window.dispatchEvent(new Event('resume-classroom-randomness')));
  const scan = await new AxeBuilder({ page }).include('#build-progress').include('#build-out')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.keyboard.press('Enter');
  await expect(next).toBeEnabled();
  await expect(page.locator('#build-progress')).toHaveText('Step 0 / 3');
});

test('Peel retires old delivery evidence and permits a retry', async ({ page }) => {
  await page.getByRole('tab', { name: /Peel/ }).click();
  const out = page.locator('#peel-out');
  const next = page.locator('#peel-step');
  const fresh = page.locator('#peel-new');
  for (let step = 0; step < 3; step += 1) await next.click();
  await expect(out).toContainText('Routing completed at the exit');
  await expect(out).toContainText('all 17 message bytes match this sample');

  await page.evaluate(() => window.dispatchEvent(new Event('stop-classroom-randomness')));
  await fresh.click();
  await expect(out).toContainText('Could not build a fresh sample');
  await expect(page.locator('#peel-progress')).toHaveText('Could not build a fresh sample. Try New packet again.');
  await expect(out).not.toContainText('Expected delivery identifier');
  await expect(out).not.toContainText('Routing completed at the exit');
  await expect(next).toBeDisabled();
  await expect(fresh).toBeFocused();

  await page.evaluate(() => window.dispatchEvent(new Event('resume-classroom-randomness')));
  await page.keyboard.press('Enter');
  await expect(next).toBeEnabled();
  await expect(out).toContainText('Expected delivery identifier');
  await expect(page.locator('#peel-progress')).toHaveText('At the sender — no hop taken yet');
});

test('Build preserves the message and enforces the packet’s UTF-8 byte limit', async ({ page }) => {
  const message = page.getByRole('textbox', { name: 'Message' });
  const build = page.locator('#build-run');
  const next = page.locator('#build-next');
  const output = page.locator('#build-out');
  const status = page.locator('#build-progress');
  const exact = 'é'.repeat(503);

  await message.fill(exact);
  await expect(page.locator('#build-msg-note')).toContainText('1006 of 1006 UTF-8 bytes');
  await build.click();
  await next.click();
  await expect(status).toHaveText('Step 1 / 3');
  await expect(status).toHaveAttribute('role', 'status');
  await expect(output).not.toHaveAttribute('role', 'status');
  await expect(output).toContainText('first 96 bytes');
  for (let step = 1; step < 3; step += 1) await next.click();
  await expect(output).toContainText('1006 UTF-8 bytes');

  await message.press('End');
  await message.pressSequentially('x');
  await expect(status).toContainText('Shorten the message to at most 1006 bytes before building.');
  await expect(message).toHaveAccessibleDescription(/1007 of 1006 UTF-8 bytes.*Shorten the message/);
  await expect(output).toBeEmpty();
  await expect(next).toBeDisabled();
  await build.click();
  await expect(message).toHaveValue(exact + 'x');
  await expect(message).toHaveAttribute('aria-invalid', 'true');
  await expect(status).toContainText('The message is 1007 UTF-8 bytes');
  await expect(message).toBeFocused();
  await expect(output).not.toContainText('Header complete');
  await expect(next).toBeDisabled();

  const scan = await new AxeBuilder({ page }).include('#build-msg-note').include('#build-out')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await message.fill('');
  await expect(message).toHaveAttribute('aria-invalid', 'false');
  await expect(status).toContainText('Build the packet to inspect its layers.');
  await build.click();
  for (let step = 0; step < 3; step += 1) await next.click();
  await expect(output).toContainText('0 UTF-8 bytes');
});

test('Fixed length retires the previous route measurement if sampling fails', async ({ page }) => {
  await page.getByRole('tab', { name: /Fixed length/ }).click();
  const status = page.locator('#len-status');
  const out = page.locator('#len-out');
  const length = page.getByRole('combobox', { name: 'Path length', exact: true });
  await expect(status).toContainText(/packet 1248 bytes.*for 3 hops/);
  await out.locator('summary').click();

  await page.evaluate(() => window.dispatchEvent(new Event('stop-classroom-randomness')));
  await length.focus();
  await length.selectOption('5');
  await expect(status).toContainText('Could not measure a 5-hop packet.');
  await expect(status).not.toContainText('for 3 hops');
  await expect(out).toBeEmpty();
  await expect(length).toBeFocused();
  await page.evaluate(() => window.dispatchEvent(new Event('resume-classroom-randomness')));
  const scan = await new AxeBuilder({ page }).include('#len-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  const retry = page.locator('#len-rebuild');
  await retry.press('Enter');
  await expect(status).toContainText(/Header 224 bytes.*payload 1024 bytes.*packet 1248 bytes.*for 5 hops/);
  await expect(out.locator('details')).toHaveAttribute('open', '');
  await expect(retry).toBeFocused();
});
