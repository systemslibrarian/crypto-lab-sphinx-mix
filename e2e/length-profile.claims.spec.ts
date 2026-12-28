import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the fixed-length lesson distinguishes its packet from the Lightning v0 HTLC onion', async ({ page }) => {
  await page.setViewportSize({ width: 380, height: 844 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await page.getByRole('tab', { name: 'Fixed length', exact: true }).press('Enter');
  const length = page.getByRole('tabpanel', { name: 'Fixed length', exact: true });
  const path = length.getByLabel('Path length');
  const measured = length.getByRole('status');
  const headerBytes = 32 + 11 * 16 + 16;
  const payloadBytes = 1024;
  for (const hops of [1, 5]) {
    await path.selectOption(String(hops));
    await expect(measured).toContainText(`Header ${headerBytes} bytes · payload ${payloadBytes} bytes · packet ${headerBytes + payloadBytes} bytes — for ${hops} hop`);
    await expect(length.getByText(`filler φ: ${(hops - 1) * 32} B`, { exact: true })).toBeVisible();
  }

  await length.getByText('Compare with Lightning’s v0 HTLC onion', { exact: true }).press('Enter');
  const comparison = length.locator('#lightning-packet-comparison');
  await expect(comparison).toContainText('176-byte routing block');
  await expect(comparison).toContainText('16-byte header MAC');
  await expect(comparison).toContainText('1,300-byte routing-information field');
  await expect(comparison).toContainText('32-byte outer HMAC');
  const lightningBytes = 1 + 33 + 1300 + 32;
  await expect(comparison).toContainText(`${lightningBytes.toLocaleString('en-US')}-byte onion packet`);
  await expect(comparison.getByRole('link', { name: 'Lightning BOLT #4, Packet Structure' }))
    .toHaveAttribute('href', 'https://github.com/lightning/bolts/blob/master/04-onion-routing.md#packet-structure');
  const scan = await new AxeBuilder({ page }).include('#panel-length')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await page.getByRole('tab', { name: 'Build a path', exact: true }).press('Enter');
  const build = page.getByRole('tabpanel', { name: 'Build a path', exact: true });
  const next = build.getByRole('button', { name: /Next/ });
  for (let hop = 0; hop < 3; hop += 1) await next.press('Enter');
  await expect(build.locator('dt:text-is("Teaching packet size") + dd'))
    .toHaveText(`${headerBytes + payloadBytes} bytes before network headers`);
});
