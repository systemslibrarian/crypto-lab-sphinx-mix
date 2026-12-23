import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`exhibit tab focus stays visible on keyboard activation at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.goto('./');
    const tablist = page.getByRole('tablist', { name: 'Acts' });
    const first = tablist.getByRole('tab', { name: 'Build a path' });
    const peel = tablist.getByRole('tab', { name: 'Peel', exact: true });
    const panel = page.getByRole('tabpanel', { name: 'Peel', exact: true });

    await first.focus();
    await page.keyboard.press('ArrowRight');
    await expect(peel).toBeFocused();
    await expect(peel).toHaveAttribute('aria-selected', 'true');
    await expect(peel).toBeInViewport({ ratio: 0.99 });

    for (const key of ['Enter', 'Space']) {
      await page.keyboard.press(key);
      await expect(peel).toBeFocused();
      await expect(peel).toBeInViewport({ ratio: 0.99 });
    }

    await page.keyboard.press('Tab');
    await expect(panel).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(peel).toBeFocused();
    await expect(peel).toBeInViewport({ ratio: 0.99 });

    const scan = await new AxeBuilder({ page }).include('[role="tablist"]').include('#panel-peel')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);

    await peel.click();
    await expect.poll(() => panel.evaluate((element) =>
      Math.abs(element.getBoundingClientRect().top - parseFloat(getComputedStyle(element).scrollMarginTop))
    )).toBeLessThanOrEqual(2);
  });
}
