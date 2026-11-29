import { test, expect } from '@playwright/test';

test.use({ javaScriptEnabled: false });

test('the comparison names the nonce and performance assumptions', async ({ page }) => {
  await page.goto('./');
  const comparison = page.locator('#tab-1 > p').first();
  await expect(comparison).toContainText('Key generation still needs strong randomness.');
  await expect(comparison).toContainText('correct, fault-free execution');
  await expect(comparison).toContainText('Active faults and leakage');
  await expect(comparison).toContainText('Ed25519 signatures are 64 bytes.');
  await expect(comparison).toContainText('does not benchmark Ed25519 against P-256');
});

test('the small-order exhibit states the precise malicious-key boundary', async ({ page }) => {
  await page.goto('./');
  const pitfalls = page.locator('#tab-3');
  await expect(pitfalls).toContainText('malicious-key message-binding failure');
  await expect(pitfalls).toContainText('not an EUF-CMA forgery against an honestly generated Ed25519 key');
  await expect(pitfalls).toContainText('Taming the many EdDSAs');
  await expect(pitfalls.locator('a[href="https://eprint.iacr.org/2020/823"]')).toHaveAttribute(
    'href',
    'https://eprint.iacr.org/2020/823',
  );
  await expect(pitfalls.locator('a[href="https://eprint.iacr.org/2020/1244"]')).toHaveAttribute(
    'href',
    'https://eprint.iacr.org/2020/1244',
  );
});
