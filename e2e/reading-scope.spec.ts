import { test, expect } from '@playwright/test';

test.use({ javaScriptEnabled: false });

test('the comparison names the nonce and performance assumptions', async ({ page }) => {
  await page.goto('./');
  const comparison = page.getByText(/Correct Ed25519 signing derives its nonce/);
  await expect(comparison).toContainText('Key generation still needs strong randomness.');
  await expect(comparison).toContainText('Ed25519 signatures are 64 bytes.');
  await expect(comparison).toContainText('does not benchmark Ed25519 against P-256');
});
