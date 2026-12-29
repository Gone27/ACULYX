import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  testMatch: ['lifecycle.spec.ts'],
  // One test includes both builds' 60 s mutation and 30 s settling intervals
  // plus all three matched runs. Allow the full protocol on slower machines.
  timeout: 900_000,
  workers: 1,
  reporter: 'line',
  use: {
    headless: true,
  },
});
