// The idle policy as its owner meets it, against the whole server. See
// `tests/pages.rs`, which starts this script and moves the time.
'use strict';

const { run } = require('./common.cjs');
const assert = require('node:assert/strict');
const { visitor, pictured, sign_in } = require('./visit.cjs');

const { origin, content, name, once } = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);
const password = 'four ordinary words here';

run([new URL(origin).hostname, `*.${content}`], async (browser, out, step) => {
  const page = await visitor(browser, origin, out)();
  let session;
  const warning = page.locator('[data-policy=idle]');
  // The page is left open and nobody loads it again. Only its own clock runs
  // faster, so that it does not take half a minute for each time it asks.
  const read_until = async (what) => {
    await page.evaluate(() => { window.left_open = true; });
    const asked = [];
    const note = (request) => asked.push(request.headers()['x-openseat-studio-unattended']);
    page.on('request', note);
    for (let i = 0; i < 120 && !(await what.count()); i++) {
      await page.waitForTimeout(250);
      await page.clock.runFor(30_000);
    }
    await what.waitFor();
    page.off('request', note);
    assert.equal(await page.evaluate(() => window.left_open), true);
    // It says each time that nobody asked, so the sign-in ends as it would.
    assert.ok(asked.length > 0 && asked.every((one) => one === '1'), String(asked));
  };

  await step('start a session and open it', async () => {
    await page.goto('/');
    await sign_in(page, name, once);
    await page.getByLabel('New password', { exact: true }).fill(password);
    await page.getByLabel('The same password again').fill(password);
    await page.getByRole('button', { name: /^Save/ }).click();
    await page.getByRole('link', { name: 'Start your first session' }).click();
    await page.getByRole('radio', { name: 'Terminal' }).check();
    await page.getByRole('button', { name: /^Start/ }).click();
    await page.waitForURL('**/sessions/*');
    session = page.url();
    await page.locator('[data-state=running]').first().waitFor();
    assert.equal(await warning.count(), 0);
    await page.getByRole('link', { name: /^Open Terminal/ }).click();
    await page.getByRole('heading', { name: 'The product' }).waitFor();
  });

  await step('the warning, and once more time', async () => {
    await page.clock.install();
    await page.goto(session);
    assert.equal(await warning.count(), 0);
    await read_until(warning);
    await warning.getByText('once more').waitFor();
    await pictured(page, 'idle-warning');
    await warning.getByRole('button', { name: /^Keep running/ }).click();
    await page.waitForURL(session);
    await page.locator('[data-state=running]').first().waitFor();
    assert.equal(await warning.count(), 0);
  });

  await step('the last warning and the stop', async () => {
    await read_until(warning.getByText('as often as is allowed'));
    assert.equal(await warning.getByRole('button').count(), 0);
    await read_until(page.locator('[data-state=stopped]'));
    assert.equal(await warning.count(), 0);
    await page.getByRole('button', { name: /^Resume/ }).waitFor();
  });
});
