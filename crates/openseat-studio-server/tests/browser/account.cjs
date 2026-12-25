// The account, its tokens, the command line and a long list, against the
// whole server. See `tests/pages.rs`, which starts this script.
'use strict';

const assert = require('node:assert/strict');
const { run } = require('./common.cjs');
const { visitor, pictured, sign_in } = require('./visit.cjs');

const input = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);
const { origin, name, password, sessions } = input;

run([new URL(origin).hostname], async (browser, out, step) => {
  const visit = visitor(browser, origin, out);
  const page = await visit();
  await page.goto('/');
  await sign_in(page, name, password);
  await page.getByRole('heading', { name: 'Your sessions' }).waitFor();

  await step('a long list has pages', async () => {
    const seen = new Set();
    let pages = 0;
    for (;;) {
      pages += 1;
      const names = await page.locator('#sessions li code').allTextContents();
      assert.ok(names.length > 0);
      for (const one of names) {
        assert.ok(!seen.has(one), `${one} is on two pages`);
        seen.add(one);
      }
      const older = page.getByRole('link', { name: 'Older sessions' });
      if (await older.count() === 0) break;
      await older.click();
      await page.waitForURL(/cursor=/);
    }
    // All of them, and none of somebody else.
    assert.equal(seen.size, sessions);
    assert.ok(pages > 1);
    await pictured(page, 'home-last-page');
    await page.getByRole('link', { name: 'Newest sessions' }).click();
    await page.waitForURL(`${origin}/`);
    // An address that was changed by hand is refused and breaks nothing.
    const changed = await page.goto('/?cursor=nonsense');
    assert.equal(changed.status(), 400);
  });

  const asks = (token) => page.evaluate(async (bearer) => {
    const headers = { Authorization: `Bearer ${bearer}` };
    return (await fetch('/api/v1/me', { headers, credentials: 'omit' })).status;
  }, token);

  await step('a token works until it is revoked', async () => {
    await page.goto('/tokens');
    await page.getByLabel('Name', { exact: true }).fill('nightly <report>');
    await page.getByRole('checkbox', { name: /^session/ }).uncheck();
    await page.getByRole('button', { name: 'Create the token' }).click();
    await page.getByRole('heading', { name: 'Your new token' }).waitFor();
    const token = (await page.locator('body').innerText()).match(/oss_[\w-]+/)?.[0];
    assert.ok(token);
    await pictured(page, 'token-real', { mask: [page.getByText(token)] });
    assert.equal(await asks(token), 200);
    await page.goto('/tokens');
    assert.ok(!(await page.content()).includes(token));
    await page.getByRole('link', { name: 'Revoke nightly <report>' }).click();
    await page.getByRole('button', { name: /^Revoke the token/ }).click();
    await page.waitForURL(`${origin}/tokens`);
    await page.getByText(/revoked/).first().waitFor();
    assert.equal(await asks(token), 401);
  });

  await step('another browser is signed out from here', async () => {
    const other = await visit();
    await other.goto('/');
    await sign_in(other, name, password);
    await other.getByRole('heading', { name: 'Your sessions' }).waitFor();
    await page.goto('/tokens');
    await page.getByRole('listitem').filter({ hasText: 'Another browser' }).first()
      .getByRole('button', { name: /^End/ }).waitFor();
    await pictured(page, 'account-real');
    // The newest of the others is the one that was just opened.
    for (;;) {
      const end = page.getByRole('listitem').filter({ hasText: 'Another browser' }).getByRole('button', { name: /^End/ });
      if (await end.count() === 0) break;
      const before = await end.count();
      await end.first().click();
      await page.waitForFunction((n) => [...document.querySelectorAll('li')]
        .filter((li) => li.textContent.includes('Another browser')).length < n, before);
    }
    await other.goto('/');
    assert.equal(new URL(other.url()).pathname, '/auth/sign-in');
    await other.context().close();
  });

  await step('the command line is let in, or refused', async () => {
    await page.goto('/auth/device');
    await page.getByLabel('Code').fill('BCDF-GHJK');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('alert').waitFor();
    // As people type it.
    await page.getByLabel('Code').fill(input.approve.toLowerCase().replace('-', ' '));
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('heading', { name: 'Connect this computer?' }).waitFor();
    await page.getByText('laptop').waitFor();
    await pictured(page, 'device-confirm');
    await page.getByRole('button', { name: 'Approve' }).click();
    await page.getByRole('heading', { name: 'The command line is connected' }).waitFor();
    await pictured(page, 'device-done');

    // The address with the code decides nothing by itself.
    await page.goto(`/auth/device?user_code=${input.refuse}`);
    assert.equal(await page.getByLabel('Code').inputValue(), input.refuse);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByText('<b>stranger</b>').waitFor();
    await page.getByRole('button', { name: 'Refuse' }).click();
    await page.getByRole('heading', { name: 'The request is refused' }).waitFor();
    // A code works once.
    await page.goto('/auth/device');
    await page.getByLabel('Code').fill(input.approve);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('alert').waitFor();
  });
});
