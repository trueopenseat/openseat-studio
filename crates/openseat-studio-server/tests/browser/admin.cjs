// The pages of the administrators in Chromium, for the test in
// `src/web/tests/browser.rs`.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { look, run } = require('./common.cjs');

const input = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);
const { origin, sessions, bob, event } = input;
// With this name of a directory each page is also saved as a picture.
const pictures = process.env.STUDIO_SCREENSHOTS;

run([input.host], async (browser, out, step) => {
  const visit = async (options = {}, cookie = input.cookie.value) => {
    const context = await browser.newContext({ baseURL: origin, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...options });
    context.setDefaultTimeout(10_000);
    await context.addCookies([{ name: input.cookie.name, value: cookie, url: origin, secure: true, httpOnly: true, sameSite: 'Lax' }]);
    const page = await context.newPage();
    page.on('console', (m) => { if (m.type() === 'error' && !/status of 4\d\d/.test(m.text())) out.complaints.push(m.text()); });
    page.on('pageerror', (e) => out.complaints.push(String(e)));
    page.on('request', (r) => { if (!r.url().startsWith(`${origin}/`)) out.complaints.push(`outside: ${r.url()}`); });
    return page;
  };
  const control = async (answers = []) => {
    const got = await fetch(input.control, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(answers) });
    assert.equal(got.status, 200);
    return got.json();
  };
  const one = sessions[0];
  const pages = {
    users: '/admin/users', user: `/admin/users/${bob}`, 'user-delete': `/admin/users/${bob}?confirm=delete`, 'user-pin': `/admin/users/${bob}?confirm=clear-pin&of=host`,
    sessions: '/admin/sessions', session: `/admin/sessions/${one.id}`, 'session-force': `/admin/sessions/${sessions[4].id}?confirm=force-delete`,
    policy: '/admin/policy', types: '/admin/session-types', type: '/admin/session-types?type=jupyterlab',
    audit: '/admin/audit', 'audit-filter': '/admin/audit?outcome=denied&since=2027-01-01', event: `/admin/audit/${event}`,
    export: '/admin/audit?export=1&outcome=denied&since=2027-01-01', operations: '/admin/operations',
  };
  const picture = async (page, name) => {
    if (!pictures) return;
    fs.mkdirSync(pictures, { recursive: true });
    await page.screenshot({ path: path.join(pictures, `admin-${name}.png`), fullPage: true });
  };

  // All of it is gathered first, so that one run tells everything.
  const wrong = {};
  for (const [mode, options] of Object.entries({
    light: {},
    dark: { colorScheme: 'dark' },
    small: { viewport: { width: 390, height: 844 } },
    narrow: { viewport: { width: 320, height: 640 }, colorScheme: 'dark' },
  })) {
    await step(`looks: ${mode}`, async () => {
      const page = await visit(options);
      for (const [name, address] of Object.entries(pages)) {
        const got = await page.goto(address);
        assert.equal(got.status(), 200, name);
        const found = await page.evaluate(look);
        if (found.length) wrong[`${name} ${mode}`] = found;
        await picture(page, `${name}-${mode}`);
      }
      const old = await visit(options, input.stale);
      await old.goto(pages.user);
      const found = await old.evaluate(look);
      if (found.length) wrong[`stale ${mode}`] = found;
      await picture(old, `stale-${mode}`);
      await page.context().close();
      await old.context().close();
    });
  }

  await step('nothing is wrong with the looks', async () => assert.deepEqual(wrong, {}));

  await step('without scripts: a person is disabled', async () => {
    const page = await visit({ javaScriptEnabled: false });
    await control([[`POST /api/v1/users/${bob}/disable`, 200, { id: bob, name: 'bob', display_name: null, disabled_at: null, roles: ['user'], created_at: one.created_at }]]);
    await page.goto('/');
    await page.getByRole('link', { name: 'Admin' }).click();
    await page.getByRole('link', { name: 'bob', exact: true }).click();
    await page.getByRole('link', { name: 'Disable bob' }).click();
    await page.getByRole('heading', { name: 'Disable this user?' }).waitFor();
    await page.getByRole('button', { name: 'Disable the user bob' }).click();
    await page.waitForURL(`**/admin/users/${bob}`);
    assert.deepEqual((await control()).map((c) => c.what), [`POST /api/v1/users/${bob}/disable`]);
    await page.context().close();
  });

  await step('a table stays a table for a screen reader', async () => {
    for (const options of [{}, { viewport: { width: 390, height: 844 } }]) {
      const page = await visit(options);
      await page.goto('/admin/sessions');
      const table = page.getByRole('table', { name: 'Sessions of everybody' });
      assert.equal(await table.getByRole('row').count(), sessions.length + 1);
      assert.equal(await table.getByRole('columnheader', { name: 'Memory' }).count(), 1);
      assert.equal(await table.getByRole('cell', { name: '1.5 GiB' }).count(), 1);
      await page.context().close();
    }
  });

  await step('on a phone each text has the width that is there', async () => {
    const page = await visit({ viewport: { width: 320, height: 640 } });
    await page.goto('/admin/session-types');
    const wide = await page.locator('td.wide').first().evaluate((cell) => cell.clientWidth / cell.parentElement.clientWidth);
    assert.ok(wide > 0.8, `${wide}`);
    await page.context().close();
  });

  await step('with the keyboard alone: the policy is asked', async () => {
    const page = await visit();
    await page.goto('/admin/policy');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    // Past the areas to the first field of the form.
    for (let i = 0; i < 20 && await page.evaluate(() => document.activeElement.id) !== 'user'; i++) await page.keyboard.press('Tab');
    await page.keyboard.type('bob');
    await page.keyboard.press('Enter');
    await page.getByRole('heading', { name: 'What the policy says' }).waitFor();
    assert.deepEqual(await page.evaluate(look), []);
    await picture(page, 'explained-light');
    await page.setViewportSize({ width: 390, height: 844 });
    await picture(page, 'explained-small');
    await page.context().close();
  });
});
