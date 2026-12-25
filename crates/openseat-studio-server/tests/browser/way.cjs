// From the first sign-in to the product, against the whole server. See
// `tests/pages.rs`, which starts this script.
'use strict';

const assert = require('node:assert/strict');
const { run } = require('./common.cjs');
const { visitor, pictured, sign_in: visit_sign_in } = require('./visit.cjs');

const { origin, content, name, once, auto } = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);
const password = 'four ordinary words here';

run([new URL(origin).hostname, `*.${content}`], async (browser, out, step) => {
  const visit = visitor(browser, origin, out);
  const shot = (page, what) => auto || pictured(page, what);
  const sign_in = (page, secret) => visit_sign_in(page, name, secret);
  // The browser stands on the product, at this path.
  const at_product = async (page, where) => {
    await page.getByRole('heading', { name: 'The product' }).waitFor();
    assert.equal(await page.locator('#path').textContent(), where);
    const url = new URL(page.url());
    assert.match(url.hostname, new RegExp(`^[a-z2-7]{16}\\.${content.replaceAll('.', '\\.')}$`));
    assert.equal(url.pathname + url.search, where);
    return url.origin;
  };

  const page = await visit();
  let session;
  let host;

  await step('sign in with a one-time password', async () => {
    await page.goto('/');
    assert.equal(new URL(page.url()).pathname, '/auth/sign-in');
    await shot(page, 'sign-in-first');
    await sign_in(page, 'not the password');
    await page.getByRole('alert').waitFor();
    await shot(page, 'sign-in-refused');
    await sign_in(page, once);
    await page.getByRole('heading', { name: 'Choose a password' }).waitFor();
    await shot(page, 'choose-password');
    await page.getByLabel('New password', { exact: true }).fill(password);
    await page.getByLabel('The same password again').fill(password);
    await page.getByRole('button', { name: /^Save/ }).click();
    await page.getByRole('heading', { name: 'You have no sessions yet' }).waitFor();
    await shot(page, 'home-empty');
  });

  await step('start a session and open it', async () => {
    await page.getByRole('link', { name: 'Start your first session' }).click();
    await shot(page, 'launch-real');
    await page.getByRole('radio', { name: 'Terminal' }).check();
    await page.getByRole('button', { name: /^Start/ }).click();
    await page.waitForURL('**/sessions/*');
    session = page.url();
    // The page follows the start by itself.
    await page.locator('[data-state=running]').first().waitFor();
    await shot(page, 'detail-real');
    await page.getByRole('link', { name: /^Open Terminal/ }).click();
    host = await at_product(page, '/');
  });

  if (auto) await step('a stopped session starts by its address', async () => {
    await page.goto(session);
    await page.getByRole('button', { name: /^Stop/ }).click();
    await page.locator('[data-state=stopped]').first().waitFor();
    await page.goto(`${host}/lab?a=b`);
    await at_product(page, '/lab?a=b');
  });

  if (!auto) await step('a stopped session starts by the button only', async () => {
    await page.goto(session);
    await page.getByRole('button', { name: /^Stop/ }).click();
    await page.locator('[data-state=stopped]').first().waitFor();
    // An address of the product itself leads to the open page.
    await page.goto(`${host}/lab?a=b&c=d`);
    await page.getByRole('heading', { name: 'Terminal is stopped' }).waitFor();
    assert.equal(new URL(page.url()).origin, origin);
    await shot(page, 'open-stopped');
    await page.reload();
    await page.locator('[data-state=stopped]').waitFor();
    await page.getByRole('button', { name: /^Resume/ }).click();
    await page.getByRole('heading', { name: 'Terminal is starting' }).waitFor();
    await shot(page, 'open-starting');
    // It goes on by itself, to where the person wanted to go.
    await at_product(page, '/lab?a=b&c=d');
  });

  if (!auto) await step('the same without scripts, from a new browser', async () => {
    const other = await visit({ javaScriptEnabled: false });
    await page.goto(session);
    await page.getByRole('button', { name: /^Stop/ }).click();
    await page.locator('[data-state=stopped]').first().waitFor();
    // Signed out: the sign-in keeps the way.
    await other.goto(`${host}/lab`);
    await sign_in(other, password);
    await other.getByRole('button', { name: /^Resume/ }).click();
    await other.getByRole('heading', { name: 'Terminal is starting' }).waitFor();
    await at_product(other, '/lab');
    await other.context().close();
  });

  await step('delete it and sign out', async () => {
    await page.goto(session);
    await page.getByRole('link', { name: /^Delete/ }).click();
    await page.getByRole('button', { name: 'Delete the session' }).click();
    await page.waitForURL(`${origin}/`);
    await page.getByRole('heading', { name: 'You have no sessions yet' }).waitFor();
    // What is gone looks like what never was.
    const gone = await page.goto(`${host}/lab`);
    assert.equal(gone.status(), 403);
    await shot(page, 'open-denied');
    await page.goto('/');
    await page.getByRole('button', { name: 'Sign out' }).click();
    await page.waitForURL('**/auth/sign-in');
    await page.goto('/tokens');
    assert.equal(new URL(page.url()).pathname, '/auth/sign-in');
  });
});
