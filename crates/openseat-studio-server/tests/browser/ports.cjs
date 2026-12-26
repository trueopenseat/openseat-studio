// The ports of a session: shared with a person and by a public link, visited,
// and taken back, against the whole server. See `tests/pages.rs`, which
// starts this script.
'use strict';

const assert = require('node:assert/strict');
const { run } = require('./common.cjs');
const { visitor, pictured, sign_in } = require('./visit.cjs');

const { origin, content, name, password } = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);

run([new URL(origin).hostname, `*.${content}`], async (browser, out, step) => {
  const visit = visitor(browser, origin, out);
  const page = await visit();
  const body = (of) => of.locator('body').innerText();
  const on_port = (of, port) => of.getByRole('heading', { name: `The program on ${port}` }).waitFor();
  const row = (port) => page.locator('#ports > .card > ul > li').filter({ hasText: `Port ${port}` });
  let ports;
  let shared;
  let link;

  await step('the page says what listens', async () => {
    await page.goto('/');
    await sign_in(page, name, password);
    await page.goto('/launch');
    await page.getByRole('radio', { name: 'Terminal' }).check();
    await page.getByRole('button', { name: /^Start/ }).click();
    await page.waitForURL('**/sessions/*');
    await page.getByRole('link', { name: 'Ports' }).click();
    await page.waitForURL('**/ports');
    ports = page.url();
    // The first report comes a moment after the start.
    for (let i = 0; i < 40 && await row(8080).count() === 0; i += 1) {
      await page.waitForTimeout(500);
      await page.reload();
    }
    assert.match(await row(8080).innerText(), /only you/);
    assert.match(await body(page), /product\.sock[\s\S]*for its owner alone/);
    assert.equal(await page.locator('#ports').getAttribute('data-live'), '30');
    shared = await row(8080).getByRole('link', { name: /^Open/ }).getAttribute('href');
    await pictured(page, 'ports-none');
  });

  await step('share with a person', async () => {
    await row(8080).getByRole('link', { name: /^Share/ }).click();
    // The audiences that there are, and what each of them means.
    const tabs = page.getByRole('navigation', { name: 'With whom' }).getByRole('link');
    assert.deepEqual(await tabs.allInnerTexts(), ['People and groups', 'Everybody here', 'Public link']);
    const text = await body(page);
    assert.match(text, /Only the people you name[\s\S]*after they sign in/);
    assert.match(text, /reach the program itself[\s\S]*whatever else listens on port 8080/);
    assert.match(text, /run commands as you/);
    await pictured(page, 'share-people');
    const who = page.getByLabel('Who gets in');
    await who.fill('bob\ngroup:nobody-has-it');
    await page.getByRole('button', { name: 'Share the port' }).click();
    await page.getByText('sharing.principal_unknown').first().waitFor();
    assert.match(await body(page), /group:nobody-has-it/);
    await pictured(page, 'share-refused');
    await page.goto(ports);
    assert.match(await row(8080).innerText(), /only you/);
    await row(8080).getByRole('link', { name: /^Share/ }).click();
    await who.fill('bob');
    await page.getByLabel('The share ends').selectOption({ label: 'After 1 hour' });
    await page.getByRole('button', { name: 'Share the port' }).click();
    await page.waitForURL(ports);
    assert.match(await row(8080).innerText(), /Shared with bob\s+ends in/);
  });

  await step('a public link is shown once', async () => {
    await row(9090).getByRole('link', { name: /^Share/ }).click();
    await page.getByRole('link', { name: 'Public link' }).click();
    assert.match(await body(page), /Anyone who has the link gets in, without an account/);
    const life = page.getByLabel('The share ends');
    assert.equal(await life.locator('option:checked').innerText(), 'After 1 day');
    assert.ok(!(await life.innerText()).includes('session stops'));
    await pictured(page, 'share-link');
    await page.getByRole('button', { name: 'Create the link' }).click();
    await page.getByRole('heading', { name: 'Your public link' }).waitFor();
    link = await page.locator('#secret').innerText();
    assert.match(link, /-p9090\..*\/oss_link_[\w-]{43}$/);
    await pictured(page, 'link-created', { mask: [page.locator('#secret')] });
    await page.getByRole('link', { name: 'I have copied it' }).click();
    await page.waitForURL(ports);
    assert.match(await row(9090).innerText(), /Public link\s+ends/);
    assert.ok(!(await page.content()).includes('oss_link_'));
    await pictured(page, 'ports-shared');
    const small = await visit({ viewport: { width: 360, height: 740 }, storageState: await page.context().storageState() });
    await small.goto(ports);
    const wide = await small.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    assert.ok(wide <= 0, `${wide} px too wide`);
    await pictured(small, 'ports-narrow');
    await small.context().close();
  });

  const guest = await visit({ javaScriptEnabled: false });
  await step('a visitor meets the warning first', async () => {
    const asked = [];
    guest.on('request', (request) => asked.push([request.url(), request.headers().referer ?? '']));
    await guest.goto(link);
    await guest.getByRole('heading', { name: 'ana shared something with you' }).waitFor();
    assert.equal(await guest.locator('input').count(), 0);
    assert.match(await body(guest), /never asks for a password/);
    await pictured(guest, 'link-warning');
    await guest.getByRole('button', { name: 'Continue' }).click();
    await on_port(guest, 9090);
    const host = new URL(link).origin;
    assert.equal(guest.url(), `${host}/`);
    // The credential is in the address of the link and goes nowhere else.
    for (const [url, referer] of asked) {
      assert.ok(url === link || !url.includes('oss_link_'), url);
      assert.ok(!referer.includes('oss_link_'), referer);
    }
    const cookies = await guest.context().cookies();
    assert.equal(cookies.length, 1);
    const [cookie] = cookies;
    assert.ok(cookie.httpOnly && cookie.secure && cookie.path === '/');
    assert.equal(cookie.domain, new URL(host).hostname);
    // It opens this port and nothing beside it.
    const port = new URL(shared);
    await guest.goto(shared);
    assert.equal(new URL(guest.url()).pathname, '/auth/sign-in');
    await guest.goto(port.origin.replace('-p8080', ''));
    assert.equal(new URL(guest.url()).pathname, '/auth/sign-in');
    await guest.goto(ports);
    assert.equal(new URL(guest.url()).pathname, '/auth/sign-in');
  });

  await step('the page is the owner\'s, and the port is open to who was named', async () => {
    for (const other of ['bob', 'adm']) {
      const theirs = await visit();
      await theirs.goto(shared);
      await sign_in(theirs, other, password);
      if (other === 'bob') {
        await on_port(theirs, 8080);
      } else {
        await theirs.getByText('access.denied').first().waitFor();
      }
      const answer = await theirs.goto(ports);
      assert.equal(answer.status(), 403);
      const text = await body(theirs);
      for (const part of ['8080', '9090', 'Shared', name]) assert.ok(!text.includes(part), part);
      await theirs.context().close();
    }
  });

  await step('the end of a link is the end for its visitors', async () => {
    // Opened now, and pressed when the hour is over.
    const late = await page.context().newPage();
    await late.goto(ports);
    await late.getByRole('link', { name: /port 8080 with bob/ }).click();
    await late.getByRole('heading', { name: 'End this share?' }).waitFor();
    assert.match(await body(late), /port 8080[\s\S]*bob/);

    await row(9090).getByRole('link', { name: /^End/ }).click();
    assert.match(await body(page), /port 9090[\s\S]*anyone with the link/);
    await pictured(page, 'share-end');
    await page.getByRole('button', { name: /^End the share/ }).click();
    await page.waitForURL(ports);
    assert.match(await row(9090).innerText(), /only you/);
    const over = await guest.goto(new URL(link).origin);
    assert.equal(over.status(), 404);
    await pictured(guest, 'link-over');
    assert.equal((await guest.context().cookies()).filter((c) => c.domain === new URL(link).hostname).length, 0);
    assert.equal((await guest.goto(link)).status(), 404);

    for (let i = 0; i < 40 && await row(8080).getByText('expired', { exact: true }).count() === 0; i += 1) {
      await page.waitForTimeout(500);
      await page.reload();
    }
    await pictured(page, 'ports-expired');
    await late.getByRole('button', { name: /^End the share/ }).click();
    await late.getByText('sharing.grant_expired').first().waitFor();
  });
});
