// The pages of the Studio over a stand-in for the API. See
// `src/web/tests/browser.rs`, which starts this script.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { run } = require('./common.cjs');

const input = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);
const { origin, sessions } = input;
// Where to keep pictures, for a look at them.
const pictures = process.env.STUDIO_SCREENSHOTS;

run([input.host], async (browser, out, step) => {
  const visit = async (options = {}) => {
    const context = await browser.newContext({
      baseURL: origin, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 }, ...options,
    });
    context.setDefaultTimeout(10_000);
    await context.addCookies([{ ...input.cookie, url: origin, secure: true, httpOnly: true, sameSite: 'Lax' }]);
    const page = await context.newPage();
    // A refusal is a page here, and the browser notes its status.
    page.on('console', (m) => { if (m.type() === 'error' && !/status of 4\d\d/.test(m.text())) out.complaints.push(m.text()); });
    page.on('pageerror', (e) => out.complaints.push(String(e)));
    page.on('request', (r) => { if (!r.url().startsWith(`${origin}/`)) out.complaints.push(`outside: ${r.url()}`); });
    return page;
  };
  // Changes answers of the stand-in; gives the changes that it was asked for.
  const control = async (answers = []) => {
    const got = await fetch(input.control, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(answers) });
    assert.equal(got.status, 200);
    return got.json();
  };
  const [running, starting, stopped, failed] = sessions;
  const token = { id: 'CCCCCCCC', owner: running.owner, label: 'ci', scopes: ['read'], created_at: running.created_at, expires_at: '2027-02-01T00:00:00.000Z', last_used_at: null, revoked_at: null, token: `oss_CCCCCCCC_${'s'.repeat(43)}` };
  const texts = { code: 'session.limit_reached', what_happened: 'You have as many sessions as you may have.', likely_cause: 'Sessions that you no longer use still exist.', user_action: 'Stop or delete one of them.', operator_action: 'Raise the limit.', retryable: 'No, not before a session has ended.' };
  const pages = {
    home: '/', launch: '/launch', 'launch-form': '/launch?preset=python',
    detail: `/sessions/${running.id}`, failed: `/sessions/${failed.id}`, delete: `/sessions/${running.id}?confirm=delete`,
    ports: `/sessions/${running.id}/ports`, share: `/sessions/${running.id}/ports?share=8080`, 'share-public': `/sessions/${running.id}/ports?share=8080&audience=public_link`,
    'share-end': `/sessions/${running.id}/ports?revoke=01920000-0000-7000-8000-000000000001`,
    account: '/tokens', revoke: '/tokens?revoke=AAAAAAAA', 'sign-in': '/auth/sign-in?again=1',
    device: '/auth/device', error: '/errors/session.limit_reached', nothing: '/nothing',
  };

  for (const [mode, options] of Object.entries({
    light: {},
    dark: { colorScheme: 'dark' },
    small: { viewport: { width: 390, height: 844 } },
    // The narrowest width that a page has to fit without scrolling sideways.
    narrow: { viewport: { width: 320, height: 640 }, colorScheme: 'dark' },
  })) {
    await step(`looks: ${mode}`, async () => {
      const page = await visit(options);
      await control([['GET /api/v1/errors/session.limit_reached', 200, texts]]);
      for (const [name, address] of Object.entries(pages)) {
        await page.goto(address);
        const found = await page.evaluate(look);
        assert.deepEqual(found, [], `${name} ${mode}`);
        if (pictures) {
          fs.mkdirSync(pictures, { recursive: true });
          await page.screenshot({ path: path.join(pictures, `${name}-${mode}.png`), fullPage: true });
        }
      }
      await page.context().close();
    });
  }

  await step('without scripts: start, stop and delete', async () => {
    const page = await visit({ javaScriptEnabled: false });
    await control([['POST /api/v1/sessions', 201, starting]]);
    await page.goto('/');
    await page.getByRole('main').getByRole('link', { name: 'New session' }).click();
    await page.getByRole('link', { name: 'Choose options' }).first().click();
    await page.getByRole('radio', { name: 'Terminal' }).check();
    await page.getByRole('radio', { name: 'large' }).check();
    await page.getByRole('button', { name: 'Start' }).click();
    await page.waitForURL(`**/sessions/${starting.id}`);
    const [made] = await control([
      [`POST /api/v1/sessions/${starting.id}/stop`, 202, { ...starting, state: 'stopping' }],
      [`DELETE /api/v1/sessions/${starting.id}`, 202, { ...starting, state: 'deleting' }],
    ]);
    assert.deepEqual(made.body, { environment: { kind: 'preset', name: 'python' }, session_type: 'terminal', resource_profile: 'large', backend: 'host' });
    await page.getByRole('button', { name: /^Stop/ }).click();
    await page.waitForURL(`**/sessions/${starting.id}`);
    await page.getByRole('link', { name: /^Delete/ }).click();
    await page.getByRole('button', { name: 'Delete the session' }).click();
    await page.waitForURL(`${origin}/`);
    const asked = (await control()).map((a) => a.what);
    assert.deepEqual(asked, [`POST /api/v1/sessions/${starting.id}/stop`, `DELETE /api/v1/sessions/${starting.id}`]);
    await page.context().close();
  });

  await step('without scripts: a token, shown once', async () => {
    const page = await visit({ javaScriptEnabled: false });
    await control([['POST /api/v1/tokens', 201, token]]);
    await page.goto('/tokens');
    await page.getByLabel('Name', { exact: true }).fill('ci');
    await page.getByRole('button', { name: 'Create the token' }).click();
    await page.getByText(token.token).waitFor();
    // A button that needs a script is not offered.
    assert.equal(await page.getByRole('button', { name: 'Copy' }).count(), 0);
    await page.goto('/tokens');
    assert.equal(await page.getByText(token.token).count(), 0);
    await control();
    await page.context().close();
  });

  await step('the keyboard alone starts a session', async () => {
    const page = await visit();
    await control([['POST /api/v1/sessions', 201, starting]]);
    await page.goto('/launch?preset=python');
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement.className), 'skip');
    await page.keyboard.press('Enter');
    const on = (test) => page.evaluate(test);
    for (let i = 0; i < 20 && !(await on(() => document.activeElement.name === 'session_type')); i++) await page.keyboard.press('Tab');
    await page.keyboard.press('ArrowDown');
    assert.equal(await on(() => document.activeElement.value), 'terminal');
    // Whoever uses the keyboard sees where they are.
    assert.ok(await on(() => {
      const outline = (e) => getComputedStyle(e).outlineStyle !== 'none';
      return outline(document.activeElement) || outline(document.activeElement.closest('label'));
    }));
    for (let i = 0; i < 20 && !(await on(() => document.activeElement.matches('main button'))); i++) await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    await page.waitForURL(`**/sessions/${starting.id}`);
    const [made] = await control();
    assert.equal(made.body.session_type, 'terminal');
    await page.context().close();
  });

  await step('a form goes out once', async () => {
    const page = await visit();
    await control([['POST /api/v1/sessions', 201, starting]]);
    await page.goto('/launch?preset=python');
    await page.evaluate(() => {
      const button = document.querySelector('main form button');
      button.click();
      button.click();
    });
    await page.waitForURL(`**/sessions/${starting.id}`);
    assert.equal((await control()).length, 1);
    await page.context().close();
  });

  await step('a session that moves is read again, and the focus stays', async () => {
    const page = await visit();
    const address = `/sessions/${starting.id}`;
    await page.goto(address);
    await page.getByRole('link', { name: /^Delete/ }).focus();
    await control([[`GET /api/v1${address}`, 200, { ...starting, state: 'running', reason: running.reason }]]);
    await page.getByRole('link', { name: /^Open Terminal/ }).waitFor();
    assert.match(await page.evaluate(() => document.activeElement.textContent), /Delete/);
    // It runs now: read less often, for the warnings of the idle policy.
    assert.equal(await page.locator('#session').getAttribute('data-live'), '30');
    await control([[`GET /api/v1${address}`, 200, starting]]);
    await page.context().close();
  });

  await step('a password can be looked at, and a token copied', async () => {
    const page = await visit({ permissions: ['clipboard-read', 'clipboard-write'] });
    await page.goto('/auth/sign-in?again=1');
    const field = page.getByLabel('Password', { exact: true });
    await field.fill('correct horse');
    await page.getByRole('button', { name: 'Show' }).click();
    assert.equal(await field.getAttribute('type'), 'text');
    await page.getByRole('button', { name: 'Hide' }).click();
    assert.equal(await field.getAttribute('type'), 'password');
    await control([['POST /api/v1/tokens', 201, token]]);
    await page.goto('/tokens');
    await page.getByLabel('Name', { exact: true }).fill('ci');
    await page.getByRole('button', { name: 'Create the token' }).click();
    await page.getByRole('button', { name: 'Copy' }).click();
    await page.getByRole('button', { name: 'Copied' }).waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), token.token);
    await page.context().close();
  });

  await step('a refusal helps', async () => {
    const page = await visit();
    await control([['POST /api/v1/sessions', input.limit.status, input.limit]]);
    await page.goto('/launch?preset=python');
    await page.getByRole('radio', { name: 'large' }).check();
    await page.getByRole('main').getByRole('button').click();
    await page.getByRole('heading', { name: 'You have the most sessions that are allowed' }).waitFor();
    assert.deepEqual(await page.evaluate(look), []);
    if (pictures) await page.screenshot({ path: path.join(pictures, 'refused-light.png'), fullPage: true });
    await page.getByRole('link', { name: 'Go back' }).click();
    await page.waitForURL('**/launch?preset=python');
    await page.goto(`/sessions/${stopped.id}`);
    await page.getByRole('button', { name: /^Resume/ }).waitFor();
    await page.context().close();
  });

  await step('text of others stays text', async () => {
    const page = await visit();
    const evil = '<img src=x onerror="window.pwned=1"><script>window.pwned=2</script>';
    await control([[`GET /api/v1/sessions/${running.id}`, 200, { ...running, reason: { ...running.reason, detail: evil } }]]);
    await page.goto(`/sessions/${running.id}`);
    assert.equal(await page.evaluate(() => window.pwned), undefined);
    assert.equal(await page.locator('main img, main script').count(), 0);
    await page.context().close();
  });
});

// Runs in the page: what is wrong with how it looks.
function look() {
  const wrong = [];
  const over = document.documentElement.scrollWidth - innerWidth;
  if (over > 0) wrong.push(`${over} pixels too wide`);
  if (document.querySelectorAll('h1').length !== 1) wrong.push('not one h1');
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 1;
  const pen = canvas.getContext('2d', { willReadFrequently: true });
  const rgba = (color) => {
    pen.clearRect(0, 0, 1, 1);
    pen.fillStyle = color;
    pen.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = pen.getImageData(0, 0, 1, 1).data;
    return [r, g, b, a / 255];
  };
  const light = (color) => {
    const [r, g, b] = color.map((c) => { c /= 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const over2 = ([r, g, b, a], under) => [r, g, b].map((c, i) => c * a + under[i] * (1 - a));
  const ground = (element) => {
    if (!element) return [255, 255, 255];
    const color = rgba(getComputedStyle(element).backgroundColor);
    return color[3] === 1 ? color.slice(0, 3) : over2(color, ground(element.parentElement));
  };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const text = walker.currentNode.data.trim();
    const element = walker.currentNode.parentElement;
    if (!text || !element.checkVisibility({ visibilityProperty: true }) || element.closest('.visually-hidden, .skip, script, noscript')) continue;
    const style = getComputedStyle(element);
    const under = ground(element);
    const [a, b] = [light(over2(rgba(style.color), under)), light(under)].sort((x, y) => y - x);
    const ratio = (a + 0.05) / (b + 0.05);
    const large = parseFloat(style.fontSize) >= 24 || (parseFloat(style.fontSize) >= 18.66 && style.fontWeight >= 700);
    if (ratio < (large ? 3 : 4.5)) wrong.push(`contrast ${ratio.toFixed(2)} of "${text.slice(0, 40)}"`);
  }
  for (const one of document.querySelectorAll('a[href], button, input:not([type=hidden]), select, textarea')) {
    if (!one.checkVisibility({ visibilityProperty: true }) || one.closest('.skip')) continue;
    const name = one.getAttribute('aria-label') || one.textContent.trim() || [...(one.labels ?? [])].map((l) => l.textContent).join('');
    if (!name) wrong.push(`no name: ${one.outerHTML.slice(0, 80)}`);
    // A link inside a sentence is as high as its line.
    const box = (one.closest('label') ?? one).getBoundingClientRect();
    const inline = getComputedStyle(one).display === 'inline';
    if (!inline && (box.width < 24 || box.height < 24)) wrong.push(`${box.width}x${box.height}: ${name.trim().slice(0, 40)}`);
  }
  return wrong;
}
