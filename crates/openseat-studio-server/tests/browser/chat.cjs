// Whether the real editor has its AI chat. See `tests/pages.rs`, which starts
// this script.
'use strict';

const assert = require('node:assert/strict');
const { run } = require('./common.cjs');
const { visitor, pictured, sign_in } = require('./visit.cjs');

const { origin, content, name, password, case: which } = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);

const chat = which === 'on';

run([new URL(origin).hostname, `*.${content}`], async (browser, out, step) => {
  const page = await visitor(browser, origin, out, { real: true })();
  page.context().setDefaultTimeout(60_000);
  const elsewhere = new Set();
  page.context().on('request', (request) => {
    const { protocol, hostname } = new URL(request.url());
    const ours = hostname === new URL(origin).hostname || hostname.endsWith(`.${content}`);
    if (/^(https?|wss?):$/.test(protocol) && !ours) elsewhere.add(hostname);
  });
  // The names of the commands that the palette has for these words.
  const commands = async (words) => {
    await page.keyboard.press('F1');
    const input = page.locator('.quick-input-widget input[type=text]');
    await input.waitFor();
    await input.fill(`>${words}`);
    await page.waitForTimeout(1500);
    const names = await page.locator('.quick-input-list .monaco-list-row')
      .evaluateAll((rows) => rows.map((row) => row.getAttribute('aria-label')));
    await page.keyboard.press('Escape');
    return names;
  };

  await step('open the editor', async () => {
    await page.goto('/');
    await sign_in(page, name, password);
    await page.getByRole('heading', { name: 'You have no sessions yet' }).waitFor();
    await page.goto('/launch');
    await page.getByRole('radio', { name: 'code-server' }).check();
    await page.getByRole('button', { name: /^Start/ }).click();
    await page.waitForURL('**/sessions/*');
    await page.locator('[data-state=running]').first().waitFor();
    await page.getByRole('link', { name: /^Open\s/ }).click();
    await page.locator('.monaco-workbench').waitFor();
    // Long enough for what the editor starts after its window is there.
    await page.waitForTimeout(20_000);
    await pictured(page, `product-editor-chat-${which}`);
  });

  await step(`the chat with the case ${which}`, async () => {
    const view = page.locator('.interactive-session, .chat-widget, .chat-setup-view');
    const names = await commands('chat');
    if (chat) {
      assert.ok((await view.count()) > 0, 'the panel');
      assert.ok(names.length > 5, names.join());
      return;
    }
    if (which === 'off') {
      assert.equal(await view.count(), 0, 'the panel');
      assert.equal(await page.locator('.part.auxiliarybar').isVisible(), false, 'the side bar');
      // The product keeps this one, and it opens no chat.
      assert.deepEqual(names, ['Chat: Use AI Features with Copilot for free...']);
      await page.keyboard.press('F1');
      await page.keyboard.type('Use AI Features');
      await page.waitForTimeout(1500);
      await page.keyboard.press('Enter');
      await page.waitForTimeout(8000);
      await pictured(page, 'product-editor-chat-asked-for');
      assert.equal(await view.count(), 0, 'the panel, after it was asked for');
    }
    assert.deepEqual([...elsewhere], []);
  });
});
