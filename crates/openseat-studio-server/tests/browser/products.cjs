// A real terminal and a real editor, opened from the pages. See
// `tests/pages.rs`, which starts this script.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { run } = require('./common.cjs');
const { visitor, pictured, sign_in } = require('./visit.cjs');

const { origin, content, name, password, home } = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);

run([new URL(origin).hostname, `*.${content}`], async (browser, out, step) => {
  const page = await visitor(browser, origin, out, { real: true })();
  page.context().setDefaultTimeout(60_000);
  await page.goto('/');
  await sign_in(page, name, password);
  await page.getByRole('heading', { name: 'You have no sessions yet' }).waitFor();

  const start = async (kind) => {
    await page.goto('/launch');
    await page.getByRole('radio', { name: kind }).check();
    await page.getByRole('button', { name: /^Start/ }).click();
    await page.waitForURL('**/sessions/*');
    const session = page.url();
    await page.locator('[data-state=running]').first().waitFor();
    return session;
  };
  const open = async () => {
    await page.getByRole('link', { name: /^Open\s/ }).click();
    await page.waitForURL((url) => url.hostname.endsWith(`.${content}`) && !url.pathname.startsWith('/.openseat'));
  };
  // What is typed before the terminal has its socket is lost, so this waits
  // for the first output after `work` has led to the page.
  const terminal = async (work) => {
    const wrote = new Promise((resolve) => {
      page.once('websocket', (socket) => socket.once('framereceived', resolve));
    });
    await work();
    await page.locator('.xterm-screen').waitFor();
    await wrote;
  };
  const file = async (what, text) => {
    for (let n = 0; n < 200; n += 1) {
      if (fs.existsSync(path.join(home, what)) && fs.readFileSync(path.join(home, what), 'utf8') === text) return;
      await page.waitForTimeout(50);
    }
    assert.fail(`${what} was not written`);
  };
  const type = async (line) => {
    await page.locator('.xterm-helper-textarea').first().focus();
    await page.keyboard.type(line);
    await page.keyboard.press('Enter');
  };

  let session;
  await step('a command in the terminal', async () => {
    session = await start('Terminal');
    await pictured(page, 'product-terminal-detail');
    await terminal(open);
    await type('kept=yes; echo $((6 * 7)) > made-in-the-terminal.txt; cat made-in-the-terminal.txt');
    await file('made-in-the-terminal.txt', '42\n');
    // The shell stays when the page is loaded again.
    await terminal(() => page.reload());
    await type('echo $kept > second.txt');
    await pictured(page, 'product-terminal');
    await file('second.txt', 'yes\n');
  });

  await step('stop and resume', async () => {
    const address = page.url();
    await page.goto(session);
    // What was typed counts as the work of the person.
    await page.getByText('Last activity').waitFor();
    await page.getByRole('button', { name: /^Stop/ }).click();
    await page.locator('[data-state=stopped]').first().waitFor();
    await page.goto(address);
    await terminal(() => page.getByRole('button', { name: /^Resume/ }).click());
    await type('cat second.txt > third.txt; echo "[$kept]" >> third.txt');
    // The files are there, and the shell is a new one.
    await file('third.txt', 'yes\n[]\n');
  });

  await step('the editor has the same home', async () => {
    await start('code-server');
    await open();
    await page.locator('.monaco-workbench').waitFor();
    await page.getByRole('treeitem', { name: /made-in-the-terminal/ }).first().waitFor();
    await pictured(page, 'product-editor');
  });
});
