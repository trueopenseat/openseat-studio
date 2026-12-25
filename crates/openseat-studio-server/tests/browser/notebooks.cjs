// The real notebook products, opened from the pages. See `tests/pages.rs`,
// which starts this script.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { run } = require('./common.cjs');
const { visitor, pictured, sign_in } = require('./visit.cjs');

const { origin, content, name, other, password, home, types } = JSON.parse(process.env.OPENSEAT_BROWSER_TEST);

const jupyter = {
  code: (text) => `n = globals().get("n", 0) + 1; open("${text}", "w").write(str(6 * 7 + n)); print("done", n)`,
  // The editor closes brackets and quotes by itself, so the text is put in.
  async write(page, cell, text) {
    await cell.locator('.cm-content').click();
    await page.keyboard.press('Control+A');
    await page.keyboard.insertText(text);
    await page.keyboard.press('Control+Enter');
  },
  cell: (page) => page.locator('.jp-Notebook .jp-CodeCell').first(),
  async ready(page) {
    await jupyter.cell(page).waitFor();
    await page.locator('.jp-Notebook-ExecutionIndicator[data-status=idle]').first().waitFor();
    // The indicator is idle for a moment before the kernel is connected, and
    // what is run then is lost.
    await page.waitForTimeout(3000);
    await page.locator('.jp-Notebook-ExecutionIndicator[data-status=idle]').first().waitFor();
  },
  async save(page) {
    const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && r.url().includes('/api/contents/') && r.ok());
    await page.keyboard.press('Control+S');
    // The first time JupyterLab asks for a name.
    const rename = page.locator('.jp-Dialog button.jp-mod-accept');
    await Promise.race([saved, rename.click().then(() => saved)]);
  },
  output: (page, text) => page.locator('.jp-OutputArea-output', { hasText: text }).first().waitFor(),
};

const products = {
  jupyterlab: {
    ...jupyter,
    title: 'JupyterLab',
    async create(page) {
      await page.locator('.jp-LauncherCard[data-category=Notebook]').first().click();
      await jupyter.ready(page);
    },
  },
  'jupyter-notebook': {
    ...jupyter,
    title: 'Jupyter Notebook',
    async create(page) {
      const opened = page.context().waitForEvent('page');
      await page.getByText('New', { exact: true }).first().click();
      await page.getByRole('menuitem', { name: /Python 3/ }).click();
      const notebook = await opened;
      await jupyter.ready(notebook);
      return notebook;
    },
  },
  pluto: {
    title: 'Pluto.jl',
    code: (text) => `begin write("${text}", string(6 * 7 + 1)); "done " * "1" end`,
    async create(page) {
      await page.locator('a[href="new"]').first().click();
      await products.pluto.ready(page);
    },
    cell: (page) => page.locator('pluto-cell').first(),
    ready: (page) => page.locator('pluto-cell .cm-content').first().waitFor(),
    async write(page, cell, text) {
      await cell.locator('.cm-content').first().click();
      await page.keyboard.press('Control+A');
      await page.keyboard.insertText(text);
      await page.keyboard.press('Shift+Enter');
    },
    // The product saves by itself.
    save: async () => {},
    output: (page, text) => page.locator('pluto-output', { hasText: text }).first().waitFor(),
  },
};

run([new URL(origin).hostname, `*.${content}`], async (browser, out, step) => {
  const visit = visitor(browser, origin, out, { real: true });
  const main = await visit();
  const context = main.context();
  context.setDefaultTimeout(90_000);
  const elsewhere = new Set();
  const secrets = new Set();
  const frames = { sent: 0, received: 0 };
  const seen = (address) => {
    const { protocol, hostname } = new URL(address);
    const ours = hostname === new URL(origin).hostname || hostname.endsWith(`.${content}`);
    if (/^(https?|wss?):$/.test(protocol) && !ours) elsewhere.add(hostname);
    // The secret of the bridge has this form.
    if (/[?&#](token|secret)=|[0-9a-f]{64}/.test(address)) secrets.add(address);
  };
  // One that the policy of the page stopped was never sent.
  context.on('requestfinished', (request) => seen(request.url()));
  context.on('requestfailed', (request) => {
    if (request.failure()?.errorText !== 'csp') seen(request.url());
  });
  const watch = (page) => page.on('websocket', (socket) => {
    seen(socket.url());
    socket.on('framesent', () => { frames.sent += 1; });
    socket.on('framereceived', () => { frames.received += 1; });
  });
  watch(main);
  context.on('page', watch);

  const file = async (what, text) => {
    // Pluto runs a new notebook in its own directory in the home.
    const place = path.join(home, what.startsWith('pluto') ? '.julia/pluto_notebooks' : '', what);
    for (let n = 0; n < 1200; n += 1) {
      if (fs.existsSync(place) && fs.readFileSync(place, 'utf8') === text) return;
      await main.waitForTimeout(100);
    }
    assert.fail(`${what} was not written`);
  };

  await main.goto('/');
  await sign_in(main, name, password);
  await main.getByRole('heading', { name: 'You have no sessions yet' }).waitFor();
  const stranger = await visit();
  await stranger.goto('/');
  await sign_in(stranger, other, password);
  await stranger.getByRole('heading', { name: 'You have no sessions yet' }).waitFor();

  for (const type of types) {
    const product = products[type];
    let session;
    let notebook;
    await step(`${type}: open and run a cell`, async () => {
      await main.goto('/launch');
      const sentence = /Other accounts of this host can connect/;
      await main.getByText(sentence).first().waitFor();
      await main.getByRole('radio', { name: product.title }).check();
      await main.getByRole('button', { name: /^Start/ }).click();
      await main.waitForURL('**/sessions/*');
      session = main.url();
      await main.locator('[data-state=running]').first().waitFor();
      await main.getByText(sentence).first().waitFor();
      await pictured(main, `product-${type}-detail`);
      await main.getByRole('link', { name: /^Open\s/ }).click();
      await main.waitForURL((url) => url.hostname.endsWith(`.${content}`) && !url.pathname.startsWith('/.openseat'));
      notebook = (await product.create(main)) ?? main;
      const before = { ...frames };
      await product.write(notebook, product.cell(notebook), product.code(`${type}-1.txt`));
      await file(`${type}-1.txt`, '43');
      await product.output(notebook, 'done 1');
      assert.ok(frames.sent > before.sent && frames.received > before.received, 'the kernel over the WebSocket');
      await product.save(notebook);
      await pictured(notebook, `product-${type}`);
    });

    await step(`${type}: reload`, async () => {
      await notebook.reload();
      await product.ready(notebook);
      await product.output(notebook, 'done 1');
      if (type !== 'pluto') {
        // The kernel went on, so its variable is there.
        await product.write(notebook, product.cell(notebook), product.code(`${type}-2.txt`));
        await file(`${type}-2.txt`, '44');
        await product.save(notebook);
      }
    });

    if (type === 'jupyterlab') {
      await step(`${type}: typing in a terminal`, async () => {
        const typed = [];
        notebook.on('websocket', (socket) => {
          if (socket.url().includes('/terminals/websocket/')) {
            socket.on('framesent', ({ payload }) => typed.push(JSON.parse(String(payload))[0]));
          }
        });
        await notebook.locator('.jp-Notebook').first().click();
        await notebook.keyboard.press('Control+Shift+L');
        await notebook.locator('.jp-LauncherCard', { hasText: 'Terminal' }).first().click();
        await notebook.locator('.jp-Terminal .xterm-screen').waitFor();
        await notebook.waitForTimeout(2000);
        await notebook.locator('.jp-Terminal .xterm-helper-textarea').first().focus();
        await notebook.keyboard.type('echo typed > typed.txt');
        await notebook.keyboard.press('Enter');
        await file('typed.txt', 'typed\n');
        // The page remembers which tab is in front.
        await notebook.getByRole('tab', { name: 'Untitled.ipynb' }).first().click();
        await notebook.waitForResponse((r) => r.request().method() === 'PUT' && r.url().includes('/lab/api/workspaces/'));
        // The two forms that the proxy tells apart.
        assert.ok(typed.includes('stdin') && typed.includes('set_size'), [...new Set(typed)].join());
      });
    }

    await step(`${type}: nobody else`, async () => {
      const address = new URL(notebook.url());
      for (const place of [address.href, `${address.origin}/api/contents`, session]) {
        const answer = await stranger.goto(place);
        assert.ok([401, 403, 404].includes(answer.status()) || new URL(stranger.url()).hostname === new URL(origin).hostname, `${place}: ${answer.status()}`);
        assert.equal(await stranger.locator('.jp-Notebook, pluto-notebook, #jupyter-config-data').count(), 0, place);
      }
      // What the product knows is not told to scripts of the page.
      const cookies = await context.cookies();
      assert.equal(cookies.filter((c) => c.name === 'secret' || /^"?[0-9a-f]{64}"?$/.test(c.value)).length, 0, 'cookies');
    });

    await step(`${type}: stop and resume`, async () => {
      const address = notebook.url();
      if (notebook !== main) await notebook.close();
      await main.goto(session);
      await main.getByRole('button', { name: /^Stop/ }).click();
      await main.locator('[data-state=stopped]').first().waitFor();
      await main.getByRole('button', { name: /^Resume/ }).click();
      await main.locator('[data-state=running]').first().waitFor();
      await main.getByRole('link', { name: /^Open\s/ }).click();
      await main.waitForURL((url) => url.hostname.endsWith(`.${content}`) && !url.pathname.startsWith('/.openseat'));
      if (type === 'pluto') {
        // The notebooks of a server end with it; the list has the file.
        await main.locator('#recent a[href^="open?path"]').first().click();
        await product.ready(main);
        await main.locator('pluto-cell .cm-content', { hasText: 'pluto-1.txt' }).first().waitFor();
      } else {
        await main.goto(address);
        await product.ready(main);
        // The files are there, and the kernel is a new one.
        await product.write(main, product.cell(main), product.code(`${type}-3.txt`));
        await file(`${type}-3.txt`, '43');
      }
      await pictured(main, `product-${type}-resumed`);
      await main.goto(session);
      await main.getByRole('button', { name: /^Stop/ }).click();
      await main.locator('[data-state=stopped]').first().waitFor();
    });
  }
  assert.deepEqual([...elsewhere], [], 'other hosts');
  assert.deepEqual([...secrets], [], 'secrets in addresses');
});
