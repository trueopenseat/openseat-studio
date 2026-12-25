// What the browser scripts share: starting the browser and printing what was
// seen as one JSON object, whatever happens.
//
// Adapted from the OpenSeat Hub, crates/openseat-hub/tests/browser/common.cjs,
// revision 4689afc401cec0114899cb0c1bb891bb3dc08c6b.
'use strict';

const { chromium } = require('playwright');

async function launch(hosts) {
  // A proxy of the environment knows none of these names.
  const env = Object.fromEntries(Object.entries(process.env)
    .filter(([key]) => !/^(https?|all)_proxy$/i.test(key)));
  const args = ['--no-proxy-server', `--host-resolver-rules=${hosts.map((h) => `MAP ${h} 127.0.0.1`).join(', ')}`];
  try {
    return await chromium.launch({ args, env });
  } catch {
    // Chromium refuses its sandbox when it runs as root.
    return chromium.launch({ args: [...args, '--no-sandbox'], env });
  }
}

// Runs `body(browser, out, step)` and prints `out`.
function run(hosts, body) {
  const out = { steps: [], complaints: [] };
  (async () => {
    let browser;
    try {
      browser = await launch(hosts);
      out.browser = browser.version();
      await body(browser, out, async (name, work) => { out.now = name; await work(); out.steps.push(name); });
      out.ok = true;
    } catch (error) {
      out.ok = false;
      out.error = String(error?.stack ?? error);
      out.pages = [];
      for (const page of (browser?.contexts() ?? []).flatMap((c) => c.pages())) {
        const text = await page.locator('body').innerText({ timeout: 1000 }).catch(() => '');
        out.pages.push({ url: page.url(), text: text.slice(0, 600) });
      }
    }
    await browser?.close();
    process.stdout.write(JSON.stringify(out), () => process.exit(out.ok ? 0 : 1));
  })();
}

module.exports = { run };
