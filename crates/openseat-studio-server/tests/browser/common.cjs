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

module.exports = { look, run };
