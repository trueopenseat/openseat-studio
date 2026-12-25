// What the scripts against the whole server share.
'use strict';

const path = require('node:path');

const pictures = process.env.STUDIO_SCREENSHOTS;

// Gives a function that opens a page in a new browser profile. What a page
// complains about is kept, except the refusals that a test asks for, and
// except what a real product says about itself.
function visitor(browser, origin, out, { real = false } = {}) {
  return async (options = {}) => {
    const context = await browser.newContext({
      baseURL: origin, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 }, ...options,
    });
    context.setDefaultTimeout(20_000);
    const page = await context.newPage();
    const ours = () => !real || page.url().startsWith(origin);
    page.on('console', (m) => { if (ours() && m.type() === 'error' && !/status of [45]\d\d/.test(m.text())) out.complaints.push(m.text()); });
    page.on('pageerror', (e) => { if (ours()) out.complaints.push(String(e)); });
    return page;
  };
}

// A picture in the light and in the dark, if somebody wants them.
async function pictured(page, what, options = {}) {
  if (!pictures) return;
  for (const colorScheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme });
    await page.screenshot({ path: path.join(pictures, `${what}-${colorScheme}.png`), ...options });
  }
}

async function sign_in(page, name, secret) {
  await page.getByLabel('Name', { exact: true }).fill(name);
  await page.getByLabel('Password', { exact: true }).fill(secret);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

module.exports = { visitor, pictured, sign_in };
