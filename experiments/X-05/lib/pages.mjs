// What a person does in the interface of each product. Every step is proved by
// its effect in the workspace or by what the page shows, never by a click alone.

import fs from "node:fs";
import { WORKSPACE, sleep, waitFor } from "./session.mjs";

export const NOTEBOOK = "test.ipynb";
// Two sessions on one notebook would ask which of the two saves to keep.
export const OTHER_NOTEBOOK = "other.ipynb";
const cell = (source) => ({ cell_type: "code", execution_count: null, id: Math.random().toString(16).slice(2, 10), metadata: {}, outputs: [], source });

const notebook = JSON.stringify({
  cells: [cell("import os\nvalue = 41\nprint('kernel', os.getpid())"), cell("print('value', value + 1)")],
  metadata: { kernelspec: { display_name: "Python 3 (ipykernel)", language: "python", name: "python3" }, language_info: { name: "python" } },
  nbformat: 4, nbformat_minor: 5,
});

export function writeWorkspace(uid, gid) {
  const files = {
    "notes.txt": "first line\n",
    "page.md": "# Title of the preview\n\n![picture](picture.svg)\n",
    "picture.svg": '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><rect width="40" height="40" fill="red"/></svg>\n',
    "page.html": '<h1>Page</h1><img src="picture.svg" onload="document.title=\'loaded\'" onerror="document.title=\'broken\'">\n',
    [NOTEBOOK]: notebook, [OTHER_NOTEBOOK]: notebook,
  };
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(`${WORKSPACE}/${name}`, content);
    fs.chownSync(`${WORKSPACE}/${name}`, uid, gid);
  }
}

export const read = (name) => { try { return fs.readFileSync(`${WORKSPACE}/${name}`, "utf8"); } catch { return ""; } };

// Types a command that writes the process id of its shell, and returns the id.
async function shellPid(page, file) {
  fs.rmSync(`${WORKSPACE}/${file}`, { force: true });
  await waitFor(async () => {
    await page.keyboard.type(`echo $$ > ${WORKSPACE}/${file}`, { delay: 5 });
    await page.keyboard.press("Enter");
    await sleep(1000);
    return read(file).trim();
  }, 20, `the shell to write ${file}`);
  return Number(read(file));
}

const ttyd = {
  async open(page) {
    await page.waitForSelector(".xterm-helper-textarea", { state: "attached" });
    await waitFor(() => page.evaluate(() => window.term?.buffer.active.getLine(0)?.translateToString(true)), 10, "a prompt");
  },
  async shell(page, file) {
    await page.focus(".xterm-helper-textarea");
    return shellPid(page, file);
  },
  // The text of the terminal, with what the wheel would bring back.
  text: (page) => page.evaluate(() => {
    const b = window.term.buffer.active;
    return Array.from({ length: b.length }, (_, i) => b.getLine(i).translateToString(true)).join("\n");
  }),
  async edit(page) {
    await page.focus(".xterm-helper-textarea");
    await page.keyboard.type(`echo typed-in-terminal >> ${WORKSPACE}/notes.txt`);
    await page.keyboard.press("Enter");
    await waitFor(() => read("notes.txt").includes("typed-in-terminal"), 10, "the edit");
  },
};

const codeServer = {
  async open(page) {
    await page.waitForSelector(".monaco-workbench .part.statusbar", { timeout: 60000 });
    await page.waitForSelector(".explorer-folders-view .monaco-list-row", { timeout: 60000 });
  },
  async command(page, name) {
    await page.keyboard.press("F1");
    await page.waitForSelector(".quick-input-widget input", { state: "visible" });
    await page.keyboard.type(name);
    await page.waitForSelector(`.quick-input-list .monaco-list-row:has-text("${name}")`);
    await sleep(300);
    await page.keyboard.press("Enter");
  },
  async edit(page) {
    await page.click('.explorer-folders-view .monaco-list-row:has-text("notes.txt")');
    await page.waitForSelector('.tab.active:has-text("notes.txt")');
    await page.click(".editor-group-container.active .monaco-editor .view-lines");
    await page.keyboard.press("Control+End");
    await page.keyboard.type("typed-in-editor");
    await page.keyboard.press("Control+S");
    await waitFor(() => read("notes.txt").includes("typed-in-editor"), 10, "the saved file");
  },
  async shell(page, file) {
    // After a reload the editor restores the terminal that was open.
    const active = page.locator(".terminal-wrapper.active").first();
    const restored = file !== "shell-1" && await active.waitFor({ timeout: 15000 }).then(() => true, () => false);
    if (restored) await sleep(2000);
    else {
      await codeServer.command(page, "View: Toggle Terminal");
      // The folder is not trusted yet, and a terminal asks for it.
      const trust = page.locator('.monaco-dialog-box :text("Trust")').first();
      await Promise.race([trust.waitFor({ timeout: 8000 }).then(() => trust.click()).catch(() => {}),
        page.waitForSelector(".terminal-wrapper.active", { timeout: 8000 }).catch(() => {})]);
      await page.waitForSelector(".terminal-wrapper.active", { timeout: 30000 });
      await sleep(2000);
    }
    await page.click(".terminal-wrapper.active .xterm-screen");
    await sleep(500);
    return shellPid(page, file);
  },
  // The preview is a webview: a frame in a frame, with a service worker.
  async preview(page) {
    await page.click('.explorer-folders-view .monaco-list-row:has-text("page.md")');
    await page.waitForSelector('.tab.active:has-text("page.md")');
    await codeServer.command(page, "Markdown: Open Preview");
    return waitFor(async () => {
      for (const frame of page.frames()) {
        const shown = await frame.evaluate(() => {
          const image = document.querySelector("img");
          return document.querySelector("h1")?.textContent.includes("preview") ? { picture: image?.naturalWidth ?? 0 } : null;
        }).catch(() => null);
        if (shown?.picture) return shown;
      }
      return null;
    }, 20, "the preview with its picture");
  },
};

function jupyter(paths) {
  return {
    async open(page, session) {
      await page.goto(session.origin + paths.notebook, { waitUntil: "load" });
      await page.waitForSelector(".jp-Notebook .jp-CodeCell", { timeout: 60000 });
      // JupyterLab asks which kernel to use before it starts the first one.
      const select = page.locator('.jp-Dialog button:has-text("Select")');
      await select.waitFor({ timeout: 6000 }).then(() => select.click(), () => {});
      await page.waitForSelector('.jp-Notebook-ExecutionIndicator[data-status="idle"]', { timeout: 60000 });
    },
    // Runs one cell and returns what it printed. The number of the execution
    // proves that the output is new.
    async run(page, index) {
      const cell = page.locator(".jp-Notebook .jp-CodeCell").nth(index);
      const number = () => cell.locator(".jp-InputPrompt").innerText();
      const before = await number();
      await cell.locator(".cm-content").click();
      await page.keyboard.press("Control+Enter");
      await waitFor(async () => { const now = await number(); return /\d/.test(now) && now !== before; }, 30, `cell ${index} to run, now ${before}`);
      return (await cell.locator(".jp-OutputArea-output").allInnerTexts()).join("").trim();
    },
    async edit(page, session) {
      await page.goto(session.origin + paths.file, { waitUntil: "load" });
      const editor = page.locator(".jp-FileEditor .cm-content");
      await editor.waitFor({ timeout: 60000 });
      await editor.click();
      await page.keyboard.press("Control+End");
      await page.keyboard.type("typed-in-editor");
      await page.keyboard.press("Control+S");
      await waitFor(() => read("notes.txt").includes("typed-in-editor"), 10, "the saved file");
    },
    // Jupyter Notebook has an address for a terminal, JupyterLab a menu.
    async openTerminal(page, session) {
      if (paths.terminal) {
        const name = await page.evaluate(async () => {
          const token = document.cookie.match(/_xsrf=([^;]+)/)?.[1];
          const answer = await fetch("/api/terminals", { method: "POST", headers: token ? { "X-XSRFToken": token } : {} });
          return (await answer.json()).name;
        });
        await page.goto(`${session.origin}${paths.terminal}/${name}`, { waitUntil: "load" });
      } else {
        await page.click('.lm-MenuBar-item:has-text("File")');
        await page.hover('.lm-Menu-item:has-text("New"):not(:has-text("Launcher"))');
        await page.click('.lm-Menu-item[data-command="terminal:create-new"]');
      }
      await page.waitForSelector(".jp-Terminal .xterm-screen", { timeout: 30000 });
      await sleep(1500);
    },
    async shell(page, file) {
      await page.waitForSelector(".jp-Terminal .xterm-screen", { timeout: 60000 });
      await page.click(".jp-Terminal .xterm-screen");
      return shellPid(page, file);
    },
  };
}

export const ACTIONS = {
  terminal: ttyd,
  "code-server": codeServer,
  jupyterlab: jupyter({ notebook: `/lab/tree/${NOTEBOOK}`, file: "/lab/tree/notes.txt" }),
  "jupyter-notebook": jupyter({ notebook: `/notebooks/${OTHER_NOTEBOOK}`, file: "/edit/notes.txt", terminal: "/terminals" }),
};
