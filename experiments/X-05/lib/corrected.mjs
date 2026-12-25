// The changes to the command lines of the type definitions that the runs of
// X-05 showed to be needed.

import { TYPES } from "./session.mjs";

const jupyter = (type) => ({
  command: [...TYPES[type].command, "--KernelManager.transport=ipc"],
  env: { ...TYPES[type].env, JUPYTER_RUNTIME_DIR: "{runtime_dir}/jupyter" },
});
const codeServer = TYPES["code-server"].command;

export const CORRECTED = {
  // Without this option the agent host of the editor listens on a loopback port.
  "code-server": { command: [...codeServer.slice(0, -1),
    "--session-socket", "{runtime_dir}/code-server.sock",
    "--vscode-option", "agent-host-path={runtime_dir}/agent-host.sock", codeServer.at(-1)] },
  // Without these a kernel listens on five loopback ports.
  jupyterlab: jupyter("jupyterlab"),
  "jupyter-notebook": jupyter("jupyter-notebook"),
  terminal: {},
};
