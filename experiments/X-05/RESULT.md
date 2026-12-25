# X-05: Unix-socket listeners behind the agent channel

Run on 2026-12-25. Verdict for each product, with the command lines as
specified and with the changes below:

| Product | As specified | With the changes |
| --- | --- | --- |
| ttyd with tmux | **pass** | no change needed |
| code-server | **fail**: a loopback TCP listener | **pass** |
| JupyterLab, Jupyter Notebook | **fail**: six loopback TCP listeners for each kernel | **still fail**: one is left, and no setting removes it |

Everything else that was tried passes for all four: interface, terminal, kernel,
saving a file, WebSockets open for ten minutes, a new connection after a loss,
start over a stale socket, and a second account that cannot open the product's
socket. What needs systemd or a container was **not run**; see the end.

## Versions

| File | SHA-256 |
| --- | --- |
| `code-server-4.150.0-linux-amd64.tar.gz` | `d3f85e164e984c41c763fe15583a3c12644849fa353f10a04c48e96a5a4ff210` |
| `ttyd.x86_64` 1.7.7 | `8a217c968aba172e0dbf3f34447218dc015bc4d5e59bf51db2f2cd12b7be4f55` |
| `jupyterlab-4.7.0-py3-none-any.whl` | `90370f33a822029fb5729f40a392883088b416cad3ad4611f44893b87cd20f39` |
| `notebook-7.7.0-py3-none-any.whl` | `57101923d0a2e5ab437b8debfecc4c9b5226e3b1b876c0fe7a35fc140e0043ef` |
| `jupyter_server-2.21.2-py3-none-any.whl` | `233951885b2dc78dc7fc7bb1be9729ba7008d8209f8e0fd131b212c46746ed15` |
| `ipykernel-7.4.0-py3-none-any.whl` | `a6757f790ddc5a6006b813d82da1a9dbb65b3a00f2b6607df776418c6566ec1c` |
| `jupyter_client-8.10.0-py3-none-any.whl` | `5f73f24f22fa25192cfff6b23c051932a2473a797b05734aff495b392103e14e` |

The sum of ttyd matches the list of its release. The one of code-server is that
of the file that was downloaded; the digest that GitHub publishes could not be
read. Those of the wheels are the ones that PyPI publishes; the installer
fetched the files.

tmux 3.4, Python 3.13.18, Ubuntu 24.04.5, kernel 6.18.44, Chromium of Playwright
1.63.0.

## What ran

    node products.mjs TYPE [--as-specified]
    node hold.mjs 600
    node hold.mjs 600 jupyterlab jupyter-notebook
    node otheraccount.mjs

The product runs as uid 1000 and listens in a directory of mode 0700. The
traffic goes from Chromium over TLS to a small content proxy, then through the
agent channel of [X-28](../X-28/RESULT.md) to the socket. The results are in
`output/`, one file for each run, with the exact command line in `command`.

## Results

| Check | ttyd | code-server, changed | JupyterLab, changed | Notebook, changed |
| --- | --- | --- | --- | --- |
| Mode of the socket when created, then after the agent | 0660, 0600 | 0600, 0600 | 0600, 0600 | 0600, 0600 |
| TCP listeners in use | 0 | 0 | 1 | 1 |
| TCP listeners as specified | 0 | 1 | 6 | 6 |
| Terminal: same shell after a reload and after the proxy was away 5 s | yes | yes | yes | yes |
| Kernel keeps its variables over the same events | does not apply | does not apply | yes | yes |
| WebSockets from the start still open after 600 s | 1 of 1 | 2 of 2 | 2 of 2 | 2 of 2 |
| Second account opens the product's socket | `EACCES` | `EACCES` | `EACCES` | `EACCES` |
| Product answers a request without the token | does not apply | does not apply | 403 | 403 |
| Ready again over the socket file of a killed product | 0.2 s | 1.1 s | 1.8 s | 2 s |
| Left after `SIGTERM` to the product | **tmux and the shell** | nothing | nothing | nothing |

The terminal that nobody watched: a command of 300 s was started, the page was
closed, and no socket was open while it ran. A new page 10 s after its end showed
the output, the shell had the same process id, and the agent, tmux and the shell
were in one cgroup. That last point says little here, because no systemd manager
runs on this host.

The first ten-minute run of JupyterLab and Notebook did not count: my test had
opened one notebook in two sessions. In the second the browser page of
JupyterLab was killed for lack of memory, and the Notebook sockets stayed open
but its last cell did not run. The third, reported here, passed for both.

## The TCP listeners

A second account can connect to every one of these ports; `otheraccount.mjs`
did, and each answered.

**code-server.** This version starts an agent host for the AI features of the
editor when the page has loaded. It listens on `127.0.0.1` with a random port,
and starts a bundled `copilot-runtime` process. The endpoint has a token of its
own, which was not attacked. The following options put it on a Unix socket, and
move a second socket out of the home, where two sessions of one person would
share it:

    code-server --socket {socket} --socket-mode 0600 --auth none
      --config {runtime_dir}/code-server.yaml --disable-telemetry
      --disable-update-check --disable-proxy
      --user-data-dir {local_state}/code-server
      --extensions-dir {local_state}/code-server/extensions
      --session-socket {runtime_dir}/code-server.sock
      --vscode-option agent-host-path={runtime_dir}/agent-host.sock
      {workspace}

The editor still creates `vscode-ipc-*.sock` and `vscode-git-*.sock` in
`XDG_RUNTIME_DIR`.

**Jupyter.** Jupyter Server listens on its socket only, but the first kernel
opens five ports for its channels and one more for the output of forked
processes. These changes move the five to Unix sockets:

    jupyter lab ...as specified... --KernelManager.transport=ipc
    JUPYTER_RUNTIME_DIR={runtime_dir}/jupyter

The sixth is fixed in ipykernel 7.4.0 (`iostream.py` binds `tcp://127.0.0.1`,
and `kernelapp.py` always asks for it). It accepts a message only with a random
value of 16 bytes. The debugger picks a further TCP port when it is used; that
is from its source and was not run. A kernel of another language was not tried.

The names of the kernel sockets are long: with a runtime directory of
`/run/openseat-studio/s/<16 characters>-g1` they have 100 bytes, below the limit
of 107.

## Coming back after a loss

Does the page open its main socket again by itself, after the proxy closed it
with this code?

| Code | ttyd | code-server | JupyterLab, Notebook |
| --- | --- | --- | --- |
| 1012, 1011, 1008, or a connection that is cut | yes | yes | yes |
| 1001 | yes | yes | **no** |

- The kernel and terminal clients of Jupyter take 1000 and 1001 as an end that is
  meant (`jlab_core`, `_onWSClose`). The page then stays disconnected until a
  reload. They try 7 times after any other code, with growing random pauses.
- ttyd tries once. When the proxy was away for 5 s it showed
  "Press Enter to Reconnect", and the key brought the same shell back.
- JupyterLab showed a dialog, "Server Connection Error", while the proxy was
  away, and the kernel was connected again without an action.
- Jupyter Server sends a ping every 30 s on a kernel channel and ttyd every 5 s.
  code-server and the event socket of Jupyter send none.

## What it means for the design

1. code-server needs the two new options.
2. For Jupyter the rule "no TCP listener" cannot be kept with ipykernel on a
   host that sessions share. Either `private_listener` is `partial` for these
   types with this reason, or each session gets a loopback of its own. The
   changes above are worth having in either case: they leave one port that takes
   nothing without its secret in place of six.
3. A check for listeners must run after the interface was used. At the readiness
   of the product all four have none.
4. Close idle sockets towards the browser with 1012 and not with 1001.
5. The end of the product is not the end of the session: tmux survives it, and
   survives a crash of ttyd as wanted. Only the end of the cgroup ends all.
6. The agent must set the mode of ttyd's socket, as this harness does.
   ttyd has no option for it and creates it with 0660.
7. A killed code-server leaves processes that still answer on the socket for
   some seconds: up to 5 s were seen. The agent must see the old listener end
   before it starts a new one, or it takes the old one for ready.
8. `code-server --version` writes `~/.config/code-server/config.yaml` on its
   first run and prints a line with a time before the version. A probe for the
   version needs `--config` in a directory of its own and must not take the first
   number that it reads.
9. The check of the peer uid at the agent socket carries weight. The prototype
   has none: a second account with a wrong secret got 401, and with the secret of
   the session it was connected.

Errors that are the products' own: code-server asks for two `vsda` files and
gets 404. Notebook throws `Cannot read properties of undefined (reading
'schema')` in the browser, also without any proxy.

## Not run

- The process id and the cgroup of the shell under a systemd manager of the
  person: this host has no running systemd.
- The `keep-id` container, and the port published through `pasta`: no Podman here.
- An attack on the leftover ports, beyond connecting to them.
- Pluto.jl.
- The first start of the products on NFS homes.
