# X-06: Host and Origin handling of the pinned products

Run on 2026-12-25. **Verdict: pass** for code-server, ttyd and JupyterLab on a
host name of their own, on the condition that the proxy does the admission: no
product refuses enough by itself. Under a path prefix, Jupyter **fails** when
the bridge takes the prefix away, and works when it does not.

## What ran

| Product | Version |
| --- | --- |
| code-server | 4.150.0 (Code 1.150.0) |
| ttyd, tmux | 1.7.7-40e79c7, 3.4 |
| JupyterLab, Notebook, Jupyter Server | 4.7.0, 7.7.0, 2.21.2 |
| Browser | Chromium of Playwright 1.63.0, on Ubuntu 24.04 |

The checksums are in [X-05](../X-05/RESULT.md). The browser spoke TLS to the
test proxy of `../X-05/lib/proxy.mjs`, which passed the traffic through the
agent channel of [X-28](../X-28/RESULT.md) to the Unix socket of the product.
No wildcard origin is configured anywhere.

    node requests.mjs     # Host, Origin and header names, without a browser
    node pages.mjs        # the products in the browser, on 443 and under a prefix

Jupyter Notebook ran in the browser in X-05 only. It has the server of
JupyterLab, and `requests.mjs` did not ask it separately.

## Host and Origin

Status of a WebSocket upgrade. All rows are in
[output/requests.md](output/requests.md).

| Request | ttyd | code-server | Jupyter, with the token | The proxy |
| --- | --- | --- | --- | --- |
| exact Host and Origin | 101 | 101 | 101 | 101 |
| foreign Origin | closed | 403 | **101** | 403 |
| Origin of a sibling session | closed | 403 | **101** | 403 |
| the right host with `http` | **101** | **101** | **101** | 403 |
| no Origin | closed | **101** | **101** | 403 |
| foreign Host with the same foreign Origin | **101** | **101** | 403 | 400 |
| foreign Origin with a matching `X-Forwarded-Host` | closed | **101** | **101** | not asked |
| foreign Origin with a matching `Forwarded` | closed | **101** | **101** | not asked |
| Host without its port | closed | 403 | 101 | not asked |
| no token | does not apply | does not apply | 403 | does not apply |

- ttyd and code-server compare the `Origin` with the `Host`, and not the scheme.
  Both take any `Host`, so a foreign pair that agrees gets in.
- code-server believes `Forwarded` and `X-Forwarded-Host` more than `Host`. The
  removal of these headers is therefore a security rule and not tidiness.
- Jupyter makes no Origin check and no `_xsrf` check for a request with a valid
  token, and the bridge gives every request the token: a `POST` with a foreign
  Origin was answered 200. Its `Host` check holds. The exact Origin check of the
  proxy is the only gate against another site.
- The same upgrade with a foreign `X-Forwarded-Host` and the exact Origin gets
  through the proxy, which removes the header.

## Header rules that worked

| Header | Rule |
| --- | --- |
| `Host` | forwarded unchanged, **with** its port. Without the port ttyd and code-server refuse |
| `Origin` | compared exactly, forwarded unchanged |
| `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `X-OpenSeat-Studio-*` | removed, also when written with `_` |
| `Cookie` | the Studio's cookies removed, the product's kept. No Studio cookie reached a product in any run |
| `Authorization` | set to `token <secret>` by the bridge, for Jupyter only |
| `Sec-WebSocket-Protocol` | forwarded, and the choice of the product returned: `tty`, `v1.kernel.websocket.jupyter.org`. ttyd also took an upgrade without it |
| `Sec-WebSocket-Extensions` | removed on both hops |
| `Sec-WebSocket-Key` | a new one for the hop to the product |
| `Content-Security-Policy` of the answer | the product's kept, `frame-ancestors 'self'` added as a second field |
| `Cache-Control` of the answer | `public` removed, `private` added |
| `Set-Cookie` of the answer | `Secure` added; no product sent a `Domain`; under a prefix `Path` is held inside it |

Cookies of the products: ttyd and code-server set none. Jupyter sets `_xsrf` and
`username-<host and port>`, both without `Domain` and without `Secure`; its
script reads `_xsrf`, so that cookie must not become `HttpOnly`.

## No WebSocket extension

Every product works with uncompressed WebSockets. In the runs of X-05 the
browser offered `permessage-deflate; client_max_window_bits` each time, no
upgrade carried it to the product, no product chose an extension, and no socket
ended with 1002, which the proxy sends for a frame with a reserved bit.

| Product | Sockets | Largest message |
| --- | --- | --- |
| ttyd | 8 | 1.5 KB |
| code-server | 16 | 1.3 MB |
| JupyterLab | 25 | 1.8 KB |
| Jupyter Notebook | 23 | 1.8 KB |

When it is offered, ttyd and code-server choose `permessage-deflate`, so the
removal has an effect for them. Jupyter chooses none in any case.

## Names with `_`

A script in the page of each product sent `X_OpenSeat_Studio_User`,
`X_Forwarded_Host`, `X_Real_IP`, `Sec_WebSocket_Extensions`, `Content_Length`
and `My_Own_Header`. Only `my_own_header` reached the product. No product was
harmed by the rule, and none needed a name with `_`. ttyd and
code-server do not read `_` as `-` themselves: code-server refused a foreign
Origin beside `X_Forwarded_Host`, and both ignored `Sec_WebSocket_Extensions`.
For Jupyter the answers do not show it. The rule protects
servers that a person starts, not these products.

## Under a path prefix

The prefix is `/s/<handle>/` on one shared host name.

| Product | The bridge takes the prefix away | The product is told the prefix |
| --- | --- | --- |
| ttyd | works, terminal used | not run |
| code-server | works, terminal used, preview shown | not run |
| JupyterLab | **does not load** | works, cell run |

Jupyter with `base_url=/` redirects to `/lab` and loads `/static/...` from the
root, where the proxy refuses them. It works when `ServerApp.base_url` is
`/s/<handle>/`, `default_url` is `/s/<handle>/lab`, and the bridge leaves the
path as it is.

## Port 443

ttyd, code-server and JupyterLab also work with the default port, where `Host`
and `Origin` name none.

## Fetch Metadata

The rule refuses nothing in the normal use of the products. The preview of
code-server (a frame, a service worker, a picture of the workspace) and the HTML
viewer of JupyterLab work.

One thing breaks: a page of the workspace that is opened in its own tab at
`/files/page.html` does not show its picture. Jupyter serves it with the policy
`sandbox allow-scripts`, so its origin is opaque, its requests count as
cross-site and the browser sends no `Lax` cookie; the proxy answered 403 with
`access.denied`. Whether Jupyter alone shows the picture was not compared.

## What it means for the design

1. The proxy's exact comparison of `Host` and `Origin` carries the protection
   for all three products. The value `exact` for the Origin check of ttyd and
   code-server says more than they do: they ignore the scheme, and code-server
   accepts a missing Origin.
2. At the `path` level the rule "the bridge strips the prefix" must depend on
   the type: strip for ttyd and code-server, and for Jupyter pass the prefix on
   and set `base_url`, `default_url` and the address of the readiness probe.
3. At that level the host in `local_hostnames` must be the Studio host, because
   Jupyter does check `Host`.

## Not run

- marimo, which is not a type of the first stage.
- Browsers other than Chromium.
- An operator's reverse proxy in front of the proxy.
