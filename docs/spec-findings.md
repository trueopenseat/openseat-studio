# Findings about the specification

Places where the specification of OpenSeat Studio contradicts itself, leaves
something open or cannot be built as written, and the reading that the code
takes. An entry goes when the specification says the same as the code.

| # | Section | Finding | What the code does |
| --- | --- | --- | --- |
| 1 | STK-07 | The client may link no crate of the server's list. The HTTP client brings `tower` and the TLS library `subtle`; the shared types bring `hmac`, `chacha20poly1305` and `subtle` by `openseat-secrets`. | `cargo xtask check-deps` holds the crates that make a server, a backend or a root program out of the client, and not these four. |
| 6 | AGNT-01, `agent.url` | The key is an `https` address and the agent dials `wss`. | Nothing yet: every value is refused before stage 4. |
| 10 | STK-04 | `listenfd` carries the mark that a person looks at it before it is used. | It is in the table at the version that the Hub uses. The look is still to be done by a person. |
| 11 | AT-ADMN-04-5 | It checks the repository of the specification. | It has no test here. |
| 17 | LCON-06 | The fake has `foreign_object` and `planted_object`, which differ in the labels only. | One call, `plant`, with the labels. |
| 38 | AGNT-04, part 41 | At the limit of streams the browser gets `agent.not_connected` (503). | Not yet: the channel refuses with `agent.stream_refused` and the reason `limit_reached`, and the proxy passes that on (502). |
| 41 | HOST-05, BKND-02 | A failed attempt removes the entry of the evidence, but then a protection that failed and one that nobody tried look alike. | A failed attempt stays in the file as failed, and the protection is `missing` with what was seen. |
| 138 | SYSD-02 | Without a PAM session nothing in systemd judges an account, and there is no code for one that must change its password at a start. | The helper judges it. Its code reaches the user as it is. Which code that case has is open. |
| 144 | LCON-01, DL-226 | The creation time of an object is compared with the start intent. After a step of the host's clock between the two, the session's own object looks like a stranger's. | The tolerance stays as it is, and the case above fails visibly. A nonce that the Studio chooses before the call and that the backend stores would need no clock. |
