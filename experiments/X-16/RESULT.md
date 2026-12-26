# X-16: the agent's dial-out through ingress controllers

Run on 2026-12-26 in the [test host](../testhost/README.md): Ubuntu 24.04, one
node with k3s v1.33.13+k3s2; ingress-nginx v1.15.1 (nginx 1.27.1) and Traefik
3.7.8, one after the other, each with its default settings. TLS with a test CA.
The client and the endpoint are stand-ins that use the channel code of the product
(`../k3s/probe`); the present agent cannot dial a URL yet. Heartbeat 10 s, three
misses, back-off 1 to 30 s.

**Verdict: pass on conditions for ingress-nginx; for Traefik with 1000 channels
not shown.** No controller cut a channel for being idle while the heartbeat ran.
What cuts channels is a **change of the configuration of ingress-nginx**:

1. **Four minutes after every reload ingress-nginx cuts every channel**, all within
   half a minute, and the browsers' sockets with them. The old nginx process ends
   after `worker_shutdown_timeout`, 240 s by default. Any change of any ingress in
   the cluster that needs a reload does it. The operator's instructions need this:
   raise `worker-shutdown-timeout` (not tried), or a controller of its own.
2. **All agents then come back at one time**, so the design needs a bound for that
   storm: see below.
3. `kubectl rollout status` never ends well for a server with a standby, because
   the standby is never ready. Tools that wait for a Deployment will report a
   failure of a good upgrade.

## Repeat it

    # in the test host, after experiments/k3s/setup.sh and base.yaml
    bash /root/k8s/X-16/setup.sh
    bash /root/k8s/X-16/run.sh nginx 1000 1800 200     # about 90 minutes
    bash /root/k8s/X-16/run.sh traefik 1000 1800 200

Raw output: `output-nginx.txt` (1000, ended by hand after the reload),
`output-nginx-200.txt`, `output-traefik.txt`.

## Idle for 30 minutes, 1000 channels

| | ingress-nginx | Traefik |
|---|---|---|
| all stood, at 3 new ones in a second | after 416 s | after 426 s |
| lost in 30 minutes | 2, both "the server is silent" | **572**, 526 of them "the server is silent" |
| cut by an idle timeout | none seen | none seen |
| memory of the controller, before and with 1000 | 2 x 21 MB, 2 x 46 MB | 100 MB, 223 MB |
| memory of the endpoint | 147 MB, about 145 kB for a channel | the same |

"Silent" means that no answer to a heartbeat came in 30 s. The processor was
emulated and fully in use. Traefik needed about one and a half times the processor
time of nginx. So the loss with Traefik is taken as a lack of processor
time, not as a limit of Traefik; **a run on real hardware has to show it**. The
428 other channels stood the whole time.

## The heartbeat, 5 minutes

| Heartbeat | ingress-nginx | Traefik |
|---|---|---|
| 5 s, 20 s (100 channels each), 50 s (20) | none lost | none lost |
| none (20 channels, control) | **cut after 60 s, again and again** | none lost |

The 60 s are nginx's `proxy_read_timeout`. A heartbeat of 10 s keeps far below it.

## Traffic and a new configuration

Streams over 5 percent of the channels for 20 s, and then for 60 s with a new
configuration in the middle. No stream failed and none that was open broke, with
either controller. With 1000 channels a new stream took up to 9 s, with 200 0.3 s
(99 of 100). Then:

| | ingress-nginx, 1000 | ingress-nginx, 200 | Traefik, 432 |
|---|---|---|---|
| lost in 5 minutes after the reload | **1000**, from 260 to 283 s | **200**, from 251 to 254 s | 0 |
| all back | **never, in 9 minutes** | 14 s | - |

**The storm of 1000 did not end on this machine.** The controller needed longer
than 30 s for the handshakes of all, each client gave up after 30 s, and its work
was lost. The same happened when 1000 were started at 8 in a second. On a real
processor a handshake costs far less, so the number does not carry over. The
mechanism does: a time limit for one try, together with a back-off that stops at
30 s, has a number of agents above which nobody gets in. It wants a longer limit
for the handshake than for the back-off, or a larger back-off after many failures.

## The server changes, 200 channels

| | ingress-nginx | Traefik |
|---|---|---|
| rollout: time without a channel, median and longest | 63 s, 87 s | 95 s, 109 s |
| holder killed: new holder after | 32 s | 35 s |
| holder killed: time without a channel, median and longest | 46 s, 51 s | 129 s, 141 s |
| tries that reached a replica without the lease | 35 | 0 |

- `agent.reconnect_grace` is 120 s, from the time when the instance holds the lease
  where that is later. All were inside it. Traefik used about 106 s of it, on this
  slow machine.
- With a rollout the lease was free only when the new replica had started, so most
  of that time is the start of a pod on an emulated processor.
- 35 tries reached a new process in the killed pod: the address stays in the
  service until the readiness probe fails. The stand-in answered 503. The product's
  standby has no listener, so the try ends as refused.

## Limits of this run

- The headings "and one new configuration" of the last part of the output files are
  wrong: there was none in that part.
- **No cloud load balancer and no managed ingress**, and one node only: neither the
  timeouts nor the maximum lifetimes of those were seen.
- HTTP/2 to the controller was not tried: the channel is a WebSocket over HTTP/1.1.
- The kill and the rollout were not done with 1000 channels.
- ingress-nginx ran without its admission webhook; both had no resource limits.
- All times are from an emulated processor.
