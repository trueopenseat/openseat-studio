# X-07: WebSockets through ingress and load balancers

Run on 2026-12-26 in the [test host](../testhost/README.md) with the cluster, the
controllers and the endpoint of [X-16](../X-16/RESULT.md): ingress-nginx v1.15.1 and
Traefik 3.7.8, default settings, about 1000 agent channels beside it.

**Verdict: pass on conditions for the two controllers; the parts on products and on
a load balancer were not run.** With pings of the proxy every 25 s an idle
WebSocket stayed open for more than 15 minutes through both. The conditions:

1. **A ping below 60 s, without exception.** ingress-nginx cut each socket without
   traffic from the server after 60 s.
2. A ping does not save a socket from the reload of ingress-nginx: see X-16. So
   the reconnect of each product is needed in normal service, not only after a
   fault, and it is **not tried**.

## Repeat it

    # in the test host, after experiments/X-16/setup.sh
    bash /root/k8s/X-07/run.sh nginx 1000       # 20 minutes, output-nginx.txt
    bash /root/k8s/X-07/run.sh traefik 1000     # output-traefik.txt

## Idle sockets, 1000 s

| Traffic | ingress-nginx | Traefik |
|---|---|---|
| ping of the server each 25 s | 5 of 5 stay open | 3 of 3 stay open (*) |
| each 59 s | 3 of 3 stay open | 3 of 3 stay open |
| each 70 s | **3 of 3 cut after 60 s** | 3 of 3 stay open |
| no ping | **3 of 3 cut after 60 s** | 3 of 3 stay open |
| the browser sends each 20 s, the server never | 3 of 3 stay open | 3 of 3 stay open |
| the browser sends each 20 s, the server answers | 3 of 3 stay open | 3 of 3 stay open |

(*) Two more were never opened: the TLS handshake failed while the emulated
processor was fully in use.

- A cut has no close frame: both sides see a reset. A client can tell it from a
  close by the server.
- What the browser sends counts for nginx too, also where the server never answers.
  Only the ping of the server is under the Studio's control, so build on that.
- 59 s stayed open and is much too near. 25 s leaves room for one lost ping.

## The agent channel in the cluster

From X-16, with the same endpoint:

- About 1000 channels stood idle for 30 minutes through ingress-nginx with a
  heartbeat of 10 s; two were lost. With Traefik the machine was too slow for 1000.
- The heartbeat resets the timer: without it the channels were cut after 60 s.
- Holder killed, 200 channels: all back after at most 51 s (nginx) and 141 s
  (Traefik), 106 s after the new holder had the lease. The grace is 120 s.
- In a rollout no channel was accepted by a replica without the lease. 35 tries
  reached one after a kill, and were refused.

## Limits of this run

- **code-server, JupyterLab, Notebook and the terminal were not run.** A plain
  WebSocket stands in for them. What each shows the person and whether it keeps its
  state at a cut is open.
- **No cloud load balancer.** A maximum lifetime, which no ping resets, is open.
- The reconnect storm was not measured with 1000 channels after a kill. After the
  reload it did not end on this machine (X-16).
