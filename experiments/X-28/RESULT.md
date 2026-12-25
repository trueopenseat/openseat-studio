# X-28: small streams beside a large transfer on one WebSocket

Run on 2026-12-25. **Verdict: inconclusive by the rule of the protocol, with no
sign of a failure.** Of 80 runs on loopback 78 met every limit of the pass
criterion and none met the fail criterion. But the host was never quiet (load 7
to 11 on 4 cores from other work), and in all 16 cases the five p99 values
differ by more than half of the smallest. The matrix has to run again on a quiet
host.

Two results do not depend on that: on a slow link the size of the window decides
the latency, and the window that the protocol asks to test does not exist in
yamux in that form.

## What ran

This directory is a Rust crate with the channel: a WebSocket as a byte stream,
yamux over it, length-prefixed JSON frames, the control stream, the opening and
the limit of streams, and the heartbeat. `unsafe` is forbidden. It has no launch
credentials, no plan, no supervision and no check of the peer uid, so it is a
start for the agent and not the agent.

| Part | Version |
| --- | --- |
| rustc | 1.97.0 |
| yamux | 0.14.1 |
| tokio-tungstenite, tokio, hyper | 0.30.0, 1.55.0, 1.13.1 |
| Host | Ubuntu 24.04.5, kernel 6.18.44, 4 cores, 15 GB |

    export CARGO_TARGET_DIR=...
    cargo test --release -j 2      # 7 tests pass; clippy has no warning
    cargo build --release -j 2
    python3 run.py idle   3 5  > output/idle.jsonl
    python3 run.py matrix 5 10 > output/matrix.jsonl
    python3 run.py unix   3 10 > output/unix.jsonl
    python3 run.py slow   3 15 > output/slow.jsonl
    python3 show.py output/*.jsonl

Each run has one bulk stream, 200 streams that each ask for 2 KiB again and
again on a new stream, and one stream that sends a byte every 50 ms and waits
for its echo. The bulk stream sends 1 GiB after 1 GiB until the time is over, so
where it is slow one GiB does not finish in the 10 seconds: it finished in 41 of
the 80 runs, and never with a window of 256 KiB. The hop is a plain HTTP reverse
proxy of this crate, not nginx.

Limits: echo p99 below 50 ms, request p99 below 200 ms, first byte within 1 s.
Times are in ms: the middle of the runs for p50, the smallest and the largest
run for p99.

## Loopback

| Carrier | Path | Transfer | Window | Echo p50 | Echo p99 (min..max) | Request p50 | Request p99 (min..max) | Longest first byte | MB/s | Agent CPU s / MiB | Studio CPU s / MiB | Load |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tcp | direct | idle | crate | 0.3 | 3.3..5.3 | 0.0 | 0.0..0.0 | 2 | 0 | 0.0 / 4 | 0.0 / 4 | 7.3..8.0 |
| tcp | hop | idle | crate | 0.3 | 1.4..5.5 | 0.0 | 0.0..0.0 | 7 | 0 | 0.0 / 4 | 0.0 / 4 | 7.3..7.8 |
| tcp | direct | down | 256KiB | 6.9 | 10.8..24.8 | 15.1 | 19.9..38.9 | 51 | 33 | 6.0 / 17 | 3.5 / 13 | 8.2..10.1 |
| tcp | direct | up | 256KiB | 7.3 | 12.1..26.0 | 16.5 | 22.1..42.2 | 49 | 41 | 5.7 / 18 | 3.2 / 12 | 8.2..10.0 |
| tcp | direct | down | 1MiB | 7.3 | 16.0..25.0 | 16.2 | 29.0..42.9 | 89 | 69 | 6.4 / 17 | 3.9 / 14 | 8.2..9.9 |
| tcp | direct | up | 1MiB | 6.7 | 11.7..28.5 | 15.9 | 22.4..36.5 | 54 | 103 | 6.0 / 18 | 3.2 / 12 | 7.7..9.6 |
| tcp | direct | down | 16MiB | 7.4 | 12.0..21.4 | 17.0 | 47.1..70.1 | 98 | 133 | 6.4 / 16 | 4.3 / 23 | 9.0..9.6 |
| tcp | direct | up | 16MiB | 8.3 | 14.6..49.3 | 19.1 | 29.1..73.3 | 68 | 204 | 6.0 / 25 | 3.2 / 11 | 8.8..9.8 |
| tcp | direct | down | crate | 8.6 | 12.3..46.6 | 19.7 | 35.6..283.5 | 347 | 175 | 5.4 / 17 | 3.4 / 26 | 8.3..10.4 |
| tcp | direct | up | crate | 10.2 | 15.2..44.8 | 23.3 | 29.0..84.4 | 82 | 346 | 6.7 / 45 | 3.2 / 12 | 8.2..10.0 |
| tcp | hop | down | 256KiB | 5.9 | 10.2..25.0 | 14.8 | 20.4..44.4 | 52 | 32 | 6.6 / 17 | 3.7 / 13 | 8.2..10.0 |
| tcp | hop | up | 256KiB | 5.9 | 10.5..25.0 | 14.1 | 21.2..46.1 | 58 | 45 | 7.0 / 17 | 3.7 / 12 | 8.0..10.6 |
| tcp | hop | down | 1MiB | 6.2 | 12.6..41.7 | 15.0 | 24.0..60.5 | 61 | 85 | 5.6 / 17 | 3.3 / 14 | 7.6..10.9 |
| tcp | hop | up | 1MiB | 7.0 | 12.8..30.1 | 16.3 | 25.0..61.4 | 63 | 102 | 5.9 / 17 | 3.1 / 12 | 7.8..11.4 |
| tcp | hop | down | 16MiB | 9.0 | 18.9..39.6 | 20.7 | 33.9..107.5 | 234 | 168 | 5.3 / 16 | 3.5 / 23 | 7.9..10.8 |
| tcp | hop | up | 16MiB | 9.7 | 18.2..43.2 | 22.2 | 32.1..75.8 | 78 | 296 | 6.6 / 30 | 3.2 / 11 | 7.4..11.0 |
| tcp | hop | down | crate | 7.3 | 17.4..35.1 | 17.9 | 41.4..65.7 | 115 | 163 | 6.1 / 16 | 4.0 / 20 | 8.0..10.8 |
| tcp | hop | up | crate | 10.9 | 15.1..60.9 | 23.0 | 29.2..110.3 | 83 | 264 | 5.5 / 34 | 2.7 / 11 | 8.4..10.7 |

The two runs that missed a limit both had the default window of the crate:

| Case | Echo p99 | Request p99 | Longest first byte | Load |
| --- | --- | --- | --- | --- |
| direct, down, repeat 3 | 46.6 | **283.5** | 347 | 10.4 |
| hop, up, repeat 4 | **60.9** | 110.3 | 83 | 8.4 |

No stream was refused or reset. An earlier run, before the correction of point 3
below, had an echo p99 of 72.7 ms at a load of about 10.

## The Unix socket, as on a single host

| Carrier | Path | Transfer | Window | Echo p50 | Echo p99 (min..max) | Request p50 | Request p99 (min..max) | Longest first byte | MB/s | Agent CPU s / MiB | Studio CPU s / MiB | Load |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| unix | direct | down | 256KiB | 5.6 | 11.8..15.4 | 13.5 | 21.2..30.5 | 69 | 36 | 7.8 / 16 | 4.4 / 13 | 8.3..10.5 |
| unix | direct | up | 256KiB | 5.9 | 9.4..26.2 | 12.5 | 17.7..33.0 | 47 | 47 | 8.0 / 15 | 4.3 / 14 | 7.8..10.4 |
| unix | direct | down | 1MiB | 4.4 | 10.3..18.7 | 11.3 | 21.3..34.3 | 43 | 82 | 10.0 / 16 | 5.8 / 13 | 7.4..10.4 |
| unix | direct | up | 1MiB | 4.8 | 10.7..16.8 | 11.2 | 23.5..33.5 | 48 | 107 | 10.8 / 15 | 5.6 / 13 | 7.8..10.6 |
| unix | direct | down | 16MiB | 4.0 | 10.1..14.5 | 9.9 | 19.6..25.4 | 86 | 110 | 13.3 / 15 | 7.7 / 15 | 7.6..10.2 |
| unix | direct | up | 16MiB | 4.6 | 10.7..10.8 | 11.0 | 21.1..22.2 | 49 | 129 | 11.1 / 19 | 5.8 / 14 | 7.4..10.3 |
| unix | direct | down | crate | 4.4 | 8.9..15.1 | 10.7 | 18.0..25.9 | 44 | 84 | 9.8 / 14 | 5.8 / 14 | 7.2..9.8 |
| unix | direct | up | crate | 5.2 | 10.6..14.9 | 12.1 | 21.6..26.6 | 51 | 112 | 9.8 / 16 | 5.1 / 13 | 7.5..9.6 |

All 24 runs met the limits.

## A slow link (not part of the protocol)

The hop delays and limits the traffic.

| Carrier | Path | Transfer | Window | Echo p50 | Echo p99 (min..max) | Request p50 | Request p99 (min..max) | Longest first byte | MB/s | Agent CPU s / MiB | Studio CPU s / MiB | Load |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tcp | 100 Mbit/s, 10 ms | down | 256KiB | 70.8 | 87.9..99.0 | 142.4 | 154.3..162.9 | 125 | 4 | 2.6 / 10 | 1.6 / 7 | 1.8..7.1 |
| tcp | 100 Mbit/s, 10 ms | up | 256KiB | 71.4 | 97.6..110.8 | 143.6 | 161.1..178.4 | 124 | 4 | 2.6 / 11 | 1.3 / 7 | 2.2..6.6 |
| tcp | 100 Mbit/s, 10 ms | down | 1MiB | 179.4 | 216.0..227.1 | 371.9 | 389.7..411.1 | 227 | 5 | 1.2 / 10 | 1.0 / 7 | 2.2..5.2 |
| tcp | 100 Mbit/s, 10 ms | up | 1MiB | 184.9 | 213.8..228.7 | 370.8 | 384.1..408.7 | 229 | 6 | 1.4 / 12 | 0.6 / 7 | 2.2..4.7 |
| tcp | 100 Mbit/s, 10 ms | down | 16MiB | 189.8 | 647.4..698.0 | 380.0 | 1268.4..1387.7 | 707 | 6 | 0.8 / 11 | 0.7 / 6 | 2.2..6.0 |
| tcp | 100 Mbit/s, 10 ms | up | 16MiB | 190.6 | 681.5..698.7 | 380.6 | 1338.7..1375.2 | 713 | 6 | 1.0 / 12 | 0.4 / 7 | 3.3..6.8 |
| tcp | 100 Mbit/s, 10 ms | down | crate | 182.8 | 646.0..681.2 | 377.7 | 1268.4..1295.1 | 685 | 6 | 0.8 / 11 | 0.7 / 6 | 3.2..6.4 |
| tcp | 100 Mbit/s, 10 ms | up | crate | 183.8 | 653.0..688.9 | 372.7 | 1287.8..1374.5 | 717 | 6 | 1.3 / 12 | 0.5 / 7 | 3.5..5.2 |
| tcp | 20 Mbit/s, 30 ms | down | 256KiB | 252.3 | 530.5..552.9 | 635.4 | 690.3..704.3 | 611 | 1 | 1.1 / 9 | 0.7 / 6 | 3.1..4.3 |
| tcp | 20 Mbit/s, 30 ms | up | 256KiB | 295.6 | 441.4..459.9 | 646.3 | 673.4..709.8 | 473 | 1 | 0.9 / 11 | 0.5 / 6 | 2.6..4.8 |
| tcp | 20 Mbit/s, 30 ms | down | 1MiB | 498.5 | 893.4..960.7 | 981.2 | 1699.9..1721.2 | 1038 | 1 | 0.8 / 9 | 0.5 / 6 | 2.1..4.5 |
| tcp | 20 Mbit/s, 30 ms | up | 1MiB | 481.7 | 935.5..979.0 | 1003.5 | 1712.6..1735.7 | 986 | 1 | 0.6 / 11 | 0.3 / 6 | 2.5..3.8 |
| tcp | 20 Mbit/s, 30 ms | down | 16MiB | 426.7 | 2169.5..3062.4 | 985.4 | 3864.2..5216.8 | 3051 | 1 | 0.6 / 9 | 0.5 / 6 | 2.4..3.3 |
| tcp | 20 Mbit/s, 30 ms | up | 16MiB | 431.7 | 2308.3..3013.1 | 992.2 | 3792.4..4511.3 | 3046 | 1 | 0.7 / 10 | 0.3 / 7 | 2.3..3.0 |
| tcp | 20 Mbit/s, 30 ms | down | crate | 446.3 | 2115.9..2327.5 | 981.2 | 3474.4..5120.5 | 2975 | 1 | 0.8 / 9 | 0.6 / 6 | 1.9..2.4 |
| tcp | 20 Mbit/s, 30 ms | up | crate | 476.1 | 2153.7..3048.7 | 992.8 | 3831.9..4562.9 | 3097 | 1 | 0.8 / 10 | 0.3 / 6 | 1.6..2.1 |

No case meets the limit of 50 ms, which was set for loopback. 200 streams that
ask without a pause fill such a link by themselves, so these numbers are a worst
case. What counts is the difference: with 16 MiB or the default of the crate the
p99 of the echo is five to seven times that of 256 KiB, because yamux lets the
bulk stream fill every buffer on the way.

## What it means for the design

1. **Set the window; do not take the default of the crate.** yamux 0.14 has no
   window for a stream. Every stream starts with 256 KiB and yamux enlarges it
   up to a limit for the whole connection, 1 GiB by default. That limit must be
   at least 256 KiB for each allowed stream, so a limit of 16 MiB is refused with
   256 streams. What can be set is the growth above that minimum, and the rows
   above are named by it.
   - 256 KiB (no growth) is best for latency on a slow link, and carries about
     30 to 45 MB/s on loopback here.
   - 1 MiB doubles the transfer on loopback and doubles the latency on the slow
     links.
   - 16 MiB and more gain transfer on loopback only.
   No growth, or 1 MiB at most, is the proposal.
2. **yamux's own stream limit must lie above `agent.max_streams`.** When it is
   passed, yamux ends the whole connection and with it every open socket of the
   session. The prototype allows 256 more than the limit of the protocol, for the
   control stream and for streams that one side has closed and the other has not.
   The key `agent.max_streams` needs an upper bound for the same reason.
3. **The two ends count streams at different moments.** The Studio sees the end
   of a stream before the agent does, so an agent that refuses at once answers
   `limit_reached` below the limit. The prototype waits up to one second for a
   place, and after that no run had a refusal.
4. yamux writes the header and the body of a frame separately, so one yamux frame
   is two WebSocket messages. Joining them would save processor time. It was not
   tried.
5. The cost: one busy channel took 5 to 7 seconds of processor time in the agent
   and 3 to 4 in the Studio for 10 seconds of full load, with at most 45 MiB of
   memory in the agent and 26 MiB in the Studio.

## Not run

- A quiet host (a load below 5 %), which the protocol asks for. The machine is
  shared, and virtual machines and compilers ran beside the test. A second matrix
  was begun and stopped for the same reason, at a load of 15.
- nginx or an ingress controller as the hop, and TLS on the connection.
- A real network. The slow link is emulated inside one process.

`output/errors.log` holds the messages of the harness: one port that was still in
use, and hops that ended after the program they served.
