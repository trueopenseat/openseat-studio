# X-17: ssh, scp and sftp through an SSH server in the agent

Run on 2026-12-25. **Verdict: the agent form passes, but not on russh 0.65.4.**

- **russh 0.65.4: every step of the protocol works, and one fault rules it out.**
  A program that does not read its input stops the whole connection, and
  `ssh HOST cat < big | slow` hangs for ever. Two checks of 117 failed, both from
  this, with both clients.
- **russh 0.67.1: pass.** The same source, no failed check with either client.
- **sshd as the user: pass**, where `/dev/pts` is mounted as systemd does it. It
  is a usable fallback, and it is not needed.

One point of the pass criterion holds only in part, in every form: a refused
channel is always refused, but not always *by name*. See below.

## What ran

| Part | Version |
| --- | --- |
| Clients | OpenSSH 9.6p1 of Ubuntu 24.04; OpenSSH 10.6p2, built from source |
| russh | 0.65.4 with ssh-key 0.7.0-rc.12; 0.67.1 with ssh-key 0.7.1; `ring` only |
| russh-sftp, pty-process | 4.0.0, 0.5.4 |
| sshd | 9.6p1 of Ubuntu 24.04 only |
| Odd clients | paramiko 2.12.0 |
| Host | Ubuntu 24.04, kernel 6.18.44, 4 cores, with other work on it |

    cargo build ; cargo build --manifest-path next/Cargo.toml
    TARGET=... OPENSSH=... ./setup.sh      # two accounts and /opt/x17
    ./all.sh                               # about an hour, six files in output/
    ./window.py agent ; ./window.py next   # output/window.txt
    PLAIN_PTS=1 ./run.sh sshd system terminals   # output/sshd-plain-pts.txt
    ./setup.sh remove

The way is the one of the product: the client starts `openseat-studio ssh` as its
`ProxyCommand`, that opens a WebSocket to a server on loopback, and the server
opens a stream on the channel of the agent. The channel is the code of the product
(`Mux`), and so is the listener rule (`sockets.rs`). The server, the command and
the SSH part are written for this experiment. The person and the session are two
ordinary accounts. The client block is the generated one, with host-key checking
on, below the `SendEnv LANG LC_*` that Ubuntu sets.

## Steps

The same result with both clients, unless the row says otherwise.

| Step | russh 0.65.4 | russh 0.67.1 | sshd |
| --- | --- | --- | --- |
| first connection, no question; 8 at once; `-C` | pass | pass | pass |
| exit status 0, 7, 255; exit by a signal | pass | pass | pass |
| stdout and stderr apart, binary, 1.3 MB on both at once | pass | pass | pass |
| 20 MB in and out of `cat` | pass | pass | pass |
| **the same with a slow reader** | **hangs** | pass | pass |
| terminal: size, resize with SIGWINCH, modes, Ctrl-C, Ctrl-Z, status | pass | pass | pass, see `/dev/pts` |
| `scp`, `scp -O`, `sftp`: 1 GiB both ways, checksums | pass | pass | pass |
| 2006 small files both ways: modes, times, names that are not UTF-8 | pass | pass | pass |
| sftp: links, rename onto a file, chmod, df, errors, `reput`; `scp -3` | pass | pass | pass |
| new keys each 16 MiB, by either side, also with 4 busy channels | pass | pass | pass |
| `-L`, `-D`, `-W` to a listener of the session | pass | pass | pass |
| `-L` to a listener of another account | refused | refused | **admitted**, as expected |
| `-L` to the host's address, metadata, a name, a dead port, a Unix socket | refused | refused | refused |
| `-R`, `-R` to a socket, `-X`, `-w`, unknown subsystem, `SetEnv` | refused | refused | refused |
| `-A` off; on, with list and sign, nothing left behind | pass | pass | pass |
| wrong user, another key, a certificate, a password | refused | refused | refused |
| a key in `~/.ssh/authorized_keys` of the session | ignored | ignored | ignored |
| new generation, no question; wrong or unknown host key ends it | pass | pass | pass |
| 10 programs on one connection, 60 more in turn, the 33rd of 32 refused | pass | pass | pass |
| **another channel beside a program that does not read** | **stops** | pass | pass |
| connection cut: `ssh` ends, the programs end, the next one connects | pass | pass | pass |
| silence before the sign-in | closed | closed | closed |
| idle limit although the client sends keep-alives | pass | pass | not run |
| a packet that claims 2 GB | closed | closed | closed |

The `-w` row ran with 9.6p1 only. The session account had no listening TCP or Unix
socket while connections stood, in the 0.67.1 and the sshd form.

One 1 GiB file, 9.6p1, MiB/s, one run each on a busy machine, so only the order of
magnitude counts:

| | scp up | scp down | sftp up | sftp down | connect and `true` |
| --- | --- | --- | --- | --- | --- |
| 0.65.4 | 151 | 122 | 163 | 150 | 0.04 s |
| 0.67.1 | 85 | 58 | 110 | 97 | 0.04 s |
| sshd | 167 | 98 | 156 | 141 | 0.21 s |

## The fault of russh 0.65.4

Its loop hands the bytes of a channel to the reader of that channel and waits when
the reader is behind. Nothing else on the connection moves meanwhile. With a
shared connection, a `sleep` that is fed 100 MB stops the shell beside it. With a
single `cat` both sides wait for each other: 2 of 20 MB came out, then nothing for
60 seconds. 0.67.1 lets the window of one channel run dry instead. 0.66.2 was read,
not run, and does not have that change.

A client that ignores the window does not fill the agent: after 256 MiB sent to
0.67.1 the agent held 9 MiB (6 before).

## What a builder has to know

- **Take 0.67.1 or later.** It wants ssh-key 0.7, not the pre-release that 0.65.4
  pins, other names of features (`next/Cargo.toml`), and its `Config` can no longer
  be written as a struct expression.
- The `rsa` feature is not needed: the host key is Ed25519.
- `inactivity_timeout` is 600 s by default and must be off. It counts keep-alives,
  so an idle limit on channel traffic needs its own clock.
- `run_stream` waits for the version line of the client without a limit, and puts
  the connection in a task that goes on when its result is dropped. The limit for
  the sign-in has to end the *stream*. The first version here did not, and hung.
- `channel_close` is not called where the server closes first. Who counts channels
  there alone refuses everything after 32 commands on a shared connection. The
  first version here did.
- russh answers an unknown channel type (`tun@openssh.com`), an unknown channel
  request and an unknown global request itself, with no call of the handler. They
  are refused, but the agent cannot report them, so no audit event can name them.
- The client sees a fixed text, "Administratively prohibited", never a code.
- A person with the wrong user name reads "Too many authentication attempts" or only
  "Disconnected", not that the name is wrong.
- `scp` reads the exit status of the subsystem, and russh-sftp does not say when it
  has ended (`src/sftp.rs` has a way round). OpenSSH sends the two names of a
  symlink in the wrong order. Its feature `raw-string` is needed for names that are
  not UTF-8.
- `scp -O` runs `scp` in the session, so an image without it has only the new way.
- bash of Debian reads `.bashrc` for a command only where `SSH_CLIENT` is set.
- A background program that holds stdout keeps `ssh` open, as with sshd.
- An oversized channel message (200000 bytes, 32768 agreed) is taken by all three
  servers. Only a packet above some 256 KiB closes the connection.

For the sshd form:

- sshd without root cannot give the terminal to the group `tty`, and then refuses
  it. It works where `/dev/pts` has `gid=5`, and not with a plain `devpts` mount,
  which this machine had (`output/sshd-plain-pts.txt`). `run.sh` mounts its own.
- After its own limit for the sign-in sshd leaves a child that holds the stream, so
  the agent has to watch the process and not only the stream.
- It does not pass `XDG_RUNTIME_DIR` on.

## Licences and advisories

`cargo deny check` with the `deny.toml` of this repository passes for both lock
files: advisories, bans, licences and sources. russh and russh-sftp are Apache-2.0,
pty-process is MIT. There is no unsafe code in the experiment.

## Not tried

- The Studio itself, its sign-in, its audit, and a stop of the session. Containers
  and Kubernetes.
- sshd 10.6p2 as the server. It was the client only.
- IPv6: the machine has none, so `::1` was not reached.
- Slow or lossy networks, and connections that stand for hours.
- Desktop editors.
- The signature of the OpenSSH 10.6p2 source was not checked. The SHA-256 of the
  archive was
  `9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b`.
