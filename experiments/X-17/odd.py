#!/usr/bin/env python3
"""What the OpenSSH programs never send, sent with paramiko.

    odd.py PROXY_COMMAND
"""
import os, pwd, socket, struct, subprocess, sys, time
import paramiko
from paramiko.common import cMSG_CHANNEL_REQUEST, cMSG_GLOBAL_REQUEST, cMSG_CHANNEL_DATA
from paramiko.message import Message

COMMAND = sys.argv[1]
ana = pwd.getpwnam('x17ana')
os.setgroups([]), os.setgid(ana.pw_gid), os.setuid(ana.pw_uid)
KEY = paramiko.Ed25519Key.from_private_key_file(f'{ana.pw_dir}/.config/openseat-studio/ssh_key')


def say(name, ok, detail=''):
    print({True: 'ok', False: 'FAIL', None: 'note'}[ok], f'{name}: {detail}', flush=True)


def way():
    a, b = socket.socketpair()
    p = subprocess.Popen(COMMAND.split(), stdin=b, stdout=b, start_new_session=True)
    b.close()
    return a, p


def connect(sign_in=True):
    s, p = way()
    t = paramiko.Transport(s)
    t.start_client(timeout=20)
    if sign_in:
        try:
            t.auth_none('x17posix')
        except paramiko.SSHException:
            t = None
            s.close()
            s, p = way()
            t = paramiko.Transport(s)
            t.start_client(timeout=20)
            t.auth_publickey('x17posix', KEY)
    return t


def echo(t):
    c = t.open_session(timeout=10)
    c.exec_command('echo works')
    return c.makefile().read() == b'works\n'


t = connect(False)
tries = []
other = paramiko.RSAKey.generate(2048)
for name, how in (('password', lambda: t.auth_password('x17posix', 'x', fallback=False)),
                  ('publickey', lambda: t.auth_publickey('x17posix', other)),
                  ('keyboard-interactive', lambda: t.auth_interactive('x17posix', lambda *a: [])),
                  ('password', lambda: t.auth_password('x17posix', 'x', fallback=False)),
                  ('password', lambda: t.auth_password('x17posix', 'x', fallback=False))):
    try:
        how()
        tries.append(f'{name} ACCEPTED')
    except paramiko.BadAuthenticationType as e:
        tries.append(f'{name} refused, offered {e.allowed_types}')
    except Exception as e:
        tries.append(f'{name} {type(e).__name__}')
        if not t.is_active():
            tries.append('closed')
            break
say('other methods for the right name', not any('ACCEPTED' in x for x in tries), '; '.join(tries))

t = connect(False)
count = 0
start = time.time()
try:
    while count < 10:
        count += 1
        try:
            t.auth_none('somebody')
        except paramiko.BadAuthenticationType:
            pass
except Exception:
    pass
say('failed attempts on one connection', count <= 4, f'closed at attempt {count}')

t = connect()
for kind in ('tun@openssh.com', 'x11', 'forwarded-tcpip', 'auth-agent@openssh.com', 'made-up@example.com'):
    try:
        if kind in ('x11', 'forwarded-tcpip'):
            t.open_channel(kind, ('a', 1), ('b', 2), timeout=10)
        else:
            t.open_channel(kind, timeout=10)
        say(f'channel {kind}', False, 'admitted')
    except paramiko.ChannelException as e:
        say(f'channel {kind} is refused', True, e)
    except Exception as e:
        # Some of these lack the data that their kind has.
        say(f'channel {kind} is refused', not t.is_active(), 'the connection is closed')
        t = connect()

c = t.open_session(timeout=10)
m = Message()
m.add_byte(cMSG_CHANNEL_REQUEST), m.add_int(c.remote_chanid), m.add_string('made-up@example.com'), m.add_boolean(True)
c._event_pending()
t._send_user_message(m)
try:
    c._wait_for_event()
    say('an unknown channel request', False, 'admitted')
except paramiko.SSHException as e:
    say('an unknown channel request is refused', True, e)
got = t.global_request('made-up@example.com', wait=True)
say('an unknown global request is refused', got is None)
say('the connection goes on after all of these', echo(t))

c = t.open_session(timeout=10)
c.exec_command('cat >/dev/null; echo end')
part = 200_000
m = Message()
m.add_byte(cMSG_CHANNEL_DATA), m.add_int(c.remote_chanid), m.add_string(b'x' * part)
t._send_user_message(m)
time.sleep(1)
say('a message above the agreed size', None, f'{part} bytes of {c.out_max_packet_size}: '
    + ('the connection goes on' if t.is_active() and echo(t) else 'the connection is closed'))

t = connect()
c = t.open_session(timeout=10)
c.exec_command('sleep 5')
sent = 0
c.out_window_size = 1 << 30
c.settimeout(5)
try:
    while sent < 64 << 20 and t.is_active():
        sent += c.send(b'x' * 32000)
except Exception:
    pass
time.sleep(1)
say('a client that ignores the window', None, f'sent {sent >> 20} MiB, connection {"open" if t.is_active() else "closed"}')

s, p = way()
s.settimeout(8)
s.sendall(b'SSH-2.0-x\r\n' + struct.pack('>I', 0x7fffffff) + b'x' * 1000)
start = time.time()
try:
    while s.recv(65536):
        pass
    say('a packet that says it has 2 GB', True, f'closed after {time.time() - start:.1f} s')
except socket.timeout:
    say('a packet that says it has 2 GB', False, 'still open after 8 s')
os._exit(0)
