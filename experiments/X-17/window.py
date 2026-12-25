#!/usr/bin/python3 -Wignore
"""How much a client that ignores the window can make the agent hold.

    window.py FORM      agent or next; as root, after setup.sh
The program at the other end reads nothing. Prints the memory of the agent.
"""
import os, pwd, socket, subprocess, sys, time
import paramiko

ROOT, ADDRESS = '/opt/x17', '127.0.0.1:47118'
SESSION = '0196b0a0-0000-7000-8000-000000000017'
ana, ses = pwd.getpwnam('x17ana'), pwd.getpwnam('x17posix')


def start(who, *args, **more):
    env = dict(HOME=who.pw_dir, USER=who.pw_name, SHELL='/bin/bash', PATH='/usr/bin:/bin', **more)
    return subprocess.Popen(args, user=who.pw_uid, group=who.pw_gid, extra_groups=[], env=env, cwd=who.pw_dir,
                            stderr=subprocess.DEVNULL)


def memory():
    with open(f'/proc/{agent.pid}/status') as f:
        return next(int(l.split()[1]) // 1024 for l in f if l.startswith('VmRSS'))


address = f'{ana.pw_dir}/.config/openseat-studio/address'
before = open(address).read()
studio = start(ana, f'{ROOT}/bin/studio', ADDRESS)
time.sleep(0.3)
name = 'agent-next' if sys.argv[1] == 'next' else 'agent'
agent = start(ses, f'{ROOT}/bin/{name}', ADDRESS, XDG_RUNTIME_DIR=f'{ROOT}/run')
time.sleep(0.5)
a, b = socket.socketpair()
try:
    open(address, 'w').write(ADDRESS)
    proxy = subprocess.Popen([f'{ROOT}/bin/openseat-studio', 'ssh', SESSION], stdin=b, stdout=b, user=ana.pw_uid,
                             group=ana.pw_gid, extra_groups=[], env=dict(HOME=ana.pw_dir, USER=ana.pw_name))
    b.close()
    t = paramiko.Transport(a)
    t.start_client(timeout=20)
    t.auth_none('x17posix')
    c = t.open_session()
    c.exec_command('sleep 60')
    print(f'{name}: the agent holds {memory()} MiB, the agreed window is {c.out_window_size >> 10} KiB')
    a.settimeout(5)
    c.out_window_size = 1 << 30
    c.settimeout(5)
    sent = 0
    try:
        while sent < 256 << 20 and t.is_active():
            sent += c.send(b'x' * 32000)
    except Exception as error:
        print(f'stopped by {type(error).__name__}')
    time.sleep(2)
    print(f'{name}: after {sent >> 20} MiB sent the agent holds {memory()} MiB, '
          f'the connection is {"open" if t.is_active() else "closed"}', flush=True)
finally:
    open(address, 'w').write(before)
    for p in (agent, studio):
        p.kill(), p.wait()
    subprocess.run(['pkill', '-KILL', '-u', ses.pw_name, 'sleep'])
    os._exit(0)
