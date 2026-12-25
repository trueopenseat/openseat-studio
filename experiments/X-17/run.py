#!/usr/bin/env python3
"""Runs the OpenSSH programs against one server form (experiment X-17).

    run.py FORM CLIENT [FILTER]

FORM    agent (russh 0.65.4), next (russh 0.67.1) or sshd (sshd as the user)
CLIENT  system (the distribution's programs) or newest (those in /opt/x17/openssh)
Run setup.sh first. As root: it takes the two accounts itself. Prints one line
for each check; `BIG` in the environment is the size of the large file in MiB.
"""
import fcntl, hashlib, os, pwd, pty, re, select, shutil, signal, struct
import subprocess, sys, termios, threading, time

ROOT = '/opt/x17'
PORT = 47117
ADDRESS = f'127.0.0.1:{PORT}'
SESSION = '0196b0a0-0000-7000-8000-000000000017'
ALIAS = f'{SESSION}.openseat-studio-ssh'
ANA, SES = pwd.getpwnam('x17ana'), pwd.getpwnam('x17posix')
BIG = int(os.environ.get('BIG', '256'))
FORM, CLIENT = sys.argv[1], sys.argv[2]
FILTER = sys.argv[3] if len(sys.argv) > 3 else ''
AGENT = FORM != 'sshd'
BIN = f'{ROOT}/openssh' if CLIENT == 'newest' else '/usr/bin'
VIA = f'-S {BIN}/ssh' if CLIENT == 'newest' else ''
LOG = f'{ROOT}/agent.log'
PATH = f'{ROOT}/bin:/usr/bin:/bin:/usr/sbin'
results = []


def env_of(who, **more):
    return dict(HOME=who.pw_dir, USER=who.pw_name, LOGNAME=who.pw_name, SHELL='/bin/bash',
                PATH=PATH, LANG='C.UTF-8', **more)


def drop(who):
    return dict(user=who.pw_uid, group=who.pw_gid, extra_groups=[])


def run(command, who=ANA, timeout=60, stdin=b'', **env):
    """Runs a line of shell; SSH, SCP and SFTP in it are the programs."""
    line = re.sub(r'\bSSH\b', f'{BIN}/ssh', command)
    line = re.sub(r'\bSCP\b', f'{BIN}/scp {VIA}', line)
    line = re.sub(r'\bSFTP\b', f'{BIN}/sftp {VIA}', line)
    line = re.sub(r'\bHOST\b', ALIAS, line)
    process = subprocess.Popen(['bash', '-c', line], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, cwd=who.pw_dir, env=env_of(who, **env),
                               start_new_session=True, **drop(who))
    try:
        out, err = process.communicate(stdin, timeout)
        return process.returncode, out, err
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        out, err = process.communicate()
        return 'timeout', out, err


class Services:
    studio = agent = None

    def start(self, *options):
        self.stop()
        self.studio = subprocess.Popen([f'{ROOT}/bin/studio', ADDRESS], stderr=open(f'{ROOT}/studio.log', 'ab'),
                                       **drop(ANA))
        time.sleep(0.3)
        self.start_agent(*options)

    def start_agent(self, *options):
        if self.agent:
            self.agent.kill(), self.agent.wait()
        open(LOG, 'w').close()
        # A generation has a runtime directory of its own.
        for left in os.listdir(f'{ROOT}/run'):
            shutil.rmtree(f'{ROOT}/run/{left}')
        program = 'agent-next' if FORM == 'next' else 'agent'
        options = [*options, *([] if AGENT else ['sshd=/usr/sbin/sshd'])]
        self.agent = subprocess.Popen([f'{ROOT}/bin/{program}', ADDRESS, *options], cwd=SES.pw_dir,
                                      env=env_of(SES, XDG_RUNTIME_DIR=f'{ROOT}/run'),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=open(LOG, 'ab'), start_new_session=True, **drop(SES))
        time.sleep(0.5)

    def stop(self):
        for p in (self.agent, self.studio):
            if p:
                p.kill(), p.wait()
        self.agent = self.studio = None


services = Services()


def log():
    return open(LOG, errors='replace').read()


def check(name, ok, detail=''):
    if isinstance(detail, bytes):
        detail = detail.decode(errors='replace')
    detail = ' '.join(str(detail).replace(ALIAS, 'ALIAS').split())[:230]
    results.append(ok)
    word = {True: 'ok  ', False: 'FAIL', None: 'note'}[ok]
    print(f'{word} {name}: {detail}' if detail else f'{word} {name}', flush=True)


def last(err):
    lines = err.decode(errors='replace').strip().splitlines()
    return lines[-1] if lines else ''


def digest(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def own(path, who):
    os.chown(path, who.pw_uid, who.pw_gid)


def of_session():
    """The processes of the session's account but the agent."""
    out = subprocess.run(['ps', '-o', 'pid=,args=', '-u', SES.pw_name], capture_output=True, text=True).stdout
    return [l.strip() for l in out.splitlines() if '/bin/agent' not in l]


def until(condition, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.1)
    return bool(condition())


class Terminal:
    """An ssh of the person on a terminal."""

    def __init__(self, *args, size=(24, 80), prepare=None):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.setgroups([]), os.setgid(ANA.pw_gid), os.setuid(ANA.pw_uid)
            os.chdir(ANA.pw_dir)
            if prepare:
                prepare()
            env = env_of(ANA, TERM='xterm-256color')
            os.execve(f'{BIN}/ssh', ['ssh', *args], env)
        self.resize(*size)
        self.seen = b''

    def resize(self, rows, cols):
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))

    def send(self, text):
        os.write(self.fd, text.encode())

    def expect(self, pattern, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            found = re.search(pattern.encode(), self.seen)
            if found:
                self.seen = self.seen[found.end():]
                return found
            if select.select([self.fd], [], [], 0.2)[0]:
                try:
                    self.seen += os.read(self.fd, 65536)
                except OSError:
                    break
        return re.search(pattern.encode(), self.seen)

    def end(self, seconds=10):
        done = until(lambda: self._reap() is not None, seconds)
        if not done:
            os.kill(self.pid, signal.SIGKILL), os.waitpid(self.pid, 0)
        os.close(self.fd)
        return self.status if done else 'timeout'

    status = None

    def _reap(self):
        if select.select([self.fd], [], [], 0)[0]:
            try:
                self.seen += os.read(self.fd, 65536)
            except OSError:
                pass
        pid, status = os.waitpid(self.pid, os.WNOHANG)
        if pid:
            self.status = os.waitstatus_to_exitcode(status)
        return self.status


class Master:
    """One connection that several programs share."""

    def __init__(self, *args):
        self.path = '/tmp/x17-master'
        self.process = subprocess.Popen([f'{BIN}/ssh', '-M', '-N', '-S', self.path, *args, ALIAS],
                                        env=env_of(ANA), stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                        cwd=ANA.pw_dir, start_new_session=True, **drop(ANA))
        self.up = until(lambda: os.path.exists(self.path), 15)
        # Without a way of its own a client cannot fall back to a new connection.
        self.ssh = f'SSH -S {self.path} -o ProxyCommand=false'

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait()

    def alive(self):
        return self.process.poll() is None


def connecting():
    services.start()
    r, out, err = run('SSH HOST true')
    check('first connection, no question', (r, out, err) == (0, b'', b''), f'status {r} {last(err)}')
    r, out, err = run('SSH -v HOST true')
    text = err.decode()
    for word in ('kex: algorithm', 'kex: server->client cipher', 'remote software version',
                 'Authenticated to'):
        found = [l for l in text.splitlines() if word in l]
        check('negotiated', None, found[0].replace('debug1: ', '') if found else f'no {word}')
    start = time.time()
    fine = [run('SSH HOST true')[0] == 0 for _ in range(10)]
    check('10 connections, one after the other', all(fine), f'{(time.time() - start) / 10:.2f} s each')
    r, out, err = run('SSH -C HOST echo compressed')
    check('-C', (r, out) == (0, b'compressed\n'), last(err))
    r, out, err = run('for i in 1 2 3 4 5 6 7 8; do SSH HOST "sleep 1; echo $i" & done; wait')
    check('8 connections at once', sorted(out.split()) == [b'%d' % i for i in range(1, 9)], last(err))


def programs():
    services.start()
    for code in (7, 0, 255):
        r, out, err = run(f'SSH HOST exit {code}')
        check(f'exit status {code}', r == code, r)
    r, out, err = run("SSH HOST 'kill -TERM $$'")
    check('a program ended by a signal', r == 255, f'status {r} {last(err)}')
    r, out, err = run("SSH -v HOST 'kill -TERM $$'")
    check('exit-signal reaches the client', b'exit-signal' in err)
    r, out, err = run("SSH HOST 'printf \"a\\0b\\377\"; printf \"e\\0\\376\" >&2'")
    check('stdout and stderr apart and binary', (out, err) == (b'a\0b\xff', b'e\0\xfe'), (out, err))
    r, out, err = run("SSH HOST 'seq 1 200000; seq 1 200000 >&2'")
    want = b''.join(b'%d\n' % i for i in range(1, 200001))
    check('1.3 MB on each at once', (out, err) == (want, want), (len(out), len(err)))
    r, out, err = run("SSH HOST 'id -un; pwd; shopt login_shell; env | grep -c ^TERM='")
    check('exec: account, home, no login shell, no TERM',
          out.split() == [b'x17posix', b'/home/x17posix', b'login_shell', b'off', b'0'], out)
    r, out, err = run('SSH -T HOST', stdin=b'pwd; shopt login_shell; exit 4\n')
    check('shell without a terminal is a login shell', r == 4 and out.split()[-1] == b'on', out)
    data = os.urandom(20_000_000)
    r, out, err = run('SSH HOST sha256sum', stdin=data)
    check('20 MB to stdin, and its end', out.split()[:1] == [hashlib.sha256(data).hexdigest().encode()], last(err))
    r, out, err = run('SSH HOST cat', stdin=data)
    check('20 MB through cat', out == data, (r, len(out)))
    r, out, err = run("SSH HOST cat | (sleep 3; cat)", stdin=data)
    check('20 MB through cat to a slow reader', out == data, (r, len(out)))
    r, out, err = run("SSH HOST 'head -c 5; exit 9'", stdin=data)
    check('a program that leaves its input', (r, len(out)) == (9, 5), (r, len(out)))
    start = time.time()
    r, out, err = run("SSH HOST 'sleep 3 & echo x'")
    check('a background program that holds stdout', None, f'ssh ended after {time.time() - start:.1f} s')
    start = time.time()
    r, out, err = run("SSH HOST 'sleep 30 >/dev/null 2>&1 </dev/null & echo x'")
    check('one that does not', r == 0 and time.time() - start < 5, f'{time.time() - start:.1f} s')
    subprocess.run(['pkill', '-u', SES.pw_name, 'sleep'])
    r, out, err = run("SSH HOST 'env | cut -d= -f1 | sort | tr \"\\n\" \" \"'")
    check('names in the environment', None, out)
    r, out, err = run("SSH HOST 'echo ${FROM_BASHRC:-no}'")
    check('.bashrc is read for a command', None, out)


def terminals():
    services.start()

    def erase():
        a = termios.tcgetattr(0)
        a[6][termios.VERASE] = b'\x08'
        termios.tcsetattr(0, termios.TCSANOW, a)

    t = Terminal(ALIAS, size=(31, 97), prepare=erase)
    t.expect(r'\$ ')
    t.send('stty size; echo T=$TERM $SSH_TTY; shopt login_shell; tty\n')
    check('terminal: size, TERM, login shell', bool(t.expect(r'31 97\s+T=xterm-256color /dev/pts/\d+\s+login_shell\s+on')), t.seen[-80:])
    t.send("stty -a | grep -o 'erase = [^;]*'\n")
    check('terminal modes of the client', bool(t.expect(r'erase = \^H')), t.seen[-80:])
    t.send("trap 'echo WINCH' WINCH\n")
    t.expect(r'\$ ')
    t.resize(50, 132)
    os.kill(t.pid, signal.SIGWINCH)
    got = t.expect('WINCH\r')
    t.send('stty size\n')
    check('resize, with SIGWINCH', bool(got) and bool(t.expect('50 132')), t.seen[-80:])
    t.send('sleep 100; echo status=$?\n')
    time.sleep(0.7)
    t.send('\x03')
    t.send('echo after\n')
    check('Ctrl-C', bool(t.expect(r'after\r', 5)))
    t.send('cat\n')
    time.sleep(0.4)
    t.send('\x1a')
    check('Ctrl-Z', bool(t.expect('Stopped', 5)))
    t.send('kill %1; sleep 0.3; echo killed\n')
    t.expect(r'killed\r')
    t.send('exit 3\n')
    check('exit status of the shell', t.end() == 3, t.status)

    t = Terminal('-tt', ALIAS, 'echo $TERM; read x; echo got=$x')
    t.expect('xterm')
    t.send('abc\n')
    check('-tt with a command', bool(t.expect('got=abc')) and t.end() == 0)
    r, out, err = run("SSH -tt HOST 'seq 1 100000' | (sleep 2; tail -n1)")
    check('the last output of a terminal, slow reader', out.strip() == b'100000', out)
    # The client delays keys on purpose unless it is told not to.
    t = Terminal('-o', 'ObscureKeystrokeTiming=no', ALIAS)
    t.expect(r'\$ ')
    t.send('stty raw -echo; echo READY; exec cat\n')
    t.expect(r'READY[^;]')
    times = []
    for i in range(50):
        start = time.time()
        t.send('k')
        t.expect('k', 5)
        times.append(time.time() - start)
    check('echo of one key', None, f'median {sorted(times)[25] * 1000:.1f} ms')
    t.send('~')
    os.kill(t.pid, signal.SIGKILL)
    t.end()
    check('the shell ends with its client', until(lambda: not of_session()), of_session())


def big_files():
    services.start()
    src = f'{ANA.pw_dir}/big'
    with open(src, 'wb') as f:
        for _ in range(BIG):
            f.write(os.urandom(1 << 20))
    own(src, ANA)
    want = digest(src)
    remote, back = f'{SES.pw_dir}/big', f'{ANA.pw_dir}/back'
    for name, up, down in (
            ('scp', 'SCP -q big HOST:big', 'SCP -q HOST:big back'),
            ('scp -O', 'SCP -O -q big HOST:big', 'SCP -O -q HOST:big back'),
            ('sftp', "SFTP -q -b - HOST <<<'put big'", "SFTP -q -b - HOST <<<'get big back'"),
            ('ssh cat', "SSH HOST 'cat > big' < big", "SSH HOST 'cat big' > back")):
        for word, line, target, who in (('up', up, remote, SES), ('down', down, back, ANA)):
            start = time.time()
            r, out, err = run(line, timeout=900)
            seconds = time.time() - start
            fine = r == 0 and digest(target) == want and os.stat(target).st_uid == who.pw_uid
            check(f'{name} {word}, {BIG} MiB', fine, f'{BIG / seconds:.0f} MiB/s {last(err)}')
            if word == 'down':
                os.remove(back), os.remove(remote)
    # A copy that was cut goes on where it stopped.
    run('SCP -q big HOST:big', timeout=900)
    os.truncate(remote, os.path.getsize(src) // 3)
    r, _, err = run("SFTP -q -b - HOST <<<'reput big'", timeout=900)
    check('sftp reput', r == 0 and digest(remote) == want, last(err))
    os.remove(remote)


def rekeying():
    limit = 16 << 20
    src = f'{ANA.pw_dir}/big'
    if not os.path.exists(src):
        with open(src, 'wb') as f:
            for _ in range(BIG):
                f.write(os.urandom(1 << 20))
        own(src, ANA)
    want = digest(src)
    for who in ('client', 'server'):
        services.start(*([f'rekey-bytes={limit}'] if who == 'server' else []))
        option = f'-o RekeyLimit={limit}' if who == 'client' else ''
        for word, line, target in (
                ('up', f"SSH -v {option} HOST 'cat > big' < big", f'{SES.pw_dir}/big'),
                ('down', f"SSH -v {option} HOST 'cat big' > back", f'{ANA.pw_dir}/back')):
            r, out, err = run(line, timeout=300)
            keys = err.count(b'SSH2_MSG_NEWKEYS received')
            check(f'new keys by the {who}, {word}', r == 0 and digest(target) == want and keys > 3, f'{keys} exchanges {r}')
        with Master(*(option.split())) as m:
            r, out, err = run(f"for i in 1 2 3; do {m.ssh} HOST 'cat big' | sha256sum & done; {m.ssh} HOST 'cat > big2' < big; wait",
                              timeout=300)
            fine = out.count(want.encode()) == 3 and digest(f'{SES.pw_dir}/big2') == want
            check(f'new keys by the {who}, 4 channels both ways', fine and m.alive())


def many_files():
    services.start()
    base = f'{ANA.pw_dir}/tree'
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(f'{base}/sub/empty')
    for i in range(2000):
        with open(f'{base}/{"sub/" if i % 2 else ""}f{i}', 'wb') as f:
            f.write(b'%d\n' % i * (i % 50))
    names = [b'with space', 'ümläut'.encode(), b'not\xff\xfeutf8', b"quote'\"$x", b'-dash', b'star*']
    for n in names:
        with open(base.encode() + b'/' + n, 'wb') as f:
            f.write(n)
    os.chmod(f'{base}/f2', 0o751), os.chmod(f'{base}/f4', 0o600)
    os.utime(f'{base}/f2', (1_000_000_000, 1_100_000_000))
    subprocess.run(['chown', '-R', 'x17ana:', base])

    def listing(root):
        found = {}
        root = os.fsencode(root)
        for d, dirs, files in os.walk(root):
            for f in files:
                p = os.path.join(d, f)
                s = os.stat(p)
                found[os.path.relpath(p, root)] = (s.st_mode, int(s.st_mtime), open(p, 'rb').read())
            for f in dirs:
                found[os.path.relpath(os.path.join(d, f), root)] = None
        return found

    want = listing(base)
    for word in ('', '-O '):
        start = time.time()
        r, _, err = run(f'SCP {word}-rpq tree HOST:', timeout=300)
        up = time.time() - start
        same = listing(f'{SES.pw_dir}/tree') == want
        start = time.time()
        r2, _, err2 = run(f'SCP {word}-rpq HOST:tree again', timeout=300)
        down = time.time() - start
        back = listing(f'{ANA.pw_dir}/again') == want
        check(f'scp {word}-rp, 2006 files, modes, times, odd names', same and back and r == r2 == 0,
              f'up {up:.1f} s, down {down:.1f} s {last(err)} {last(err2)}')
        shutil.rmtree(f'{SES.pw_dir}/tree', ignore_errors=True)
        shutil.rmtree(f'{ANA.pw_dir}/again', ignore_errors=True)
    r, _, err = run("SFTP -q -b - HOST <<<'put -rp tree'", timeout=300)
    check('sftp put -rp', r == 0 and listing(f'{SES.pw_dir}/tree') == want, last(err))
    shutil.rmtree(f'{SES.pw_dir}/tree', ignore_errors=True)


def sftp_commands():
    services.start()
    with open(f'{ANA.pw_dir}/small', 'w') as f:
        f.write('small\n')
    own(f'{ANA.pw_dir}/small', ANA)

    def batch(text):
        return run('SFTP -q -b - HOST', stdin=text.encode())

    r, out, err = batch('mkdir d\ncd d\npwd\nput small ../d/a\nln -s a link\nln a hard\nrename a b\n'
                        'chmod 640 b\nls -l b\nls\ndf\nls -l link\n')
    fine = r == 0 and b'/home/x17posix/d' in out and b'-rw-r-----' in out
    d = f'{SES.pw_dir}/d'
    fine = fine and os.readlink(f'{d}/link') == 'a' and os.stat(f'{d}/hard').st_nlink == 2
    check('sftp mkdir, cd, put, ln -s, ln, rename, chmod, ls, df', fine, out + err)
    r, out, err = batch('cd d\nput small c\nrename c b\nget b /home/x17ana/got\nget hard\n')
    check('sftp rename onto a file', r == 0 and not os.path.exists(f'{d}/c'), last(err))
    r, out, err = batch('get nothing\n')
    check('sftp: a file that is not there', r == 1 and b'not found' in err, last(err))
    r, out, err = batch('get /etc/shadow\n')
    check('sftp: a file that is not allowed', r == 1 and b'ermission denied' in err, last(err))
    r, out, err = batch('rm d/*\nrmdir d\nls d\n')
    check('sftp rm, rmdir', not os.path.exists(d), last(err))
    r, out, err = run("SCP small HOST:'~/tilde' && SCP HOST:/etc/hostname . && SCP small HOST:/etc/no")
    check('scp to ~, from outside the home, and refused', r == 1 and os.path.exists(f'{SES.pw_dir}/tilde')
          and b'ermission denied' in err, last(err))
    r, out, err = run('SCP -3 -q HOST:tilde HOST:tilde3')
    check('scp -3', r == 0 and os.path.exists(f'{SES.pw_dir}/tilde3'), last(err))


def web(who, port, address='127.0.0.1'):
    page = f'{who.pw_name}'
    code = (f'import http.server,socket\n'
            f'class H(http.server.BaseHTTPRequestHandler):\n'
            f' def do_GET(s): s.send_response(200); s.end_headers(); s.wfile.write(b"{page}")\n'
            f' def log_message(*a): pass\n'
            f'class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6 if ":" in "{address}" else socket.AF_INET\n'
            f'S(("{address}",{port}),H).serve_forever()')
    return subprocess.Popen(['/usr/bin/python3', '-c', code], env=env_of(who), stderr=subprocess.DEVNULL, **drop(who))


def forwarding():
    services.start()
    other = pwd.getpwnam('nobody')
    servers = [web(SES, 47180), web(other, 47181), web(SES, 47183, '0.0.0.0'),
               web(SES, 47184, '127.0.0.2')]
    time.sleep(1)
    six = os.path.exists('/proc/net/if_inet6')
    check('IPv6', None, 'not on this machine' if not six else 'there, not tried')
    host = subprocess.run(['hostname', '-I'], capture_output=True, text=True).stdout.split()
    get = 'curl -s -m 10 --noproxy "*" http://127.0.0.1:47190/'
    try:
        def ask(target, extra=''):
            r, out, err = run(f'SSH -v {extra} -L 47190:{target} -N HOST & sleep 1.2; {get}; echo; {get}; kill %1; wait', timeout=40)
            refused = re.findall(rb'open failed: [^\r\n]*', err)
            return out.split()[0].decode() if out.split() else (refused[0].decode() if refused else last(err))

        for target in ('localhost:47180', '127.0.0.1:47180', '0.0.0.0:47183', '127.0.0.2:47184',
                       'x17-loopback:47180'):
            got = ask(target)
            want = AGENT or target.split(':4')[0] in ('localhost', '127.0.0.1')
            check(f'-L to {target}', (got == 'x17posix') == want, got)
        got = ask('127.0.0.1:47181')
        check("-L to another account's listener", got.startswith('open failed') if AGENT else None, got)
        for target in ((f'{host[0]}:47183',) if host else ()) + ('169.254.169.254:80', 'example.com:80', '127.0.0.1:47199'):
            got = ask(target)
            check(f'-L to {target.replace(host[0], "the address of the host") if host else target}',
                  got.startswith('open failed'), got)
        with Master('-L', '47190:169.254.169.254:80') as m:
            run(get)
            r, out, _ = run(f'{m.ssh} HOST echo still')
            check('the connection stays after a refusal', out == b'still\n' and m.alive())
        r, out, err = run('SSH -N -D 47191 HOST & sleep 1.2; for u in localhost:47180 example.com; do '
                          'curl -s -m 10 --noproxy "" --socks5-hostname 127.0.0.1:47191 http://$u/; echo " $?"; done; kill %1; wait')
        check('-D reaches the session only', out.split()[:2] == [b'x17posix', b'0'] and out.split()[-1] != b'0', out)
        r, out, err = run('SSH -W 127.0.0.1:47180 HOST', stdin=b'GET / HTTP/1.0\r\n\r\n')
        check('-W, with the end of each direction', out.endswith(b'x17posix'), out[-40:])
        r, out, err = run(f'SSH -v -L 47190:/run/some.sock -N HOST & sleep 1.2; {get}; kill %1; wait')
        check('-L to a Unix socket is refused', b'open failed' in err, re.findall(rb'open failed: [^\r\n]*', err)[:1])
        r, out, err = run('SSH -o ExitOnForwardFailure=yes -R 47192:localhost:22 HOST true')
        check('-R is refused', r == 255, last(err))
        r, out, err = run('SSH -R 47192:localhost:22 HOST echo goes on')
        check('-R without ExitOnForwardFailure', out == b'goes on\n', last(err))
        r, out, err = run('SSH -o ExitOnForwardFailure=yes -R /tmp/x17r.sock:localhost:22 HOST true')
        check('-R of a Unix socket is refused', r == 255 and not os.path.exists('/tmp/x17r.sock'), last(err))
        services.start_agent('direct-tcpip=false')
        got = ask('127.0.0.1:47180')
        check('-L while it is switched off', got.startswith('open failed'), got)
        check('events', None, sorted(set(re.findall(r'event refused .*', log()))))
    finally:
        for s in servers:
            s.kill(), s.wait()


def refused_requests():
    services.start()
    r, out, err = run("SSH -X HOST 'echo ${DISPLAY:-none}'", DISPLAY=':9')
    check('-X is refused, the command runs', out == b'none\n', err)
    r, out, err = run("SSH -o SetEnv=LD_PRELOAD=/x.so HOST 'echo ${LD_PRELOAD:-none}'")
    check('a variable of the client is refused', out == b'none\n', err)
    r, out, err = run('SSH -s HOST nothing')
    check('an unknown subsystem', r != 0 and b'subsystem request failed' in err, last(err))
    if CLIENT == 'system':
        config = f'{ROOT}/config-of-root'
        shutil.copy(f'{ANA.pw_dir}/.ssh/studio', config)
        # Only root can make the device at this end.
        r = subprocess.run([f'{BIN}/ssh', '-F', config, '-w', 'any', '-o', 'ExitOnForwardFailure=yes',
                            '-o', f'UserKnownHostsFile={ANA.pw_dir}/.config/openseat-studio/known_hosts',
                            '-o', f'IdentityFile={ANA.pw_dir}/.config/openseat-studio/ssh_key', ALIAS, 'echo', 'goes on'],
                           env=dict(env_of(ANA)), capture_output=True, timeout=30)
        check('-w is refused', b'open failed' in r.stderr or b'orwarding' in r.stderr or r.returncode == 255,
              f'{r.returncode} {r.stderr.decode()}')
    r, out, err = run('SSH -o GSSAPIAuthentication=yes -o GSSAPIDelegateCredentials=yes HOST echo x')
    check('GSSAPI delegation is never asked', out == b'x\n')
    r, out, err = run('eval $(ssh-agent) >/dev/null; ssh-keygen -q -t ed25519 -N "" -f k <<<y >/dev/null; ssh-add -q k; '
                      "SSH -A HOST 'echo ${SSH_AUTH_SOCK:-none}; ssh-add -l'; kill $SSH_AGENT_PID")
    check('-A while it is off', out.startswith(b'none') and b'SHA256' not in out, out + err)
    services.start_agent('agent-forwarding=true')
    r, out, err = run('eval $(ssh-agent) >/dev/null; ssh-add -q k; '
                      "SSH -A HOST 'ls -l $SSH_AUTH_SOCK | cut -c1-10; ssh-add -l; ssh-add -L > p; ssh-add -T p && echo signed'; "
                      "SSH HOST 'echo ${SSH_AUTH_SOCK:-none}'; kill $SSH_AGENT_PID")
    check('-A while it is on: list and sign', b'SHA256' in out and b'signed' in out, out + err)
    check('without -A nothing is forwarded', out.endswith(b'none\n'))
    time.sleep(0.5)
    check('nothing is left in the runtime directory', not os.listdir(f'{ROOT}/run'), os.listdir(f'{ROOT}/run'))
    r, out, err = run('SSH HOST true')
    check('events of one plain command', None, re.findall(r'event .*', log())[-3:])


def identity():
    services.start()
    r, out, err = run('SSH -l root HOST true')
    check('another user name', r == 255, err)
    r, out, err = run('SSH -l X17POSIX HOST true')
    check('the name in capitals', r == 255, last(err))
    run('rm -f ca u u.pub u-cert.pub; ssh-keygen -q -t ed25519 -N "" -f ca; ssh-keygen -q -t ed25519 -N "" -f u; '
        'ssh-keygen -q -s ca -I x -n root,x17posix u.pub')
    r, out, err = run('SSH -v -l root -i u -o CertificateFile=u-cert.pub HOST true')
    check('another name with a key and a certificate', r == 255, last(err))
    offered = re.findall(rb'Authentications that can continue: ([^\r\n]*)', err)
    check('methods offered then', None, offered[:1])
    r, out, err = run('SSH -v -o PreferredAuthentications=password,keyboard-interactive,publickey HOST true')
    check('the way in', None, re.findall(rb'Authenticated to [^\r\n]*', err))
    # A key in the home admits nobody.
    os.makedirs(f'{SES.pw_dir}/.ssh', mode=0o700, exist_ok=True)
    shutil.copy(f'{ANA.pw_dir}/u.pub', f'{SES.pw_dir}/.ssh/authorized_keys')
    for p in ('.ssh', '.ssh/authorized_keys'):
        own(f'{SES.pw_dir}/{p}', SES)
    r, out, err = run('SSH -v -F none -i u -o IdentitiesOnly=yes -o PreferredAuthentications=publickey '
                      f'-o "ProxyCommand=openseat-studio ssh {SESSION}" -o HostKeyAlias=HOST '
                      '-o UserKnownHostsFile=~/.config/openseat-studio/known_hosts -l x17posix HOST true')
    used = b'using "publickey"' in err
    check('a key in authorized_keys of the home is not used', not used and (AGENT or r == 255), f'status {r}')
    shutil.rmtree(f'{SES.pw_dir}/.ssh')

    before = log()
    known = f'{ANA.pw_dir}/.config/openseat-studio/known_hosts'
    old = open(known).read()
    run(f"awk '{{print \"{ALIAS}\", $1, $2}}' u.pub > wrong")
    r, out, err = run('SSH -o UserKnownHostsFile=wrong HOST echo in')
    check('a wrong host key', r == 255 and out == b'' and b'HAS CHANGED' in err, last(err))
    check('it ends before the sign-in', not re.search('event connected|Accepted publickey', log()[len(before):]))
    r, out, err = run('SSH -o UserKnownHostsFile=/nonexistent HOST echo in')
    check('an unknown host key', r == 255 and out == b'', last(err))
    services.start_agent()
    r, out, err = run('SSH HOST echo new', stdin=b'')
    check('a new generation, no question', (out, err) == (b'new\n', b'') and open(known).read() != old, last(err))
    check('one line for the alias', open(known).read().count(ALIAS) == 1)
    mode = os.stat(f'{ANA.pw_dir}/.config/openseat-studio/ssh_key').st_mode & 0o777
    check('the client key has the mode 0600', mode == 0o600)


def channels():
    services.start()
    with Master() as m:
        r, out, err = run(f'for i in $(seq 1 10); do {m.ssh} HOST "sleep 1; echo $i" & done; wait')
        check('10 programs at once on one connection', len(out.split()) == 10, last(err))
        r, out, err = run(f'for i in $(seq 1 60); do {m.ssh} HOST true || echo bad; done', timeout=120)
        check('60 more, one after the other', out + err == b'', out + err)
        holders = subprocess.Popen(['bash', '-c', f'for i in $(seq 1 32); do {BIN}/ssh -S {m.path} {ALIAS} sleep 8 & done; wait'],
                                   env=env_of(ANA), cwd=ANA.pw_dir, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **drop(ANA))
        until(lambda: sum('sleep 8' in p for p in of_session()) >= 32)
        r, out, err = run(f'{m.ssh} HOST echo one too many; true', timeout=30)
        check('channel 33 of 32', b'refused by peer' in err, err)
        holders.wait()
        r, out, err = run(f'{m.ssh} HOST echo again')
        check('and one after the others ended', out == b'again\n', last(err))
    zero = 100_000_000
    for name, line in (('input that nobody reads', f'head -c {zero} /dev/zero | ' + '{ssh} HOST sleep 12'),
                       ('output that nobody takes', '{ssh} HOST "head -c %d /dev/zero" | sleep 12' % zero)):
        with Master() as m:
            stalled = subprocess.Popen(['bash', '-c', line.format(ssh=f'{BIN}/ssh -S {m.path}').replace('HOST', ALIAS)],
                                       env=env_of(ANA), cwd=ANA.pw_dir, start_new_session=True,
                                       stderr=subprocess.DEVNULL, **drop(ANA))
            time.sleep(3)
            start = time.time()
            r, out, err = run(f'{m.ssh} HOST echo alive', timeout=6)
            check(f'another channel beside {name}', out == b'alive\n', f'{r} after {time.time() - start:.1f} s')
            try:
                os.killpg(stalled.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stalled.wait()


def cuts():
    services.start()

    def proxies():
        return [int(p) for p in subprocess.run(['pgrep', '-u', ANA.pw_name, '-f', 'openseat-studio ssh'],
                                               capture_output=True, text=True).stdout.split()]

    t = Terminal(ALIAS)
    t.expect(r'\$ ')
    t.send('sleep 1234\n')
    until(lambda: any('sleep 1234' in p for p in of_session()))
    for p in proxies():
        os.kill(p, signal.SIGKILL)
    check('ssh ends when its way is cut', t.end() == 255, t.status)
    check('and the programs of its terminal', until(lambda: not of_session()), of_session())
    p = subprocess.Popen([f'{BIN}/ssh', ALIAS, 'cat > cut'], stdin=open('/dev/zero'), env=env_of(ANA), cwd=ANA.pw_dir,
                         stderr=subprocess.PIPE, **drop(ANA))
    time.sleep(3)
    for q in proxies():
        os.kill(q, signal.SIGKILL)
    p.communicate()
    check('a copy that is cut', p.returncode == 255 and until(lambda: not of_session()), of_session())
    p = subprocess.Popen([f'{BIN}/ssh', ALIAS, 'trap "" HUP PIPE; sleep 5; echo done > survived'], stdin=subprocess.DEVNULL,
                         env=env_of(ANA), cwd=ANA.pw_dir, stderr=subprocess.PIPE, **drop(ANA))
    time.sleep(1.5)
    p.kill(), p.communicate()
    check('a program that ignores the end goes on', until(lambda: os.path.exists(f'{SES.pw_dir}/survived'), 8))
    r, out, err = run('SSH HOST echo again')
    check('the next connection', out == b'again\n', last(err))
    time.sleep(0.5)
    check('nothing is left in the runtime directory', not os.listdir(f'{ROOT}/run'), os.listdir(f'{ROOT}/run'))
    p = subprocess.Popen([f'{BIN}/ssh', ALIAS, 'sleep 1000'], stdin=subprocess.DEVNULL, env=env_of(ANA), cwd=ANA.pw_dir,
                         stderr=subprocess.PIPE, **drop(ANA))
    time.sleep(1.5)
    start = time.time()
    services.studio.kill(), services.studio.wait()
    p.communicate(timeout=20)
    check('the end of the server ends ssh', p.returncode == 255, f'{time.time() - start:.1f} s')
    subprocess.run(['pkill', '-u', SES.pw_name, 'sleep'])


def limits():
    services.start('auth-timeout=3', 'idle-timeout=4')
    p = subprocess.Popen([f'{ROOT}/bin/openseat-studio', 'ssh', SESSION], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         env=env_of(ANA), **drop(ANA))
    start = time.time()
    p.stdout.read()
    check('silence before the sign-in', time.time() - start < 6, f'closed after {time.time() - start:.1f} s')
    p.stdin.close(), p.wait()
    p = subprocess.Popen([f'{ROOT}/bin/openseat-studio', 'ssh', SESSION], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         env=env_of(ANA), **drop(ANA))
    start = time.time()
    p.stdin.write(b'SSH-2.0-x\r\n'), p.stdin.flush()
    p.stdout.read()
    check('silence after the version', time.time() - start < 6, f'closed after {time.time() - start:.1f} s')
    p.stdin.close(), p.wait()
    if AGENT:
        start = time.time()
        r, out, err = run('SSH -o ServerAliveInterval=1 HOST sleep 30', timeout=40)
        check('idle, with keep-alives of the client', 3 < time.time() - start < 8, f'{time.time() - start:.1f} s {last(err)}')
        r, out, err = run("SSH HOST 'for i in 1 2 3 4 5 6 7 8; do echo $i; sleep 1; done'", timeout=40)
        check('not idle while it prints', r == 0 and len(out.split()) == 8, last(err))
        subprocess.run(['pkill', '-u', SES.pw_name, 'sleep'])
    services.start()
    if not AGENT:
        check('nothing of the server is left', until(lambda: not of_session()), of_session())
    r = subprocess.run(['/usr/bin/python3', '-W', 'ignore', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'odd.py'),
                        f'{ROOT}/bin/openseat-studio ssh {SESSION}'], env=env_of(ANA), capture_output=True, text=True,
                       timeout=240)
    for line in r.stdout.splitlines():
        word, _, rest = line.partition(' ')
        name, _, detail = rest.partition(': ')
        check(name, {'ok': True, 'FAIL': False}.get(word), detail)
    if r.returncode:
        check('odd.py', False, r.stderr[-300:])


def missing_program():
    if AGENT:
        return
    services.start()
    services.agent.kill()
    open(LOG, 'w').close()
    services.agent = subprocess.Popen([f'{ROOT}/bin/agent', ADDRESS, 'sshd=/usr/sbin/none'], cwd=SES.pw_dir,
                                      env=env_of(SES, XDG_RUNTIME_DIR=f'{ROOT}/run'), **drop(SES))
    time.sleep(0.5)
    r, out, err = run('SSH HOST true')
    check('no sshd in the session', r == 255, err)


def prepare():
    for who in (ANA, SES):
        for p in os.listdir(who.pw_dir):
            if p not in ('.bashrc', '.profile', '.bash_logout'):
                p = f'{who.pw_dir}/{p}'
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    rc = f'{SES.pw_dir}/.bashrc'
    text = open(rc).read()
    if 'FROM_BASHRC' not in text:
        open(rc, 'w').write('export FROM_BASHRC=yes\nPS1="$ "\n' + text)
    os.makedirs(f'{ANA.pw_dir}/.config/openseat-studio', mode=0o700)
    os.makedirs(f'{ANA.pw_dir}/.ssh', mode=0o700)
    open(f'{ANA.pw_dir}/.config/openseat-studio/address', 'w').write(ADDRESS)
    open(f'{ANA.pw_dir}/.ssh/config', 'w').write(f'''Include studio
Host *
    SendEnv LANG LC_*
''')
    open(f'{ANA.pw_dir}/.ssh/studio', 'w').write(f'''Host {ALIAS}
    HostName {ALIAS}
    HostKeyAlias {ALIAS}
    User {SES.pw_name}
    ProxyCommand openseat-studio ssh {SESSION}
    StrictHostKeyChecking yes
    UserKnownHostsFile ~/.config/openseat-studio/known_hosts
    IdentityFile ~/.config/openseat-studio/ssh_key
    IdentitiesOnly yes
    ForwardAgent no
''')
    subprocess.run(['chown', '-R', 'x17ana:', ANA.pw_dir])


prepare()
version = subprocess.run([f'{BIN}/ssh', '-V'], capture_output=True, text=True).stderr.strip()
print(f'# server form {FORM}, client {version}', flush=True)
try:
    for group in (connecting, programs, terminals, sftp_commands, many_files, big_files, rekeying, forwarding,
                  refused_requests, identity, channels, cuts, limits, missing_program):
        if FILTER in group.__name__:
            print(f'## {group.__name__}', flush=True)
            try:
                group()
            except Exception as error:
                check(group.__name__, False, repr(error))
finally:
    services.stop()
    for who in (ANA, SES):
        subprocess.run(['pkill', '-KILL', '-u', who.pw_name])
print(f'# {results.count(True)} ok, {results.count(False)} failed')
