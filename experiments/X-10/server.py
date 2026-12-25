# Stand-in for the server: makes a new socket file, says who connects.
import os, socket, struct, sys, threading
p = sys.argv[1]
try: os.unlink(p)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX); s.bind(p); os.chmod(p, 0o666); s.listen(16)
keep = []
while True:
    c, _ = s.accept(); keep.append(c)
    print("peer pid %d uid %d gid %d" % struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)), c.recv(6).decode().strip(), flush=True)
