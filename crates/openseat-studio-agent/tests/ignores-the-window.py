"""An SSH client that sends on when the window of the channel is full.

    ignores-the-window.py PORT USER
Prints how many MiB it could send to a program that reads nothing.
"""
import socket
import sys
import warnings

warnings.filterwarnings("ignore")
import paramiko  # noqa: E402

io = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
client = paramiko.Transport(io)
client.start_client(timeout=20)
client.auth_none(sys.argv[2])
channel = client.open_session()
channel.exec_command("exec sleep 60")
io.settimeout(5)
channel.settimeout(5)
channel.out_window_size = 1 << 30
sent = 0
try:
    while sent < 256 << 20 and client.is_active():
        sent += channel.send(b"x" * 32000)
except (OSError, EOFError, paramiko.SSHException):
    pass  # The agent reads no more, or has closed.
print(sent >> 20, flush=True)
sys.stdin.read()
