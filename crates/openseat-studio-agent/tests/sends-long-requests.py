"""An SSH client that asks for variables without end.

    sends-long-requests.py PORT USER
The program of its channel does not read what waits for it. Prints how many
MiB of requests the client could send.
"""
import socket
import sys
import warnings

warnings.filterwarnings("ignore")
import paramiko  # noqa: E402
from paramiko.common import cMSG_CHANNEL_REQUEST  # noqa: E402

io = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
client = paramiko.Transport(io)
client.start_client(timeout=20)
client.auth_none(sys.argv[2])
channel = client.open_session()
channel.exec_command("exec sleep 60")
io.settimeout(5)
# More than a pipe holds.
channel.sendall(b"x" * 500000)
sent = 0
try:
    while sent < 128 << 20 and client.is_active():
        ask = paramiko.Message()
        ask.add_byte(cMSG_CHANNEL_REQUEST)
        ask.add_int(channel.remote_chanid)
        ask.add_string("env")
        ask.add_boolean(False)
        ask.add_string("LANG")
        ask.add_string("x" * 200000)
        client._send_message(ask)
        sent += 200000
except (OSError, EOFError, paramiko.SSHException):
    pass  # The agent has closed.
print(sent >> 20, flush=True)
sys.stdin.read()
