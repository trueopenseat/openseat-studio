"""An SSH client that vanishes while its connection stands still.

    vanishes.py PORT USER HOW
`full`: the program of its channel does not read, and so much waits for it
that the server reads nothing more. `forward`: it has only asked for a key
agent to be forwarded.
"""
import os
import socket
import sys
import time
import warnings

warnings.filterwarnings("ignore")
import paramiko  # noqa: E402
from paramiko.common import (  # noqa: E402
    cMSG_CHANNEL_EOF,
    cMSG_CHANNEL_REQUEST,
    cMSG_CHANNEL_WINDOW_ADJUST,
)

io = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
client = paramiko.Transport(io)
client.start_client(timeout=20)
client.auth_none(sys.argv[2])
channel = client.open_session()


def send(kind, *numbers):
    message = paramiko.Message()
    message.add_byte(kind)
    message.add_int(channel.remote_chanid)
    for number in numbers:
        message.add_int(number)
    return message


if sys.argv[3] == "full":
    channel.exec_command("echo $$ > pid; exec yes")
    # More than a pipe holds.
    channel.sendall(b"x" * 500000)
    for _ in range(20000):
        client._send_message(send(cMSG_CHANNEL_WINDOW_ADJUST, 1))
    client._send_message(send(cMSG_CHANNEL_EOF))
else:
    ask = send(cMSG_CHANNEL_REQUEST)
    ask.add_string("auth-agent-req@openssh.com")
    ask.add_boolean(False)
    client._send_message(ask)
time.sleep(2)
os._exit(0)
