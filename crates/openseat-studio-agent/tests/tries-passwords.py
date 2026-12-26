"""An SSH client that tries one password after the other.

    tries-passwords.py PORT USER
Prints whether the server closed the connection.
"""
import socket
import sys
import time
import warnings

warnings.filterwarnings("ignore")
import paramiko  # noqa: E402
from paramiko.common import cMSG_USERAUTH_REQUEST  # noqa: E402

client = paramiko.Transport(socket.create_connection(("127.0.0.1", int(sys.argv[1]))))
client.start_client(timeout=20)
try:
    client.auth_password(sys.argv[2], "guess", fallback=False)
    sys.exit("let in")
except paramiko.SSHException:
    pass
# The library asks for the whole sign-in anew each time, so by hand.
for _ in range(3):
    again = paramiko.Message()
    again.add_byte(cMSG_USERAUTH_REQUEST)
    for part in (sys.argv[2], "ssh-connection", "password"):
        again.add_string(part)
    again.add_boolean(False)
    again.add_string("guess")
    client._send_message(again)
end = time.monotonic() + 15
while client.is_active() and time.monotonic() < end:
    time.sleep(0.1)
print("open" if client.is_active() else "closed")
