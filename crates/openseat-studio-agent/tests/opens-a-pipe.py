"""An SFTP client that opens a named pipe with nobody at its other end.

    opens-a-pipe.py PORT USER PATH
"""
import socket
import sys
import warnings

warnings.filterwarnings("ignore")
import paramiko  # noqa: E402

client = paramiko.Transport(socket.create_connection(("127.0.0.1", int(sys.argv[1]))))
client.start_client(timeout=20)
client.auth_none(sys.argv[2])
sftp = paramiko.SFTPClient.from_transport(client)
sftp.get_channel().settimeout(5)
for use in (
    lambda: sftp.open(sys.argv[3], "r").read(1),
    lambda: sftp.open(sys.argv[3], "r+").write(b"x"),
    lambda: sftp.truncate(sys.argv[3], 0),
    lambda: sftp.utime(sys.argv[3], (1, 1)),
):
    try:
        use()
    except socket.timeout:
        sys.exit("no answer")
    except OSError:
        pass
print(sftp.normalize("."))
client.close()
