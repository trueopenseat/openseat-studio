"""An SFTP client that opens a file more often than it may.

    opens-many-files.py PORT USER PATH COUNT...

For each COUNT it has a channel of its own, opens the file so often, and then
once more to write. It prints how often it was let and the size of the file,
and keeps all open until its input ends.
"""
import socket
import sys
import warnings

warnings.filterwarnings("ignore")
import paramiko  # noqa: E402

client = paramiko.Transport(socket.create_connection(("127.0.0.1", int(sys.argv[1]))))
client.start_client(timeout=20)
client.auth_none(sys.argv[2])
kept = []
for count in sys.argv[4:]:
    sftp = paramiko.SFTPClient.from_transport(client)
    sftp.get_channel().settimeout(20)
    opened = 0
    for _ in range(int(count)):
        try:
            kept.append(sftp.open(sys.argv[3], "r"))
            opened += 1
        except OSError:
            pass
    # A file that is not opened is not emptied either.
    try:
        kept.append(sftp.open(sys.argv[3], "w"))
        opened += 1
    except OSError:
        pass
    kept.append(sftp)
    print(opened, sftp.stat(sys.argv[3]).st_size, flush=True)
sys.stdin.read()
client.close()
