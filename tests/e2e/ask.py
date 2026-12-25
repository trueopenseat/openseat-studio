#!/usr/bin/env python3
"""Sends the request on standard input as one frame to the socket named as
the argument, and prints the answer, or nothing if there is none."""

import socket
import struct
import sys

request = sys.stdin.buffer.read()
stream = socket.socket(socket.AF_UNIX)
stream.settimeout(60)
stream.connect(sys.argv[1])
answer = b""
try:
    stream.sendall(struct.pack(">I", len(request)) + request)
    while part := stream.recv(65536):
        answer += part
except (BrokenPipeError, ConnectionResetError):
    pass
if answer:
    size = struct.unpack(">I", answer[:4])[0]
    if size != len(answer) - 4:
        sys.exit("the answer is not one frame")
    print(answer[4:].decode())
