#!/usr/bin/env python3
"""Writes down what leaves this host and which names it asks for: a line for
each first packet to an address behind the interface `out`, and one for each
question for a name, wherever that goes. Names of the test itself lie in
example.com and example.org, and in no other place."""

import ipaddress
import socket
import struct

OWN = (".example.com", ".example.org")


def name_of(data):
    labels, at = [], 12
    while data[at]:
        labels.append(data[at + 1:at + 1 + data[at]].decode("ascii", "replace"))
        at += 1 + data[at]
    return ".".join(labels).lower()


def told(link, packet):
    version = packet[0] >> 4
    if version == 4:
        protocol, start = packet[9], (packet[0] & 15) * 4
        to = ipaddress.ip_address(packet[16:20])
    elif version == 6:
        protocol, start = packet[6], 40
        to = ipaddress.ip_address(packet[24:40])
    else:
        return None
    if protocol not in (6, 17):
        # The kernel looks for neighbours and groups by itself.
        return None if link == "lo" or to.is_multicast else f"{to} protocol {protocol}"
    port = struct.unpack("!H", packet[start + 2:start + 4])[0]
    if protocol == 17 and port == 53:
        name = name_of(packet[start + 8:])
        return None if name.endswith(OWN) or f".{name}" in OWN else f"name {name}"
    if link == "lo" or to.is_multicast:
        return None
    # The first packet of a connection.
    if protocol == 6 and packet[start + 13] & 0x12 != 0x02:
        return None
    return f"{to}:{port} {'tcp' if protocol == 6 else 'udp'}"


ETH_P_ALL = 3
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL)) as every:
    while True:
        packet, (link, _, kind, *_) = every.recvfrom(65535)
        # What the loopback takes in was sent there too.
        if kind != socket.PACKET_OUTGOING:
            continue
        try:
            line = told(link, packet)
        except (IndexError, struct.error):
            line = f"a packet on {link} that cannot be read"
        if line:
            print(line, flush=True)
