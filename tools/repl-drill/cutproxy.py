#!/usr/bin/env python3
"""A TCP relay between a primary and its standby that the replication drill
can cut. It listens on 127.0.0.1:PORT and relays each connection to the
port named in the file TARGET (read afresh for every connection, so the
drill can swap which node is the standby). SIGUSR1 drops every live
connection at once; while the file DOWN exists, new connections are closed
as soon as they arrive.

    cutproxy.py PORT TARGET DOWN
"""
import os
import selectors
import signal
import socket
import sys

port, target_file, down_file = int(sys.argv[1]), sys.argv[2], sys.argv[3]
sel = selectors.DefaultSelector()
pairs = {}  # socket -> its peer
cut = False


def on_usr1(_sig, _frm):
    global cut
    cut = True


def close(s):
    peer = pairs.pop(s, None)
    for x in (s, peer):
        if x is None:
            continue
        pairs.pop(x, None)
        try:
            sel.unregister(x)
        except (KeyError, ValueError):
            pass
        x.close()


signal.signal(signal.SIGUSR1, on_usr1)
lsock = socket.socket()
lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
lsock.bind(("127.0.0.1", port))
lsock.listen(16)
sel.register(lsock, selectors.EVENT_READ)
cuts = 0
while True:
    if cut:
        cut = False
        live = list({min(id(a), id(b)): (a, b) for a, b in pairs.items()}.values())
        for a, _b in live:
            close(a)
        cuts += 1
        print(f"cutproxy: cut {len(live)} connection(s) (cut {cuts})", flush=True)
    try:
        events = sel.select(timeout=0.2)
    except InterruptedError:
        continue
    for key, _ in events:
        s = key.fileobj
        if s is lsock:
            c, _ = lsock.accept()
            if os.path.exists(down_file):
                c.close()
                continue
            try:
                with open(target_file) as f:
                    tport = int(f.read().strip())
                u = socket.create_connection(("127.0.0.1", tport), timeout=2)
            except (OSError, ValueError):
                c.close()
                continue
            u.settimeout(None)
            pairs[c], pairs[u] = u, c
            sel.register(c, selectors.EVENT_READ)
            sel.register(u, selectors.EVENT_READ)
            continue
        if s not in pairs:
            continue
        try:
            data = s.recv(65536)
        except OSError:
            data = b""
        if not data:
            close(s)
            continue
        try:
            pairs[s].sendall(data)
        except OSError:
            close(s)
