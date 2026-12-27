#!/usr/bin/env python3
"""TCP flows for the outage rows of the macOS and Windows VM matrices.

    flow.py serve HOST PORT          the AI host: ticks once a second, or echoes
    flow.py home PORT                a SOCKS5 Home line that is the AI host for
                                     every address it is asked to dial
    flow.py watch HOST PORT SECONDS  hold one ticking connection
    flow.py idle HOST PORT SECONDS   hold one silent connection, then use it
    flow.py web HOST PORT SECONDS    ask a real web server on one connection
                                     every 3 s: an ordinary, non-AI flow

The clients print key=value lines and exit 0 when the connection survived.
"""

import socket
import struct
import sys
import threading
import time


def answer(conn):
    try:
        kind = conn.recv(1)
        while kind == b"T":
            conn.sendall(b"tick\n")
            time.sleep(1)
        while kind == b"E":
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()


def exactly(conn, count):
    data = b""
    while len(data) < count:
        part = conn.recv(count - len(data))
        if not part:
            raise OSError("closed")
        data += part
    return data


def socks(conn):
    try:
        exactly(conn, exactly(conn, 2)[1])
        conn.sendall(b"\x05\x00")
        kind = exactly(conn, 4)[3]
        size = {1: 4, 4: 16}.get(kind) or exactly(conn, 1)[0]
        exactly(conn, size + 2)
        conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
    except OSError:
        conn.close()
        return
    answer(conn)


def listen(host, port, handler):
    server = socket.create_server((host, port))
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def watch(host, port, seconds):
    conn = socket.create_connection((host, port), 5)
    conn.sendall(b"T")
    conn.settimeout(1)
    end = time.monotonic() + seconds
    last, gap, ticks, closed = time.monotonic(), 0.0, 0, ""
    while time.monotonic() < end:
        try:
            data = conn.recv(4096)
            if not data:
                closed = "eof"
                break
            ticks += data.count(b"\n")
            gap = max(gap, time.monotonic() - last)
            last = time.monotonic()
        except socket.timeout:
            pass
        except OSError as error:
            closed = type(error).__name__
            break
    gap = max(gap, time.monotonic() - last)
    print("ticks=%d\ngap_max=%.1f\nclosed=%s" % (ticks, gap, closed or "no"))
    return 0 if ticks and not closed and time.monotonic() - last < 5 else 1


def idle(host, port, seconds):
    conn = socket.create_connection((host, port), 5)
    conn.sendall(b"E")
    for word, pause in ((b"first", 0), (b"second", seconds)):
        time.sleep(pause)
        conn.settimeout(15)
        started = time.monotonic()
        conn.sendall(word)
        same = exactly(conn, len(word)) == word
        print("%s=%s in %.2f s" % (word.decode(), "ok" if same else "wrong", time.monotonic() - started))
        if not same:
            return 1
    return 0


def web(host, port, seconds):
    conn = socket.create_connection((host, port), 10)
    conn.settimeout(15)
    request = ("HEAD / HTTP/1.1\r\nHost: %s\r\n\r\n" % host).encode()
    end = time.monotonic() + seconds
    replies = 0
    while time.monotonic() < end:
        conn.sendall(request)
        head = b""
        while b"\r\n\r\n" not in head:
            part = conn.recv(4096)
            if not part:
                print("replies=%d\nclosed=eof" % replies)
                return 1
            head += part
        replies += 1
        time.sleep(3)
    print("replies=%d\nclosed=no" % replies)
    return 0


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    if command == "serve" and len(argv) == 4:
        return listen(argv[2], int(argv[3]), answer)
    if command == "home" and len(argv) == 3:
        return listen("127.0.0.1", int(argv[2]), socks)
    clients = {"watch": watch, "idle": idle, "web": web}
    if command in clients and len(argv) == 5:
        client = clients[command]
        try:
            return client(argv[2], int(argv[3]), float(argv[4]))
        except OSError as error:
            print("failed=%s" % type(error).__name__)
            return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
