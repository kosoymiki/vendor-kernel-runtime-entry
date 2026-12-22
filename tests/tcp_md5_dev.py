#!/usr/bin/env python3
"""Loopback helper for device_deep_test.sh tcp_md5.

Modes:
  ok / plain  server + client exchange ping/pong on 127.0.0.1:47878
  badkey      the server must NOT accept: the client SYN carries an MD5 the
              server key does not match, so the segment is dropped
Exit code 0 = expected behaviour observed.
"""
import socket
import sys
import threading


def exchange():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 47878))
    srv.listen(4)
    srv.settimeout(3)
    res = {}

    def acc():
        try:
            c, _ = srv.accept()
            c.settimeout(2)
            res["srv"] = c.recv(16)
            c.sendall(b"pong")
            c.close()
        except Exception as exc:  # noqa: BLE001 - reported to the caller
            res["err"] = repr(exc)

    t = threading.Thread(target=acc)
    t.start()
    try:
        s = socket.create_connection(("127.0.0.1", 47878), timeout=3)
        s.settimeout(2)
        s.sendall(b"ping")
        res["cli"] = s.recv(16)
        s.close()
    except Exception as exc:  # noqa: BLE001
        res["cerr"] = repr(exc)
    t.join()
    srv.close()
    ok = res.get("srv") == b"ping" and res.get("cli") == b"pong"
    print("md5-socket-ok" if ok else "md5-socket-fail " + repr(res))
    return 0 if ok else 1


def badkey():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 47878))
    srv.listen(4)
    srv.settimeout(1.5)
    got = []

    def acc():
        try:
            c, _ = srv.accept()
            got.append(1)
            c.close()
        except Exception:  # noqa: BLE001 - timeout is the expected outcome
            pass

    t = threading.Thread(target=acc)
    t.start()
    try:
        s = socket.create_connection(("127.0.0.1", 47878), timeout=1.5)
        s.close()
    except Exception:  # noqa: BLE001 - a dropped SYN times out
        pass
    t.join()
    srv.close()
    ok = not got
    print("badkey-dropped" if ok else "badkey-accepted")
    return 0 if ok else 1


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "ok"
    if mode in ("ok", "plain"):
        return exchange()
    if mode == "badkey":
        return badkey()
    print("unknown mode")
    return 2


if __name__ == "__main__":
    sys.exit(main())
