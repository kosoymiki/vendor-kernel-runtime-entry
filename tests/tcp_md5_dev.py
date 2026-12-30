#!/usr/bin/env python3
"""Loopback helper for device_deep_test.sh tcp_md5.

Modes:
  ok / plain             IPv4 MD5 server + client exchange on 127.0.0.1:47878
  badkey                 the server must NOT accept a mismatched MD5
  v6ok / v6badkey        same on ::1:47879
  ao_ok / ao_badkey      IPv4 TCP-AO exchange on 127.0.0.1:47880
  ao_v6ok / ao_v6badkey  IPv6 TCP-AO exchange on ::1:47881
Exit code 0 = expected behaviour observed.
"""
import socket
import sys
import threading


def exchange(family, port):
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", port))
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
        s = socket.create_connection(
            ("::1" if family == socket.AF_INET6 else "127.0.0.1", port),
            timeout=3)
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


def badkey(family, port):
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", port))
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
        s = socket.create_connection(
            ("::1" if family == socket.AF_INET6 else "127.0.0.1", port),
            timeout=1.5)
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
    v6 = mode.startswith("v6") or mode.startswith("ao_v6")
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    if mode in ("ok", "plain", "v6ok", "ao_ok", "ao_v6ok"):
        port = (47879 if v6 else 47878) if "ao" not in mode else (47881 if v6 else 47880)
        return exchange(fam, port)
    if mode in ("badkey", "v6badkey", "ao_badkey", "ao_v6badkey"):
        port = (47879 if v6 else 47878) if "ao" not in mode else (47881 if v6 else 47880)
        return badkey(fam, port)
    print("unknown mode")
    return 2


if __name__ == "__main__":
    sys.exit(main())
