#!/usr/bin/env python3
"""Loopback-only test SOCKS5/HTTP CONNECT proxies for CleanProxy device tests.

This is NOT part of the APK. It is a tiny lab harness used with `adb reverse`.
Run from the project root:  python tools/test_proxy.py
"""
import base64
import json
import select
import socket
import socketserver
import struct
import sys
import threading
import time

USER = "testuser"
PASS = "testpass"
SOCKS_PORT = 19080
HTTP_PORT = 19081
LOG = None
LOG_LOCK = threading.Lock()


def event(kind, **fields):
    record = {"ts": round(time.time(), 3), "event": kind, **fields}
    line = json.dumps(record, ensure_ascii=False)
    with LOG_LOCK:
        if LOG:
            LOG.write(line + "\n")
            LOG.flush()
        print(line, flush=True)


def recvn(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError("peer closed")
        data += part
    return data


def relay(a, b):
    a.setblocking(False)
    b.setblocking(False)
    alive = {a, b}
    while alive:
        readable, _, _ = select.select(list(alive), [], [], 120)
        if not readable:
            break
        for src in readable:
            dst = b if src is a else a
            try:
                data = src.recv(65536)
            except BlockingIOError:
                continue
            if not data:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                alive.discard(src)
            else:
                try:
                    dst.sendall(data)
                except OSError:
                    alive.discard(src)
                    alive.discard(dst)


class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SocksHandler(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        remote = None
        try:
            c.settimeout(20)
            ver, nmethods = recvn(c, 2)
            if ver != 5:
                return
            methods = recvn(c, nmethods)
            if 2 not in methods:
                c.sendall(b"\x05\xff")
                return
            c.sendall(b"\x05\x02")
            aver, ulen = recvn(c, 2)
            user = recvn(c, ulen)
            plen = recvn(c, 1)[0]
            password = recvn(c, plen)
            ok = (aver == 1 and user == USER.encode() and password == PASS.encode())
            c.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
            if not ok:
                event("socks_auth_failed", user=user.decode("utf-8", "replace"))
                return
            event("socks_auth_ok", user=user.decode())
            ver, cmd, rsv, atyp = recvn(c, 4)
            if ver != 5 or rsv != 0:
                return
            if atyp == 1:
                host = socket.inet_ntoa(recvn(c, 4))
            elif atyp == 3:
                host = recvn(c, recvn(c, 1)[0]).decode("ascii", "replace")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, recvn(c, 16))
            else:
                c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", recvn(c, 2))[0]
            event("socks_request", cmd=cmd, host=host, port=port)
            if cmd == 3:
                self.udp_associate(c)
                return
            if cmd != 1:
                c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            try:
                remote = socket.create_connection((host, port), timeout=20)
            except OSError as exc:
                event("socks_connect_failed", host=host, port=port, error=type(exc).__name__)
                c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            local = remote.getsockname()
            if len(local) == 2:
                reply = b"\x05\x00\x00\x01" + socket.inet_aton(local[0]) + struct.pack("!H", local[1])
            else:
                reply = b"\x05\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, local[0]) + struct.pack("!H", local[1])
            c.sendall(reply)
            event("socks_connected", host=host, port=port, reply_addr=local[0], reply_port=local[1])
            c.setblocking(True)
            relay(c, remote)
        except (OSError, EOFError):
            pass
        finally:
            try:
                if remote:
                    remote.close()
            except OSError:
                pass

    def udp_associate(self, c):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        addr = udp.getsockname()
        c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1]))
        event("socks_udp_associate", bind_port=addr[1])
        udp.settimeout(0.5)
        try:
            while True:
                if c.fileno() >= 0:
                    ready, _, _ = select.select([c], [], [], 0)
                    if ready:
                        try:
                            if c.recv(1) == b"":
                                break
                        except OSError:
                            break
                try:
                    packet, sender = udp.recvfrom(65535)
                except socket.timeout:
                    continue
                try:
                    rsv, frag, atyp = struct.unpack("!HBB", packet[:4])
                    if frag != 0:
                        continue
                    off = 4
                    if atyp == 1:
                        host = socket.inet_ntoa(packet[off:off + 4])
                        off += 4
                    elif atyp == 4:
                        host = socket.inet_ntop(socket.AF_INET6, packet[off:off + 16])
                        off += 16
                    elif atyp == 3:
                        ln = packet[off]
                        host = packet[off + 1:off + 1 + ln].decode("ascii", "replace")
                        off += 1 + ln
                    else:
                        continue
                    port = struct.unpack("!H", packet[off:off + 2])[0]
                    off += 2
                    payload = packet[off:]
                    event("socks_udp_datagram", host=host, port=port, length=len(payload))
                    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    upstream.settimeout(3)
                    try:
                        upstream.sendto(payload, (host, port))
                        answer, _ = upstream.recvfrom(65535)
                        reply = packet[:off] + answer
                        udp.sendto(reply, sender)
                        event("socks_udp_reply", host=host, port=port, length=len(answer))
                    except OSError as exc:
                        event("socks_udp_failed", host=host, port=port, error=type(exc).__name__)
                    finally:
                        upstream.close()
                except Exception as exc:
                    event("socks_udp_error", error=type(exc).__name__)
        finally:
            udp.close()


class HttpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        c = self.request
        remote = None
        try:
            c.settimeout(20)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                part = c.recv(4096)
                if not part:
                    return
                buf += part
            header_bytes, extra = buf.split(b"\r\n\r\n", 1)
            lines = header_bytes.decode("iso-8859-1").split("\r\n")
            method, target, version = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            expected = "Basic " + base64.b64encode((USER + ":" + PASS).encode()).decode()
            auth_ok = headers.get("proxy-authorization") == expected
            event("http_request", method=method, target=target, has_auth="proxy-authorization" in headers, auth_ok=auth_ok)
            if not auth_ok:
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"CleanProxyTest\"\r\nContent-Length: 0\r\n\r\n")
                return
            if method != "CONNECT":
                c.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            if target.startswith("["):
                host, port_text = target[1:].split("]:", 1)
            else:
                host, port_text = target.rsplit(":", 1)
            port = int(port_text)
            try:
                remote = socket.create_connection((host, port), timeout=20)
            except OSError as exc:
                event("http_connect_failed", host=host, port=port, error=type(exc).__name__)
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            c.sendall(b"HTTP/1.1 200 Connection established\r\nProxy-Agent: CleanProxyTest\r\n\r\n")
            event("http_connected", host=host, port=port)
            if extra:
                remote.sendall(extra)
            c.setblocking(True)
            relay(c, remote)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            try:
                if remote:
                    remote.close()
            except OSError:
                pass


def main():
    global LOG
    LOG = open("device-test/proxy-events.jsonl", "a", encoding="utf-8", buffering=1)
    servers = [
        ThreadedTCP(("127.0.0.1", SOCKS_PORT), SocksHandler),
        ThreadedTCP(("127.0.0.1", HTTP_PORT), HttpHandler),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    event("started", socks_port=SOCKS_PORT, http_port=HTTP_PORT, user=USER, password=PASS)
    print("READY", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


if __name__ == "__main__":
    main()
