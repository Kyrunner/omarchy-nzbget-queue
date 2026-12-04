#!/usr/bin/env python3
"""Regression tests for deadlines, non-recursive failover, JSON-RPC validation,
config/URL hygiene, and SIGTERM handling.

    python3 -B hardening.test.py
"""

import http.server
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

PLUGIN = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PLUGIN)

import nzbget

IDLE_STATUS = {
    "DownloadRate": 0,
    "RemainingSizeMB": 0,
    "PostJobCount": 0,
    "UrlCount": 0,
    "DownloadPaused": False,
    "ServerPaused": False,
    "FreeDiskSpaceMB": 1024,
}

BUSY_STATUS = dict(IDLE_STATUS, RemainingSizeMB=50)


def _make_cert(work_dir):
    cert = os.path.join(work_dir, "cert.pem")
    key = os.path.join(work_dir, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", key, "-out", cert,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def _start_raw_tcp_server(handler_fn):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handler_fn, args=(conn, stop), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()

    def close():
        stop.set()
        try:
            srv.close()
        except OSError:
            pass
        t.join(timeout=1.0)

    return port, close


def test_slow_trickle_header_and_body_deadlines():
    # Trickle HTTP headers 1 byte every 0.08s: must trip total deadline, not reset per recv.
    def trickle_headers(conn, stop):
        try:
            conn.settimeout(1.0)
            try:
                conn.recv(4096)
            except OSError:
                pass
            payload = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\n\r\n{\"result\": true}"
            for b in payload:
                if stop.is_set():
                    break
                conn.sendall(bytes([b]))
                time.sleep(0.08)
        except OSError:
            pass
        finally:
            conn.close()

    port_h, close_h = _start_raw_tcp_server(trickle_headers)
    try:
        t0 = time.monotonic()
        try:
            nzbget._post("lan", "http://127.0.0.1:%d" % port_h, {}, "status", None, 0.35)
            raise AssertionError("expected TimeoutError on slow-trickle headers")
        except Exception as e:
            elapsed = time.monotonic() - t0
            assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
            assert elapsed < 1.2, "header trickle exceeded deadline: %.2fs" % elapsed
    finally:
        close_h()

    # Trickle HTTP body 1 byte every 0.08s after fast headers.
    def trickle_body(conn, stop):
        try:
            conn.settimeout(1.0)
            try:
                conn.recv(4096)
            except OSError:
                pass
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n"
            )
            body = b'{"result": {"DownloadRate": 0000000000}}'
            for b in body:
                if stop.is_set():
                    break
                conn.sendall(bytes([b]))
                time.sleep(0.08)
        except OSError:
            pass
        finally:
            conn.close()

    port_b, close_b = _start_raw_tcp_server(trickle_body)
    try:
        t0 = time.monotonic()
        try:
            nzbget._post("lan", "http://127.0.0.1:%d" % port_b, {}, "status", None, 0.35)
            raise AssertionError("expected TimeoutError on slow-trickle body")
        except Exception as e:
            elapsed = time.monotonic() - t0
            assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
            assert elapsed < 1.2, "body trickle exceeded deadline: %.2fs" % elapsed
    finally:
        close_b()


def test_tls_handshake_and_tls_body_deadlines():
    # Stalled TLS handshake: accepts TCP, never sends ServerHello.
    def stall_tls(conn, stop):
        try:
            stop.wait(2.0)
        finally:
            conn.close()

    port_hs, close_hs = _start_raw_tcp_server(stall_tls)
    try:
        t0 = time.monotonic()
        try:
            nzbget._post("public", "https://127.0.0.1:%d" % port_hs, {}, "status", None, 0.35)
            raise AssertionError("expected TimeoutError on stalled TLS handshake")
        except Exception as e:
            elapsed = time.monotonic() - t0
            assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
            assert elapsed < 1.2, "TLS handshake stall exceeded deadline: %.2fs" % elapsed
    finally:
        close_hs()

    # Slow-trickle TLS body over real verified TLS.
    with tempfile.TemporaryDirectory() as work:
        cert, key = _make_cert(work)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)

        def trickle_tls_body(conn, stop):
            sc = None
            try:
                sc = ctx.wrap_socket(conn, server_side=True)
                sc.settimeout(1.0)
                try:
                    sc.recv(4096)
                except OSError:
                    pass
                sc.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n"
                )
                body = b'{"result": {"DownloadRate": 0000000000}}'
                for b in body:
                    if stop.is_set():
                        break
                    sc.sendall(bytes([b]))
                    time.sleep(0.08)
            except OSError:
                pass
            finally:
                if sc is not None:
                    sc.close()
                else:
                    conn.close()

        port_tb, close_tb = _start_raw_tcp_server(trickle_tls_body)
        old_ca = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = cert
        try:
            t0 = time.monotonic()
            try:
                nzbget._post("public", "https://127.0.0.1:%d" % port_tb, {}, "status", None, 0.4)
                raise AssertionError("expected TimeoutError on slow-trickle TLS body")
            except Exception as e:
                elapsed = time.monotonic() - t0
                assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
                assert elapsed < 1.3, "TLS body trickle exceeded deadline: %.2fs" % elapsed
        finally:
            if old_ca is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = old_ca
            close_tb()


def test_blocked_dns_deadline():
    orig_getaddrinfo = socket.getaddrinfo
    block = threading.Event()

    def slow_dns(host, port, *args, **kwargs):
        block.wait(5.0)
        return orig_getaddrinfo("127.0.0.1", port, *args, **kwargs)

    socket.getaddrinfo = slow_dns
    try:
        t0 = time.monotonic()
        try:
            nzbget._post("lan", "http://blocked.invalid:6789", {}, "status", None, 0.3)
            raise AssertionError("expected TimeoutError on blocked DNS")
        except Exception as e:
            elapsed = time.monotonic() - t0
            assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
            assert elapsed < 1.0, "blocked DNS exceeded deadline: %.2fs" % elapsed
    finally:
        block.set()
        socket.getaddrinfo = orig_getaddrinfo


def test_shared_deadline_across_multi_rpc():
    class SlowListHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            method = req.get("method")
            if method == "status":
                time.sleep(0.25)
                body = json.dumps({"result": BUSY_STATUS}).encode()
            else:
                time.sleep(1.5)
                body = json.dumps({"result": []}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowListHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = {"url": "http://127.0.0.1:%d" % port, "public_url": "", "user": "", "password": ""}
        nzbget._LAST_ENDPOINT = None
        t0 = time.monotonic()
        dl = t0 + 0.55
        st = nzbget.rpc(cfg, "status", deadline=dl)
        assert isinstance(st, dict)
        try:
            nzbget.rpc(cfg, "listgroups", deadline=dl)
            raise AssertionError("expected TimeoutError on second RPC sharing deadline")
        except Exception as e:
            elapsed = time.monotonic() - t0
            assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
            assert elapsed < 1.0, "shared deadline exceeded: %.2fs" % elapsed
    finally:
        srv.shutdown()
        srv.server_close()


def test_proxy_rejection():
    req = nzbget.urllib.request.Request("http://127.0.0.1:6789/jsonrpc", data=b"{}")
    req.set_proxy("127.0.0.1:8080", "http")
    try:
        nzbget._LoopbackHTTPHandler().http_open(req)
        raise AssertionError("expected EndpointRefused for http proxy")
    except nzbget.EndpointRefused:
        pass

    req_s = nzbget.urllib.request.Request("https://127.0.0.1:6791/jsonrpc", data=b"{}")
    req_s.set_proxy("127.0.0.1:8080", "https")
    try:
        nzbget._DeadlineHTTPSHandler().https_open(req_s)
        raise AssertionError("expected EndpointRefused for https proxy")
    except nzbget.EndpointRefused:
        pass


def test_unwritable_state_dir_non_recursive_failover():
    calls = {"lan": 0, "pub": 0}

    class LanHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            calls["lan"] += 1
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            res = BUSY_STATUS if req.get("method") == "status" else []
            body = json.dumps({"result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class PubHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            calls["pub"] += 1
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            res = BUSY_STATUS if req.get("method") == "status" else []
            body = json.dumps({"result": res}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory() as work:
        cert, key = _make_cert(work)
        lan_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LanHandler)
        lan_port = lan_srv.server_address[1]
        threading.Thread(target=lan_srv.serve_forever, daemon=True).start()

        pub_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PubHandler)
        pub_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        pub_ctx.load_cert_chain(cert, key)
        pub_srv.socket = pub_ctx.wrap_socket(pub_srv.socket, server_side=True)
        pub_port = pub_srv.server_address[1]
        threading.Thread(target=pub_srv.serve_forever, daemon=True).start()

        state_root = os.path.join(work, "state")
        state_dir = os.path.join(state_root, "omarchy-nzbget")
        os.makedirs(state_dir, mode=0o700)
        ep_file = os.path.join(state_dir, "endpoint.json")
        # Plant a fresh sticky-public pointing to a dead public port, then make dir unwritable.
        with open(ep_file, "w") as f:
            json.dump({"which": "public", "since": time.time()}, f)
        os.chmod(state_dir, 0o500)
        try:
            cfg_path = os.path.join(work, "config.json")
            # Case 1: sticky public dead, LAN alive, state dir read-only -> single-pass failover to LAN!
            with open(cfg_path, "w") as f:
                json.dump({
                    "url": "http://127.0.0.1:%d" % lan_port,
                    "public_url": "https://127.0.0.1:1",
                    "user": "u",
                    "password": "p",
                }, f)
            env = dict(os.environ, OMARCHY_NZBGET_CONFIG=cfg_path, XDG_STATE_HOME=state_root, SSL_CERT_FILE=cert)
            proc = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
            assert proc.returncode == 0, proc.stderr or proc.stdout
            data = json.loads(proc.stdout)
            assert data["ok"] is True
            assert data["endpoint"] == "lan", "expected in-process endpoint 'lan', got %r" % (data.get("endpoint"),)
            assert calls["lan"] == 2, "expected status + listgroups on lan, got %d" % calls["lan"]

            # Case 2: both dead + fresh sticky public + read-only state dir -> terminates cleanly (no RecursionError).
            with open(cfg_path, "w") as f:
                json.dump({
                    "url": "http://127.0.0.1:1",
                    "public_url": "https://127.0.0.1:2",
                    "user": "u",
                    "password": "p",
                }, f)
            proc2 = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
            assert proc2.returncode != 0
            data2 = json.loads(proc2.stdout)
            assert data2["ok"] is False
            assert data2["error"] == "unreachable"

            # Case 3: LAN dead, HTTPS public alive, read-only empty state dir -> reports public and reuses it.
            os.chmod(state_dir, 0o700)
            os.unlink(ep_file)
            os.chmod(state_dir, 0o500)
            calls["pub"] = 0
            with open(cfg_path, "w") as f:
                json.dump({
                    "url": "http://127.0.0.1:1",
                    "public_url": "https://127.0.0.1:%d" % pub_port,
                    "user": "u",
                    "password": "p",
                }, f)
            proc3 = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
            assert proc3.returncode == 0, proc3.stderr or proc3.stdout
            data3 = json.loads(proc3.stdout)
            assert data3["ok"] is True
            assert data3["endpoint"] == "public", "expected 'public', got %r" % (data3.get("endpoint"),)
            assert calls["pub"] == 2
        finally:
            os.chmod(state_dir, 0o700)
            lan_srv.shutdown()
            lan_srv.server_close()
            pub_srv.shutdown()
            pub_srv.server_close()


def test_jsonrpc_errors_and_control_results():
    mode = {"kind": "ok"}
    pub_hits = {"n": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            method = req.get("method")
            k = mode["kind"]
            if k == "rpc_error":
                obj = {"version": "1.1", "error": {"name": "JSONRPCError", "code": 2, "message": "Invalid procedure"}}
            elif k == "rpc_auth_error":
                obj = {"version": "1.1", "error": {"name": "JSONRPCError", "code": 401, "message": "Access denied"}}
            elif k == "missing_result":
                obj = {"version": "1.1"}
            elif k == "result_false":
                obj = {"version": "1.1", "result": False}
            elif k == "result_null":
                obj = {"version": "1.1", "result": None}
            elif k == "result_int":
                obj = {"version": "1.1", "result": 1}
            elif k == "listgroups_null":
                obj = {"result": BUSY_STATUS} if method == "status" else {"result": None}
            else:
                obj = {"result": True}
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class PubSpy(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            pub_hits["n"] += 1
            body = json.dumps({"result": IDLE_STATUS}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory() as work:
        cert, key = _make_cert(work)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        pub_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PubSpy)
        pub_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        pub_ctx.load_cert_chain(cert, key)
        pub_srv.socket = pub_ctx.wrap_socket(pub_srv.socket, server_side=True)
        pub_port = pub_srv.server_address[1]
        threading.Thread(target=pub_srv.serve_forever, daemon=True).start()

        try:
            cfg_path = os.path.join(work, "config.json")
            with open(cfg_path, "w") as f:
                json.dump({
                    "url": "http://127.0.0.1:%d" % port,
                    "public_url": "https://127.0.0.1:%d" % pub_port,
                    "user": "u",
                    "password": "p",
                }, f)
            env = dict(
                os.environ,
                OMARCHY_NZBGET_CONFIG=cfg_path,
                XDG_STATE_HOME=os.path.join(work, "state"),
                SSL_CERT_FILE=cert,
            )

            def run_backend(*args):
                p = subprocess.run([os.path.join(PLUGIN, "backend.sh"), *args], env=env, capture_output=True, text=True, timeout=10)
                return p.returncode, json.loads(p.stdout)

            # JSON-RPC error must be surfaced and must NEVER fail over to public_url.
            mode["kind"] = "rpc_error"
            rc, d = run_backend()
            assert rc != 0 and d["ok"] is False and d["error"] == "Invalid procedure", d
            rc, d = run_backend("pause")
            assert rc != 0 and d["ok"] is False and d["error"] == "Invalid procedure", d
            assert pub_hits["n"] == 0, "JSON-RPC error triggered failover to public_url!"

            # JSON-RPC 401 error maps to auth failed and never fails over.
            mode["kind"] = "rpc_auth_error"
            rc, d = run_backend()
            assert rc != 0 and d["ok"] is False and d["error"] == "auth failed", d
            rc, d = run_backend("pause")
            assert rc != 0 and d["ok"] is False and d["error"] == "auth failed", d
            assert pub_hits["n"] == 0

            # Missing "result" key is invalid response.
            mode["kind"] = "missing_result"
            rc, d = run_backend()
            assert rc != 0 and d["ok"] is False and d["error"] == "invalid response", d
            rc, d = run_backend("pause")
            assert rc != 0 and d["ok"] is False and d["error"] == "invalid response", d

            # control.py rejects result: false as command rejected, and non-bool as invalid response.
            mode["kind"] = "result_false"
            rc, d = run_backend("pause")
            assert rc != 0 and d["ok"] is False and d["error"] == "command rejected", d

            mode["kind"] = "result_null"
            rc, d = run_backend("resume")
            assert rc != 0 and d["ok"] is False and d["error"] == "invalid response", d

            mode["kind"] = "result_int"
            rc, d = run_backend("limit", "1024")
            assert rc != 0 and d["ok"] is False and d["error"] == "invalid response", d

            # poll.py rejects listgroups result: null instead of treating as empty queue.
            mode["kind"] = "listgroups_null"
            rc, d = run_backend()
            assert rc != 0 and d["ok"] is False and d["error"] == "invalid response", d

            # Positive control: result: true succeeds.
            mode["kind"] = "ok"
            rc, d = run_backend("limit", "5120")
            assert rc == 0 and d["ok"] is True and d["kbps"] == 5120, d
            rc, d = run_backend("limit", "0")
            assert rc == 0 and d["ok"] is True and d["kbps"] == 0, d
        finally:
            srv.shutdown()
            srv.server_close()
            pub_srv.shutdown()
            pub_srv.server_close()


def test_malformed_cli_args():
    with tempfile.TemporaryDirectory() as work:
        cfg_path = os.path.join(work, "config.json")
        with open(cfg_path, "w") as f:
            json.dump({"url": "http://127.0.0.1:1", "user": "u", "password": "p"}, f)
        env = dict(os.environ, OMARCHY_NZBGET_CONFIG=cfg_path, XDG_STATE_HOME=os.path.join(work, "state"))

        def run_backend(*args):
            p = subprocess.run([os.path.join(PLUGIN, "backend.sh"), *args], env=env, capture_output=True, text=True, timeout=10)
            return p.returncode, json.loads(p.stdout)

        for bad_limit in ("--5", "²", "١٢٣", "99999999999999999999", "+10", "1.5", "abc", ""):
            rc, d = run_backend("limit", bad_limit)
            assert rc != 0 and d["ok"] is False, (bad_limit, rc, d)
            assert "whole number" in d["error"], (bad_limit, d)

        rc, d = run_backend("limit", "-1")
        assert rc != 0 and d["ok"] is False and d["error"] == "limit cannot be negative", d

        rc, d = run_backend("limit", "1000000001")
        assert rc != 0 and d["ok"] is False and d["error"] == "limit too large", d

        for bad_cmd in (("pause", "extra"), ("resume", "extra"), ("poll", "extra"), ("limit",), ("limit", "1", "2"), ("",)):
            rc, d = run_backend(*bad_cmd)
            assert rc != 0 and d["ok"] is False, (bad_cmd, rc, d)

        # Direct control.py invocation also enforces exact arg count for pause/resume.
        p = subprocess.run(
            ["python3", "-B", os.path.join(PLUGIN, "control.py"), "pause", "extra"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert p.returncode != 0
        assert json.loads(p.stdout)["ok"] is False


def test_corrupt_and_future_state_files():
    with tempfile.TemporaryDirectory() as work:
        old_dir = nzbget.STATE_DIR
        old_ep = nzbget.ENDPOINT_FILE
        state_dir = os.path.join(work, "state", "omarchy-nzbget")
        nzbget.STATE_DIR = state_dir
        nzbget.ENDPOINT_FILE = os.path.join(state_dir, "endpoint.json")
        try:
            # Reading missing state must NOT create STATE_DIR.
            assert nzbget._load_json(nzbget.ENDPOINT_FILE, {"fallback": 1}) == {"fallback": 1}
            assert not os.path.exists(state_dir), "_load_json created STATE_DIR!"

            os.makedirs(state_dir, mode=0o700)

            # Future timestamp must not be treated as sticky public.
            assert nzbget._is_sticky_public({"which": "public", "since": time.time() + 3600}) is False
            # Non-finite / wrong-type since values must be rejected.
            assert nzbget._is_sticky_public({"which": "public", "since": float("nan")}) is False
            assert nzbget._is_sticky_public({"which": "public", "since": float("inf")}) is False
            assert nzbget._is_sticky_public({"which": "public", "since": True}) is False
            assert nzbget._is_sticky_public({"which": "public", "since": "9999999999"}) is False
            assert nzbget._is_sticky_public({"which": "public", "since": time.time() - 10}) is True

            # Non-dict JSON returns default.
            with open(nzbget.ENDPOINT_FILE, "w") as f:
                f.write("[1, 2, 3]")
            assert nzbget._load_json(nzbget.ENDPOINT_FILE, {"d": 1}) == {"d": 1}

            # Oversized state file (> 4096 bytes) returns default.
            with open(nzbget.ENDPOINT_FILE, "w") as f:
                json.dump({"which": "public", "pad": "x" * 5000}, f)
            assert nzbget._load_json(nzbget.ENDPOINT_FILE, {"d": 2}) == {"d": 2}

            # FIFO at endpoint.json does not block and returns default.
            os.unlink(nzbget.ENDPOINT_FILE)
            os.mkfifo(nzbget.ENDPOINT_FILE)
            assert nzbget._load_json(nzbget.ENDPOINT_FILE, {"d": 3}) == {"d": 3}
        finally:
            nzbget.STATE_DIR = old_dir
            nzbget.ENDPOINT_FILE = old_ep


def test_null_credentials_config_and_url_validation():
    seen = {}

    class AuthCheckHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen["auth"] = self.headers.get("Authorization")
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            body = json.dumps({"result": IDLE_STATUS}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AuthCheckHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory() as work:
            cfg_path = os.path.join(work, "config.json")
            # null user and password + whitespace around url -> works with NO Authorization header.
            with open(cfg_path, "w") as f:
                json.dump({
                    "url": "  http://127.0.0.1:%d  " % port,
                    "public_url": None,
                    "user": None,
                    "password": None,
                }, f)
            env = dict(os.environ, OMARCHY_NZBGET_CONFIG=cfg_path, XDG_STATE_HOME=os.path.join(work, "state"))
            proc = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
            assert proc.returncode == 0, proc.stderr or proc.stdout
            assert json.loads(proc.stdout)["ok"] is True
            assert seen["auth"] is None, "null credentials sent Authorization header: %r" % (seen["auth"],)

            # Bad configs: non-dict, wrong types, oversized > 64 KiB, FIFO, directory.
            for bad_cfg in ("[]", '{"url": 123}', '{"url": "http://127.0.0.1:1", "user": 42}', '{"url": "http://127.0.0.1:1", "password": []}'):
                with open(cfg_path, "w") as f:
                    f.write(bad_cfg)
                p = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
                assert p.returncode != 0 and json.loads(p.stdout)["error"] == "bad config", (bad_cfg, p.stdout)

            with open(cfg_path, "w") as f:
                f.write('{"url":"http://127.0.0.1:1","pad":"' + ("x" * (nzbget.MAX_CONFIG_BYTES + 100)) + '"}')
            p = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
            assert p.returncode != 0 and json.loads(p.stdout)["error"] == "bad config", p.stdout

            # FIFO config rejected without hanging.
            fifo_cfg = os.path.join(work, "fifo.json")
            os.mkfifo(fifo_cfg)
            env_fifo = dict(env, OMARCHY_NZBGET_CONFIG=fifo_cfg)
            p = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env_fifo, capture_output=True, text=True, timeout=5)
            assert p.returncode != 0 and json.loads(p.stdout)["error"] == "bad config", p.stdout

            # Direct _validate_url checks.
            for bad_url in (
                "https://user:pass@127.0.0.1:6791",
                "https://127.0.0.1:6791?foo=bar",
                "https://127.0.0.1:6791#frag",
                "https://127.0.0.1:6791?",
                "https://127.0.0.1:6791#",
                "https://127.0.0.1:99999",
                "https://127.0.0.1:0",
                "https://127.0.0.1:abc",
                "https://127.0.0.1:6791\r\nX-Inject: 1",
                "https://127.0.0.1:6791/bad path",
            ):
                try:
                    nzbget._validate_url("lan", bad_url)
                    raise AssertionError("expected EndpointRefused for %r" % bad_url)
                except nzbget.EndpointRefused:
                    pass
    finally:
        srv.shutdown()
        srv.server_close()


def test_sigterm_emits_timed_out_json():
    def hold_open(conn, stop):
        try:
            stop.wait(5.0)
        finally:
            conn.close()

    port, close = _start_raw_tcp_server(hold_open)
    try:
        with tempfile.TemporaryDirectory() as work:
            cfg_path = os.path.join(work, "config.json")
            with open(cfg_path, "w") as f:
                json.dump({"url": "http://127.0.0.1:%d" % port, "user": "u", "password": "p"}, f)
            env = dict(os.environ, OMARCHY_NZBGET_CONFIG=cfg_path, XDG_STATE_HOME=os.path.join(work, "state"))

            for script, args in (("poll.py", []), ("control.py", ["pause"])):
                proc = subprocess.Popen(
                    ["python3", "-B", os.path.join(PLUGIN, script), *args],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                time.sleep(0.25)
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=5)
                assert proc.returncode != 0, (script, proc.returncode, err)
                lines = [ln for ln in out.splitlines() if ln.strip()]
                assert len(lines) == 1, (script, out)
                data = json.loads(lines[0])
                assert data["ok"] is False and data["error"] == "timed out", (script, data)
    finally:
        close()


def test_write_failover_safety():
    lan_mode = {"kind": "drop"}
    lan_methods = []
    pub_mode = {"kind": "ok"}
    pub_methods = []
    rogue_hits = {"n": 0}

    def read_http_post_method(conn):
        conn.settimeout(1.0)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
        if b"\r\n\r\n" not in buf:
            return None
        head, rest = buf.split(b"\r\n\r\n", 1)
        cl = 0
        for line in head.decode("latin1").split("\r\n")[1:]:
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
        while len(rest) < cl:
            chunk = conn.recv(4096)
            if not chunk:
                break
            rest += chunk
        try:
            return json.loads(rest[:cl] or b"{}").get("method")
        except Exception:
            return None

    def lan_raw_handler(conn, stop):
        try:
            method = read_http_post_method(conn)
            if method is not None:
                lan_methods.append(method)
            k = lan_mode["kind"]
            if k == "drop":
                pass  # executed, then disconnect before any HTTP response
            elif k == "http502":
                conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            elif k == "http302":
                conn.sendall(
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/jsonrpc\r\nContent-Length: 0\r\n\r\n"
                )
            elif k == "chunked_eof":
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"res"
                )
            elif k == "stall":
                stop.wait(4.0)
            else:
                res = IDLE_STATUS if method == "status" else True
                body = json.dumps({"result": res}).encode()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + body
                )
        except OSError:
            pass
        finally:
            conn.close()

    with tempfile.TemporaryDirectory() as work:
        cert, key = _make_cert(work)
        rogue_dir = os.path.join(work, "rogue")
        os.makedirs(rogue_dir)
        rogue_cert, rogue_key = _make_cert(rogue_dir)

        pub_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        pub_ctx.load_cert_chain(cert, key)

        def pub_tls_handler(conn, stop):
            sc = None
            try:
                sc = pub_ctx.wrap_socket(conn, server_side=True)
                method = read_http_post_method(sc)
                if method is not None:
                    pub_methods.append(method)
                k = pub_mode["kind"]
                if k == "drop":
                    pass
                elif k == "http502":
                    sc.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                else:
                    res = IDLE_STATUS if method == "status" else True
                    body = json.dumps({"result": res}).encode()
                    sc.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(body)).encode()
                        + b"\r\n\r\n"
                        + body
                    )
            except OSError:
                pass
            finally:
                if sc is not None:
                    sc.close()
                else:
                    conn.close()

        rogue_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        rogue_ctx.load_cert_chain(rogue_cert, rogue_key)

        def rogue_tls_handler(conn, stop):
            sc = None
            try:
                sc = rogue_ctx.wrap_socket(conn, server_side=True)
                if read_http_post_method(sc) is not None:
                    rogue_hits["n"] += 1
            except OSError:
                pass
            finally:
                if sc is not None:
                    sc.close()
                else:
                    conn.close()

        lan_port, close_lan = _start_raw_tcp_server(lan_raw_handler)
        pub_port, close_pub = _start_raw_tcp_server(pub_tls_handler)
        rogue_port, close_rogue = _start_raw_tcp_server(rogue_tls_handler)

        try:
            cfg_path = os.path.join(work, "config.json")
            state_root = os.path.join(work, "state")
            ep_file = os.path.join(state_root, "omarchy-nzbget", "endpoint.json")

            def write_cfg(url, public_url):
                with open(cfg_path, "w") as f:
                    json.dump({
                        "url": url,
                        "public_url": public_url,
                        "user": "u",
                        "password": "p",
                    }, f)

            env = dict(
                os.environ,
                OMARCHY_NZBGET_CONFIG=cfg_path,
                XDG_STATE_HOME=state_root,
                SSL_CERT_FILE=cert,
            )

            def run_backend(*args):
                p = subprocess.run(
                    [os.path.join(PLUGIN, "backend.sh"), *args],
                    env=env, capture_output=True, text=True, timeout=10,
                )
                return p.returncode, json.loads(p.stdout)

            write_cfg("http://127.0.0.1:%d" % lan_port, "https://127.0.0.1:%d" % pub_port)

            # 1. Post-send disconnect on LAN must NEVER resend pause/resume/limit to public_url.
            lan_mode["kind"] = "drop"
            for cli_args, expected_method in (
                (("pause",), "pausedownload"),
                (("resume",), "resumedownload"),
                (("limit", "5120"), "rate"),
            ):
                lan_methods.clear()
                pub_methods.clear()
                rc, d = run_backend(*cli_args)
                assert rc != 0 and d["ok"] is False and d["error"] == "response failed", (cli_args, d)
                assert lan_methods == [expected_method], (cli_args, lan_methods)
                assert pub_methods == [], "post-send drop resent %s to public_url: %r" % (cli_args, pub_methods)

            # 2. Post-send HTTP 502 / 302 on LAN must NEVER resend write to public_url.
            for mode_name, expected_err in (("http502", "http 502"), ("http302", "http 302")):
                lan_mode["kind"] = mode_name
                for cli_args, expected_method in (
                    (("pause",), "pausedownload"),
                    (("resume",), "resumedownload"),
                    (("limit", "1024"), "rate"),
                ):
                    lan_methods.clear()
                    pub_methods.clear()
                    rc, d = run_backend(*cli_args)
                    assert rc != 0 and d["ok"] is False and d["error"] == expected_err, (mode_name, cli_args, d)
                    assert lan_methods == [expected_method], (mode_name, lan_methods)
                    assert pub_methods == [], "post-send %s resent %s to public_url!" % (mode_name, cli_args)

            # 3. Post-send truncated chunked response (IncompleteRead) must NEVER resend write.
            lan_mode["kind"] = "chunked_eof"
            lan_methods.clear()
            pub_methods.clear()
            rc, d = run_backend("pause")
            assert rc != 0 and d["ok"] is False and d["error"] == "response failed", d
            assert lan_methods == ["pausedownload"], lan_methods
            assert pub_methods == [], "post-send chunked EOF resent pause to public_url!"

            # 4. Post-send timeout on LAN must NEVER resend write (both default rpc() and control.py).
            lan_mode["kind"] = "stall"
            lan_methods.clear()
            pub_methods.clear()
            old_ca = os.environ.get("SSL_CERT_FILE")
            old_dir = nzbget.STATE_DIR
            old_ep = nzbget.ENDPOINT_FILE
            os.environ["SSL_CERT_FILE"] = cert
            nzbget.STATE_DIR = os.path.join(state_root, "omarchy-nzbget")
            nzbget.ENDPOINT_FILE = ep_file
            nzbget._LAST_ENDPOINT = None
            try:
                cfg_obj = {
                    "url": "http://127.0.0.1:%d" % lan_port,
                    "public_url": "https://127.0.0.1:%d" % pub_port,
                    "user": "u",
                    "password": "p",
                }
                try:
                    # Default idempotent=False must fail closed after send.
                    nzbget.rpc(cfg_obj, "pausedownload", timeout=0.3)
                    raise AssertionError("expected timeout on stalled LAN write")
                except Exception as e:
                    assert nzbget.is_timeout_error(e), "expected timeout error, got %r" % (e,)
                assert lan_methods == ["pausedownload"], lan_methods
                assert pub_methods == [], "post-send timeout resent pausedownload to public_url!"
            finally:
                nzbget.STATE_DIR = old_dir
                nzbget.ENDPOINT_FILE = old_ep
                nzbget._LAST_ENDPOINT = None
                if old_ca is None:
                    os.environ.pop("SSL_CERT_FILE", None)
                else:
                    os.environ["SSL_CERT_FILE"] = old_ca

            lan_methods.clear()
            pub_methods.clear()
            rc, d = run_backend("limit", "2048")
            assert rc != 0 and d["ok"] is False and d["error"] == "timed out", d
            assert lan_methods == ["rate"], lan_methods
            assert pub_methods == [], "control.py post-send timeout resent limit to public_url!"

            # 5. Reverse direction: sticky public_url fails post-send over TLS -> never resends to LAN
            #    and does not clear sticky endpoint state.
            lan_mode["kind"] = "ok"
            os.makedirs(state_root, mode=0o700, exist_ok=True)
            os.chmod(state_root, 0o700)
            os.makedirs(os.path.dirname(ep_file), mode=0o700, exist_ok=True)
            os.chmod(os.path.dirname(ep_file), 0o700)
            with open(ep_file, "w") as f:
                json.dump({"which": "public", "since": time.time()}, f)
            for pmode, expected_err in (("drop", "response failed"), ("http502", "http 502")):
                pub_mode["kind"] = pmode
                lan_methods.clear()
                pub_methods.clear()
                rc, d = run_backend("resume")
                assert rc != 0 and d["ok"] is False and d["error"] == expected_err, (pmode, d)
                assert pub_methods == ["resumedownload"], (pmode, pub_methods)
                assert lan_methods == [], "sticky public post-send %s resent resume to LAN!" % pmode
                with open(ep_file) as f:
                    assert json.load(f).get("which") == "public"

            # 6. Pre-send failures STILL fail over cleanly for control.py (0 bytes sent to first server).
            pub_mode["kind"] = "ok"
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            write_cfg("http://127.0.0.1:1", "https://127.0.0.1:%d" % pub_port)
            for cli_args, expected_method in (
                (("pause",), "pausedownload"),
                (("resume",), "resumedownload"),
                (("limit", "5120"), "rate"),
            ):
                if os.path.exists(ep_file):
                    os.unlink(ep_file)
                pub_methods.clear()
                rc, d = run_backend(*cli_args)
                assert rc == 0 and d["ok"] is True, (cli_args, d)
                assert pub_methods == [expected_method], (cli_args, pub_methods)

            # Untrusted TLS cert on LAN fails during TLS handshake before send -> fails over safely.
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            rogue_hits["n"] = 0
            pub_methods.clear()
            write_cfg("https://127.0.0.1:%d" % rogue_port, "https://127.0.0.1:%d" % pub_port)
            rc, d = run_backend("pause")
            assert rc == 0 and d["ok"] is True, d
            assert rogue_hits["n"] == 0, "untrusted TLS server received HTTP request!"
            assert pub_methods == ["pausedownload"], pub_methods

            # 7. Read-only poll.py STILL fails over on post-send drop / HTTP 502.
            write_cfg("http://127.0.0.1:%d" % lan_port, "https://127.0.0.1:%d" % pub_port)
            for lmode in ("drop", "http502"):
                if os.path.exists(ep_file):
                    os.unlink(ep_file)
                lan_mode["kind"] = lmode
                lan_methods.clear()
                pub_methods.clear()
                rc, d = run_backend()
                assert rc == 0 and d["ok"] is True and d["endpoint"] == "public", (lmode, d)
                assert lan_methods == ["status"], (lmode, lan_methods)
                assert pub_methods == ["status"], (lmode, pub_methods)
        finally:
            close_lan()
            close_pub()
            close_rogue()


def test_poll_consistent_single_endpoint():
    """status and listgroups must always come from the same endpoint and match its label."""
    lan_status = dict(IDLE_STATUS, DownloadRate=10 * 1024 * 1024, RemainingSizeMB=50, FreeDiskSpaceMB=1111)
    lan_groups = [{"NZBID": 1, "NZBName": "LanArchive.001", "FileSizeMB": 100, "RemainingSizeMB": 50, "Status": "DOWNLOADING"}]
    pub_status_busy = dict(IDLE_STATUS, DownloadRate=2 * 1024 * 1024, RemainingSizeMB=80, FreeDiskSpaceMB=2222)
    pub_groups_busy = [{"NZBID": 2, "NZBName": "PublicArchive.002", "FileSizeMB": 200, "RemainingSizeMB": 80, "Status": "DOWNLOADING"}]
    pub_status_idle = dict(IDLE_STATUS, DownloadRate=0, RemainingSizeMB=0, FreeDiskSpaceMB=3333)

    lan_mode = {"list": "drop"}
    pub_mode = {"status": "busy", "list": "ok"}
    lan_calls = []
    pub_calls = []

    def send_json(conn, obj):
        body = json.dumps(obj).encode()
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )

    def read_method(conn):
        conn.settimeout(1.0)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        cl = 0
        for line in head.decode("latin1").split("\r\n")[1:]:
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
        while len(rest) < cl:
            chunk = conn.recv(4096)
            if not chunk:
                break
            rest += chunk
        return json.loads(rest[:cl] or b"{}").get("method")

    def lan_handler(conn, _stop):
        try:
            method = read_method(conn)
            if method is not None:
                lan_calls.append(method)
            if method == "status":
                send_json(conn, {"result": lan_status})
            elif method == "listgroups":
                m = lan_mode["list"]
                if m == "ok":
                    send_json(conn, {"result": lan_groups})
                elif m == "http502":
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                elif m == "null":
                    send_json(conn, {"result": None})
                # "drop": close without reply
        except OSError:
            pass
        finally:
            conn.close()

    with tempfile.TemporaryDirectory() as work:
        cert, key = _make_cert(work)
        pub_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        pub_ctx.load_cert_chain(cert, key)

        def pub_handler(conn, _stop):
            sc = None
            try:
                sc = pub_ctx.wrap_socket(conn, server_side=True)
                method = read_method(sc)
                if method is not None:
                    pub_calls.append(method)
                if method == "status":
                    st = pub_status_busy if pub_mode["status"] == "busy" else pub_status_idle
                    send_json(sc, {"result": st})
                elif method == "listgroups":
                    m = pub_mode["list"]
                    if m == "ok":
                        send_json(sc, {"result": pub_groups_busy})
                    elif m == "http502":
                        sc.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    # "drop": close without reply
            except OSError:
                pass
            finally:
                if sc is not None:
                    sc.close()
                else:
                    conn.close()

        lan_port, close_lan = _start_raw_tcp_server(lan_handler)
        pub_port, close_pub = _start_raw_tcp_server(pub_handler)
        try:
            cfg_path = os.path.join(work, "config.json")
            state_root = os.path.join(work, "state")
            ep_file = os.path.join(state_root, "omarchy-nzbget", "endpoint.json")
            lan_url = "http://127.0.0.1:%d" % lan_port
            pub_url = "https://127.0.0.1:%d" % pub_port

            def write_cfg(url, public_url):
                with open(cfg_path, "w") as f:
                    json.dump({"url": url, "public_url": public_url, "user": "u", "password": "p"}, f)

            env = dict(os.environ, OMARCHY_NZBGET_CONFIG=cfg_path, XDG_STATE_HOME=state_root, SSL_CERT_FILE=cert)

            def run_poll():
                p = subprocess.run([os.path.join(PLUGIN, "backend.sh")], env=env, capture_output=True, text=True, timeout=10)
                return p.returncode, json.loads(p.stdout)

            write_cfg(lan_url, pub_url)

            # 1. LAN answers status (1111 MB free) then fails listgroups (drop / 502):
            #    LAN status MUST be discarded; both status and listgroups come from public (2222 MB free).
            for lmode in ("drop", "http502"):
                if os.path.exists(ep_file):
                    os.unlink(ep_file)
                lan_mode["list"] = lmode
                pub_mode["status"] = "busy"
                pub_mode["list"] = "ok"
                lan_calls.clear()
                pub_calls.clear()
                rc, d = run_poll()
                assert rc == 0 and d["ok"] is True, (lmode, d)
                assert d["endpoint"] == "public", d
                assert d["endpoint_id"] == nzbget.endpoint_id("public", pub_url), d
                assert d["free_disk_mb"] == 2222, "mixed LAN status with public queue: %r" % (d,)
                assert d["rate_bps"] == 2 * 1024 * 1024, d
                assert [it["name"] for it in d["items"]] == ["PublicArchive.002"], d
                assert lan_calls == ["status", "listgroups"], lan_calls
                assert pub_calls == ["status", "listgroups"], pub_calls

            # 2. LAN answers busy status then drops listgroups, while public is idle:
            #    must return public's idle status (3333 MB free, 0 items) and never call public listgroups.
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            lan_mode["list"] = "drop"
            pub_mode["status"] = "idle"
            lan_calls.clear()
            pub_calls.clear()
            rc, d = run_poll()
            assert rc == 0 and d["ok"] is True, d
            assert d["endpoint"] == "public", d
            assert d["free_disk_mb"] == 3333, d
            assert d["items"] == [] and d["count"] == 0, d
            assert pub_calls == ["status"], pub_calls

            # 3. Reverse direction: sticky public answers busy status then drops listgroups, LAN alive:
            #    public status MUST be discarded; both status and listgroups come from LAN (1111 MB free).
            os.makedirs(os.path.dirname(ep_file), mode=0o700, exist_ok=True)
            with open(ep_file, "w") as f:
                json.dump({"which": "public", "since": time.time()}, f)
            pub_mode["status"] = "busy"
            pub_mode["list"] = "drop"
            lan_mode["list"] = "ok"
            lan_calls.clear()
            pub_calls.clear()
            rc, d = run_poll()
            assert rc == 0 and d["ok"] is True, d
            assert d["endpoint"] == "lan", d
            assert d["endpoint_id"] == nzbget.endpoint_id("lan", lan_url), d
            assert d["free_disk_mb"] == 1111, "mixed public status with LAN queue: %r" % (d,)
            assert [it["name"] for it in d["items"]] == ["LanArchive.001"], d
            assert pub_calls == ["status", "listgroups"], pub_calls
            assert lan_calls == ["status", "listgroups"], lan_calls

            # 4. LAN answers busy status, returns invalid listgroups (null) -> fails closed, never falls back.
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            lan_mode["list"] = "null"
            pub_mode["status"] = "busy"
            pub_mode["list"] = "ok"
            lan_calls.clear()
            pub_calls.clear()
            rc, d = run_poll()
            assert rc != 0 and d["ok"] is False and d["error"] == "invalid response", d
            assert pub_calls == [], "invalid listgroups triggered failover to public: %r" % (pub_calls,)

            # 5. LAN answers busy status then drops listgroups, and public is dead -> fails cleanly
            #    without persisting "lan" in endpoint.json.
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            lan_mode["list"] = "drop"
            write_cfg(lan_url, "https://127.0.0.1:1")
            rc, d = run_poll()
            assert rc != 0 and d["ok"] is False and d["error"] == "unreachable", d
            assert not os.path.exists(ep_file), "failed multi-RPC poll wrote endpoint.json!"
        finally:
            close_lan()
            close_pub()


def test_pinned_control_endpoint():
    """Pinned control commands target only the displayed endpoint and never re-select or fail over."""
    lan_cmds = []
    pub_cmds = []
    alt_cmds = []
    lan_mode = {"kind": "ok"}
    pub_mode = {"kind": "ok"}

    def read_req(conn):
        conn.settimeout(1.0)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        cl = 0
        for line in head.decode("latin1").split("\r\n")[1:]:
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
        while len(rest) < cl:
            chunk = conn.recv(4096)
            if not chunk:
                break
            rest += chunk
        return json.loads(rest[:cl] or b"{}")

    def reply_for(conn, method, mode_kind):
        if mode_kind == "drop":
            return
        if mode_kind == "http502":
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        res = IDLE_STATUS if method == "status" else True
        body = json.dumps({"result": res}).encode()
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )

    def make_plain_handler(log_list, mode_dict):
        def handler(conn, _stop):
            try:
                req = read_req(conn)
                if req is not None:
                    method = req.get("method")
                    log_list.append(method)
                    reply_for(conn, method, mode_dict["kind"])
            except OSError:
                pass
            finally:
                conn.close()
        return handler

    with tempfile.TemporaryDirectory() as work:
        cert, key = _make_cert(work)
        rogue_dir = os.path.join(work, "rogue")
        os.makedirs(rogue_dir)
        rogue_cert, rogue_key = _make_cert(rogue_dir)

        pub_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        pub_ctx.load_cert_chain(cert, key)
        rogue_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        rogue_ctx.load_cert_chain(rogue_cert, rogue_key)

        def pub_handler(conn, _stop):
            sc = None
            try:
                sc = pub_ctx.wrap_socket(conn, server_side=True)
                req = read_req(sc)
                if req is not None:
                    method = req.get("method")
                    pub_cmds.append(method)
                    reply_for(sc, method, pub_mode["kind"])
            except OSError:
                pass
            finally:
                if sc is not None:
                    sc.close()
                else:
                    conn.close()

        def rogue_handler(conn, _stop):
            sc = None
            try:
                sc = rogue_ctx.wrap_socket(conn, server_side=True)
                read_req(sc)
            except OSError:
                pass
            finally:
                if sc is not None:
                    sc.close()
                else:
                    conn.close()

        lan_port, close_lan = _start_raw_tcp_server(make_plain_handler(lan_cmds, lan_mode))
        alt_port, close_alt = _start_raw_tcp_server(make_plain_handler(alt_cmds, {"kind": "ok"}))
        pub_port, close_pub = _start_raw_tcp_server(pub_handler)
        rogue_port, close_rogue = _start_raw_tcp_server(rogue_handler)
        try:
            cfg_path = os.path.join(work, "config.json")
            state_root = os.path.join(work, "state")
            ep_file = os.path.join(state_root, "omarchy-nzbget", "endpoint.json")
            lan_url = "http://127.0.0.1:%d" % lan_port
            alt_url = "http://127.0.0.1:%d" % alt_port
            pub_url = "https://127.0.0.1:%d" % pub_port
            rogue_url = "https://127.0.0.1:%d" % rogue_port

            def write_cfg(url, public_url):
                with open(cfg_path, "w") as f:
                    json.dump({"url": url, "public_url": public_url, "user": "u", "password": "p"}, f)

            env = dict(os.environ, OMARCHY_NZBGET_CONFIG=cfg_path, XDG_STATE_HOME=state_root, SSL_CERT_FILE=cert)

            def run_backend(*args):
                p = subprocess.run([os.path.join(PLUGIN, "backend.sh"), *args], env=env, capture_output=True, text=True, timeout=10)
                return p.returncode, json.loads(p.stdout)

            # 1. User polls LAN -> gets endpoint="lan" and endpoint_id.
            write_cfg(lan_url, pub_url)
            rc, poll_lan = run_backend()
            assert rc == 0 and poll_lan["ok"] is True
            assert poll_lan["endpoint"] == "lan"
            lan_id = poll_lan["endpoint_id"]
            assert len(lan_id) == 16

            # Now LAN becomes unreachable (or untrusted TLS) while public_url is healthy.
            # Pinned actions MUST fail closed and NEVER fail over to public_url (not even pre-send!).
            for dead_lan_url in ("http://127.0.0.1:1", rogue_url):
                write_cfg(dead_lan_url, pub_url)
                dead_id = nzbget.endpoint_id("lan", dead_lan_url)
                for cli_args in (
                    ("pause", "--endpoint", "lan", "--endpoint-id", dead_id),
                    ("resume", "--endpoint", "lan", "--endpoint-id", dead_id),
                    ("limit", "5120", "--endpoint", "lan", "--endpoint-id", dead_id),
                    ("pause", "--endpoint", "lan"),
                ):
                    pub_cmds.clear()
                    rc, d = run_backend(*cli_args)
                    assert rc != 0 and d["ok"] is False and d["error"] == "unreachable", (dead_lan_url, cli_args, d)
                    assert pub_cmds == [], "pinned LAN action failed over to public_url: %r" % (pub_cmds,)

            # 2. User polls public (while LAN was dead) -> gets endpoint="public" and endpoint_id.
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            write_cfg("http://127.0.0.1:1", pub_url)
            rc, poll_pub = run_backend()
            assert rc == 0 and poll_pub["ok"] is True and poll_pub["endpoint"] == "public"
            pub_id = poll_pub["endpoint_id"]

            # Now sticky-public expires (delete endpoint.json) AND LAN comes back online.
            # Pinned action for "public" MUST still hit public_url and NEVER re-select LAN!
            if os.path.exists(ep_file):
                os.unlink(ep_file)
            write_cfg(lan_url, pub_url)
            for cli_args, expected_method in (
                (("pause", "--endpoint", "public", "--endpoint-id", pub_id), "pausedownload"),
                (("resume", "--endpoint", "public", "--endpoint-id", pub_id), "resumedownload"),
                (("limit", "1024", "--endpoint", "public", "--endpoint-id", pub_id), "rate"),
            ):
                lan_cmds.clear()
                pub_cmds.clear()
                rc, d = run_backend(*cli_args)
                assert rc == 0 and d["ok"] is True and d["endpoint"] == "public", (cli_args, d)
                assert pub_cmds == [expected_method], pub_cmds
                assert lan_cmds == [], "pinned public action hit LAN instead: %r" % (lan_cmds,)
                assert not os.path.exists(ep_file), "pinned control action should not mutate endpoint.json"

            # 3. Config URL swapped between poll and action -> endpoint_id mismatch fails closed!
            write_cfg(alt_url, pub_url)
            lan_cmds.clear()
            alt_cmds.clear()
            pub_cmds.clear()
            rc, d = run_backend("pause", "--endpoint", "lan", "--endpoint-id", lan_id)
            assert rc != 0 and d["ok"] is False and d["error"] == "endpoint changed", d
            assert lan_cmds == [] and alt_cmds == [] and pub_cmds == []

            # 4. Pinned endpoint missing from config -> fails closed without touching the other endpoint.
            write_cfg(lan_url, "")
            lan_cmds.clear()
            rc, d = run_backend("pause", "--endpoint", "public")
            assert rc != 0 and d["ok"] is False and d["error"] == "endpoint not configured", d
            assert lan_cmds == []

            # 5. Pinned post-send drop / HTTP 502 still reports accurate error and never fails over.
            write_cfg(lan_url, pub_url)
            for mode_kind, expected_err in (("drop", "response failed"), ("http502", "http 502")):
                lan_mode["kind"] = mode_kind
                lan_cmds.clear()
                pub_cmds.clear()
                rc, d = run_backend("pause", "--endpoint", "lan", "--endpoint-id", lan_id)
                assert rc != 0 and d["ok"] is False and d["error"] == expected_err, (mode_kind, d)
                assert lan_cmds == ["pausedownload"], lan_cmds
                assert pub_cmds == []

            # 6. Malformed --endpoint / --endpoint-id CLI options are strictly rejected.
            for bad_args in (
                ("pause", "--endpoint"),
                ("pause", "--endpoint", "other"),
                ("pause", "--endpoint", "lan", "--endpoint", "public"),
                ("pause", "--endpoint-id", lan_id),
                ("pause", "--endpoint", "lan", "--endpoint-id"),
                ("pause", "--endpoint", "lan", "--endpoint-id", "not-hex"),
                ("pause", "--endpoint", "lan", "--endpoint-id", lan_id, "--endpoint-id", lan_id),
                ("pause", "--endpoint", "lan", "extra"),
                ("limit", "1024", "--endpoint", "bogus"),
                ("limit", "--endpoint", "lan", "1024"),
            ):
                rc, d = run_backend(*bad_args)
                assert rc != 0 and d["ok"] is False, (bad_args, rc, d)
        finally:
            close_lan()
            close_alt()
            close_pub()
            close_rogue()


if __name__ == "__main__":
    test_slow_trickle_header_and_body_deadlines()
    test_tls_handshake_and_tls_body_deadlines()
    test_blocked_dns_deadline()
    test_shared_deadline_across_multi_rpc()
    test_proxy_rejection()
    test_unwritable_state_dir_non_recursive_failover()
    test_jsonrpc_errors_and_control_results()
    test_malformed_cli_args()
    test_corrupt_and_future_state_files()
    test_null_credentials_config_and_url_validation()
    test_sigterm_emits_timed_out_json()
    test_write_failover_safety()
    test_poll_consistent_single_endpoint()
    test_pinned_control_endpoint()
    print("hardening: all assertions passed")
