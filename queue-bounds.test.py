#!/usr/bin/env python3
"""Verify queue item and field caps in nzbget.py and poll.py.

    python3 -B queue-bounds.test.py
"""

import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading

PLUGIN = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PLUGIN)

import nzbget


def test_normal_queue_formatting():
    status = {
        "DownloadRate": 12 * 1024 * 1024,
        "RemainingSizeMB": 500,
        "PostJobCount": 0,
        "DownloadPaused": False,
        "ServerPaused": False,
        "DownloadLimit": 10240,
        "FreeDiskSpaceMB": 102400,
    }
    groups = [
        {
            "NZBID": 11,
            "NZBName": "Sample.Archive.001",
            "Category": "general",
            "FileSizeMB": 2100,
            "RemainingSizeMB": 500,
            "PausedSizeMB": 100,
            "Status": "DOWNLOADING",
        },
        {
            "NZBID": 12,
            "NZBName": "",
            "NZBNicename": "Sample.Archive.002",
            "Category": "other",
            "FileSizeMB": 1000,
            "RemainingSizeMB": 1000,
            "PausedSizeMB": 0,
            "Status": "LOADING_PARS",
        },
        {
            "NZBID": 13,
            "FileSizeMB": 500,
            "RemainingSizeMB": 500,
            "Status": "QUEUED",
        },
    ]
    out = nzbget.build(status, groups)
    assert out["ok"] is True
    assert out["count"] == 3
    assert out["truncated_count"] == 0
    assert len(out["items"]) == 3
    assert out["bar_text"] == "↓ 12 MB/s"
    assert out["items"][0]["name"] == "Sample.Archive.001"
    assert out["items"][0]["percent"] == 80
    assert out["items"][0]["active"] is True
    assert out["items"][0]["eta_text"] != ""
    assert out["items"][1]["name"] == "Sample.Archive.002"
    assert out["items"][1]["status"] == "checking"
    assert out["items"][1]["eta_text"] == ""
    assert out["items"][2]["name"] == "unnamed"

    # Global pause suppresses ETA and overrides group status.
    status_paused = dict(status, DownloadPaused=True)
    paused_out = nzbget.build(status_paused, groups)
    assert paused_out["bar_text"] == "paused"
    assert paused_out["eta_text"] == ""
    assert paused_out["items"][0]["status"] == "paused"
    assert paused_out["items"][0]["active"] is False
    assert paused_out["items"][0]["eta_text"] == ""


def test_queue_item_cap_on_large_list():
    status = {"DownloadRate": 1024 * 1024, "RemainingSizeMB": 1000}
    total = 50000
    groups = [
        {"NZBID": i, "NZBName": "Item-%d" % i, "Status": "QUEUED"}
        for i in range(total)
    ]
    out = nzbget.build(status, groups)
    assert len(out["items"]) == nzbget.MAX_QUEUE_ITEMS
    assert out["count"] == total
    assert out["truncated_count"] == total - nzbget.MAX_QUEUE_ITEMS
    assert out["items"][0]["name"] == "Item-0"
    assert out["items"][-1]["name"] == "Item-%d" % (nzbget.MAX_QUEUE_ITEMS - 1)


def test_field_length_and_control_char_caps():
    huge_name = "Line1\nLine2\t\x00\u2028" + ("A" * 200000)
    huge_category = "cat\r\n" + ("B" * 50000)
    huge_status = "CUSTOM_STATUS_" + ("X" * 50000)
    groups = [
        {
            "NZBID": {"nested": "x" * 10000},
            "NZBName": huge_name,
            "Category": huge_category,
            "FileSizeMB": "inf",
            "RemainingSizeMB": "nan",
            "PausedSizeMB": -999,
            "Status": huge_status,
        },
        {
            "NZBID": True,
            "NZBName": "   \n\t\x00  ",
            "NZBNicename": "Nice\nName\u2029Here",
            "Category": ["not", "a", "string"],
            "FileSizeMB": 1e300,
            "RemainingSizeMB": 1e300,
            "Status": 12345,
        },
    ]
    out = nzbget.build(
        {
            "DownloadRate": 1e300,
            "RemainingSizeMB": "inf",
            "FreeDiskSpaceMB": "bad",
            "PostJobCount": "bad",
            "DownloadLimit": True,
        },
        groups,
    )
    assert len(out["items"]) == 2
    first, second = out["items"]

    assert first["id"] is None
    assert len(first["name"]) <= nzbget.MAX_NAME_LEN
    assert first["name"].startswith("Line1 Line2 ")
    assert first["name"].endswith("…")
    assert "\n" not in first["name"] and "\x00" not in first["name"] and "\u2028" not in first["name"]

    assert len(first["category"]) <= nzbget.MAX_CATEGORY_LEN
    assert "\r" not in first["category"] and "\n" not in first["category"]

    assert len(first["status"]) <= nzbget.MAX_STATUS_LEN
    assert len(first["raw_status"]) <= nzbget.MAX_STATUS_LEN
    assert first["percent"] == 0

    assert second["id"] is None
    assert second["name"] == "Nice Name Here"
    assert second["category"] == ""
    assert second["status"] == ""
    assert 0 <= second["percent"] <= 100

    assert len(out["bar_text"]) <= nzbget.MAX_BAR_TEXT_LEN
    assert len(out["rate_text"]) <= nzbget.MAX_METRIC_LEN
    assert len(out["free_disk_text"]) <= nzbget.MAX_METRIC_LEN
    assert out["limit_kbps"] == 0

    serialized = json.dumps(out)
    assert len(serialized) < 8192


def test_malformed_containers_are_safe():
    out1 = nzbget.build("not-a-dict", "not-a-list")
    assert out1["ok"] is True
    assert out1["items"] == []
    assert out1["count"] == 0
    assert out1["truncated_count"] == 0

    # All non-dict entries in an oversized list produce an empty queue cleanly.
    out2 = nzbget.build({}, ["bad"] * 5000)
    assert out2["items"] == []
    assert out2["count"] == 0
    assert out2["truncated_count"] == 0


def test_end_to_end_poll_caps_bounded_http_fanout():
    # A <4 MiB JSON reply can still contain thousands of tiny objects and huge
    # fields; backend.sh must cap both before emitting stdout to QML.
    large_groups = [
        {
            "NZBID": i,
            "NZBName": ("Release-%d-" % i) + ("Z" * 1000),
            "Category": "cat-" + ("C" * 300),
            "FileSizeMB": 100,
            "RemainingSizeMB": 50,
            "Status": "QUEUED" if i > 0 else "DOWNLOADING",
        }
        for i in range(1500)
    ]
    busy_status = {
        "DownloadRate": 5 * 1024 * 1024,
        "RemainingSizeMB": 5000,
        "PostJobCount": 0,
        "UrlCount": 0,
        "DownloadPaused": False,
        "ServerPaused": False,
        "FreeDiskSpaceMB": 20480,
    }
    mode = {"kind": "fanout"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            method = req.get("method")
            if mode["kind"] == "non-dict-json":
                body = b"[1, 2, 3]"
            elif method == "status":
                body = json.dumps({"result": busy_status}).encode()
            elif method == "listgroups":
                body = json.dumps({"result": large_groups}).encode()
            else:
                body = json.dumps({"result": True}).encode()
            assert len(body) < nzbget.MAX_RESPONSE_BYTES
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory() as work:
        cert = os.path.join(work, "cert.pem")
        key = os.path.join(work, "key.pem")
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
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            cfg_path = os.path.join(work, "config.json")
            with open(cfg_path, "w") as f:
                json.dump({"url": "https://127.0.0.1:%d" % port, "user": "u", "password": "p"}, f)
            env = dict(
                os.environ,
                OMARCHY_NZBGET_CONFIG=cfg_path,
                XDG_STATE_HOME=os.path.join(work, "state"),
                SSL_CERT_FILE=cert,
            )

            proc = subprocess.run(
                [os.path.join(PLUGIN, "backend.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc.returncode == 0, proc.stderr or proc.stdout
            assert len(proc.stdout) < 65536, "backend output grew too large: %d" % len(proc.stdout)
            data = json.loads(proc.stdout)
            assert data["ok"] is True
            assert len(data["items"]) == nzbget.MAX_QUEUE_ITEMS
            assert data["count"] == 1500
            assert data["truncated_count"] == 1500 - nzbget.MAX_QUEUE_ITEMS
            for item in data["items"]:
                assert len(item["name"]) <= nzbget.MAX_NAME_LEN
                assert len(item["category"]) <= nzbget.MAX_CATEGORY_LEN
                assert len(item["status"]) <= nzbget.MAX_STATUS_LEN

            mode["kind"] = "non-dict-json"
            proc2 = subprocess.run(
                [os.path.join(PLUGIN, "backend.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert proc2.returncode != 0
            data2 = json.loads(proc2.stdout)
            assert data2["ok"] is False
            assert data2["error"] == "invalid response"
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    test_normal_queue_formatting()
    test_queue_item_cap_on_large_list()
    test_field_length_and_control_char_caps()
    test_malformed_containers_are_safe()
    test_end_to_end_poll_caps_bounded_http_fanout()
    print("queue-bounds: all assertions passed")
