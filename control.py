#!/usr/bin/env python3
"""Pause, resume, or speed-limit NZBGet.

    control.py pause [--endpoint <lan|public>] [--endpoint-id <id>]
    control.py resume [--endpoint <lan|public>] [--endpoint-id <id>]
    control.py limit <kbps> [--endpoint <lan|public>] [--endpoint-id <id>]
"""

import json
import os
import re
import signal
import sys
import time
import urllib.error

import nzbget

_LIMIT_RE = re.compile(r"-?[0-9]{1,10}")
_ENDPOINT_ID_RE = re.compile(r"[0-9a-f]{16}")
_MAX_LIMIT_KBPS = 1_000_000_000
_USAGE = "usage: control.py <pause|resume|limit <kbps>> [--endpoint <lan|public>] [--endpoint-id <id>]"
_EMITTED = False


def _emit(payload):
    global _EMITTED
    if _EMITTED:
        return
    _EMITTED = True
    os.write(1, (json.dumps(payload) + "\n").encode("utf-8"))


def out(ok, **kw):
    if "error" in kw and kw["error"] is not None:
        kw["error"] = nzbget._clean_text(str(kw["error"]), nzbget.MAX_ERROR_LEN) or "failed"
    _emit({"ok": ok, **kw})
    sys.exit(0 if ok else 1)


def _on_sigterm(_signum, _frame):
    _emit({"ok": False, "error": "timed out"})
    os._exit(1)


def _parse_args(args):
    if not args or args[0] not in ("pause", "resume", "limit"):
        out(False, error=_USAGE)
    action = args[0]

    kbps = None
    if action in ("pause", "resume"):
        rest = args[1:]
    else:
        if len(args) < 2 or not _LIMIT_RE.fullmatch(args[1]):
            out(False, error="limit needs a whole number of KB/s (0 = unlimited)")
        kbps = int(args[1])
        if kbps < 0:
            out(False, error="limit cannot be negative")
        if kbps > _MAX_LIMIT_KBPS:
            out(False, error="limit too large")
        rest = args[2:]

    endpoint = None
    endpoint_id = None
    i = 0
    while i < len(rest):
        opt = rest[i]
        if opt == "--endpoint":
            if endpoint is not None or i + 1 >= len(rest):
                out(False, error=_USAGE)
            val = rest[i + 1]
            if val not in ("lan", "public"):
                out(False, error="invalid endpoint")
            endpoint = val
            i += 2
        elif opt == "--endpoint-id":
            if endpoint_id is not None or i + 1 >= len(rest):
                out(False, error=_USAGE)
            val = rest[i + 1]
            if not _ENDPOINT_ID_RE.fullmatch(val):
                out(False, error="invalid endpoint")
            endpoint_id = val
            i += 2
        else:
            out(False, error=_USAGE)

    if endpoint_id is not None and endpoint is None:
        out(False, error=_USAGE)

    return action, kbps, endpoint, endpoint_id


def main():
    signal.signal(signal.SIGTERM, _on_sigterm)
    action, kbps, endpoint, endpoint_id = _parse_args(sys.argv[1:])

    try:
        cfg = nzbget.load_config()
    except FileNotFoundError:
        out(False, error="not configured")
    except Exception:
        out(False, error="bad config")

    deadline = time.monotonic() + nzbget.CONTROL_TOTAL_TIMEOUT
    try:
        if action == "pause":
            res = nzbget.rpc(
                cfg, "pausedownload", deadline=deadline, idempotent=False,
                endpoint=endpoint, expected_endpoint_id=endpoint_id,
            )
        elif action == "resume":
            res = nzbget.rpc(
                cfg, "resumedownload", deadline=deadline, idempotent=False,
                endpoint=endpoint, expected_endpoint_id=endpoint_id,
            )
        else:
            res = nzbget.rpc(
                cfg, "rate", [kbps], deadline=deadline, idempotent=False,
                endpoint=endpoint, expected_endpoint_id=endpoint_id,
            )
    except nzbget.AuthError:
        out(False, error="auth failed")
    except nzbget.RpcError as e:
        out(False, error=str(e))
    except nzbget.EndpointRefused as e:
        out(False, error=str(e))
    except nzbget.ResponseFailed as e:
        out(False, error=str(e))
    except urllib.error.HTTPError as e:
        out(False, error="auth failed" if e.code in (401, 403) else "http %d" % e.code)
    except Exception as e:
        out(False, error="timed out" if nzbget.is_timeout_error(e) else "unreachable")

    if res is False:
        out(False, error="command rejected")
    if res is not True:
        out(False, error="invalid response")

    extra = {}
    if kbps is not None:
        extra["kbps"] = kbps
    if endpoint is not None:
        extra["endpoint"] = endpoint
    out(True, action=action, **extra)


if __name__ == "__main__":
    main()
