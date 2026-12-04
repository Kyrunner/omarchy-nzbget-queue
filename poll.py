#!/usr/bin/env python3
"""Ask NZBGet what is downloading; emit one JSON line.

Invoked only by backend.sh. Two calls per poll -- `status` for the rate and the
paused flags, `listgroups` for the queue -- and nothing else touches the network.
"""

import json
import os
import signal
import sys
import time
import urllib.error

import nzbget


# Whether the config offered a public address at all. Reported alongside an
# "unreachable" or "timed out" so the bar can tell "LAN-only and away from home"
# -- nothing to fix, nothing worth a red mark -- apart from a downloader that is
# actually down.
HAS_PUBLIC = False
_EMITTED = False


def _emit(payload):
    global _EMITTED
    if _EMITTED:
        return
    _EMITTED = True
    os.write(1, (json.dumps(payload) + "\n").encode("utf-8"))


def die(msg):
    safe_msg = nzbget._clean_text(str(msg), nzbget.MAX_ERROR_LEN) or "error"
    _emit({
        "ok": False, "error": safe_msg, "items": [], "count": 0,
        "truncated_count": 0, "bar_text": "", "has_public": HAS_PUBLIC,
    })
    sys.exit(1)


def _on_sigterm(_signum, _frame):
    _emit({
        "ok": False, "error": "timed out", "items": [], "count": 0,
        "truncated_count": 0, "bar_text": "", "has_public": HAS_PUBLIC,
    })
    os._exit(1)


def main():
    global HAS_PUBLIC
    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        cfg = nzbget.load_config()
    except FileNotFoundError:
        die("not configured")
    except Exception:
        die("bad config")
    HAS_PUBLIC = bool(cfg.get("public_url"))

    deadline = time.monotonic() + nzbget.POLL_TOTAL_TIMEOUT
    try:
        status, groups, endpoint, endpoint_base = nzbget.poll(cfg, deadline=deadline)
    except nzbget.AuthError:
        die("auth failed")
    except nzbget.RpcError as e:
        die(str(e))
    except nzbget.EndpointRefused as e:
        die(str(e))
    except urllib.error.HTTPError as e:
        die("auth failed" if e.code in (401, 403) else "http %d" % e.code)
    except Exception as e:
        die("timed out" if nzbget.is_timeout_error(e) else "unreachable")

    out = nzbget.build(status, groups)
    # Surfaced so the popup can say where it is talking and so control actions
    # target the exact configured endpoint the user saw.
    out["endpoint"] = endpoint
    out["endpoint_id"] = nzbget.endpoint_id(endpoint, endpoint_base)
    out["has_public"] = HAS_PUBLIC
    _emit(out)


if __name__ == "__main__":
    main()
