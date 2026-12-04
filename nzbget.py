#!/usr/bin/env python3
"""Shared NZBGet plumbing: config, JSON-RPC, and the presentation formatting.

Formatting lives here rather than in QML on purpose. It is the part most likely
to be wrong on data nobody has seen yet -- an empty queue cannot exercise a
progress bar -- and Python can be tested against synthetic queues while QML can
only be checked by eye on a machine that happens to be downloading something.
"""

import base64
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import stat
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG = os.environ.get("OMARCHY_NZBGET_CONFIG") or os.path.expanduser(
    "~/.config/omarchy-nzbget/config.json"
)
STATE_DIR = os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"),
    "omarchy-nzbget",
)
ENDPOINT_FILE = os.path.join(STATE_DIR, "endpoint.json")

# Long enough that moving around the house does not thrash the choice, short
# enough that coming home restores the LAN path without intervention.
PUBLIC_STICKY_SEC = 600
LAN_TIMEOUT = 2.5
PUBLIC_TIMEOUT = 10

# A reply is read up to this many bytes and no further. `listgroups` for a long
# queue is tens of KB; anything past this is not NZBGet answering us.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

# Caps on what `build()` formats and forwards to QML. A 4 MiB JSON reply can
# still pack hundreds of thousands of tiny objects or multi-megabyte strings;
# bounding both the row count and every field before formatting stops a large
# or hostile queue from stalling the shared shell.
MAX_QUEUE_ITEMS = 50
MAX_NAME_LEN = 200
MAX_CATEGORY_LEN = 64
MAX_STATUS_LEN = 48
MAX_METRIC_LEN = 32
MAX_BAR_TEXT_LEN = 48
MAX_ERROR_LEN = 160
_MAX_NUMERIC = 1e12
_MAX_ETA_SEC = 999 * 86400
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")


class AuthError(Exception):
    """Bad credentials. Deliberately never triggers endpoint failover: retrying a
    wrong password against a public edge is how you get banned by your own rate
    limiter."""


class EndpointRefused(Exception):
    """The endpoint is not one the credentials may be sent to, or its reply is not
    one we will parse. The message is what the widget shows."""


# Plain HTTP is permitted only for loopback (127.0.0.0/8, ::1). Private LAN
# ranges (RFC 1918, ULA, link-local, CGNAT) overlap across networks, so
# unattended polling or automatic LAN re-probes over plain HTTP could send
# reusable Basic-auth credentials to a different device on a foreign network.
_LOOPBACK_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

_HTTP_LOOPBACK_MSG = "url must be https unless it is loopback"


def _is_loopback_ip(addr):
    """True when addr is a loopback IP address (127.0.0.0/8 or ::1)."""
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0]) if isinstance(addr, str) else addr
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in _LOOPBACK_NETS)


class _LoopbackHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP connection restricted to loopback IP addresses.

    Resolves the host once, requires every returned IP to be loopback,
    connects directly to that verified sockaddr (eliminating DNS-rebinding
    TOCTOU), and checks getpeername() before returning so Basic-auth
    credentials are never written to a non-loopback peer.
    """

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("http proxy tunnel is not allowed")
        infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        if not infos or not all(_is_loopback_ip(info[4][0]) for info in infos):
            raise EndpointRefused(_HTTP_LOOPBACK_MSG)
        last_err = None
        for af, socktype, proto, _canonname, sockaddr in infos:
            sock = None
            try:
                sock = socket.socket(af, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(self.timeout)
                if self.source_address:
                    sock.bind(self.source_address)
                sock.connect(sockaddr)
                if not _is_loopback_ip(sock.getpeername()[0]):
                    raise EndpointRefused(_HTTP_LOOPBACK_MSG)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                self.sock = sock
                return
            except EndpointRefused:
                if sock is not None:
                    sock.close()
                raise
            except OSError as e:
                last_err = e
                if sock is not None:
                    sock.close()
        if last_err is not None:
            raise last_err
        raise EndpointRefused(_HTTP_LOOPBACK_MSG)


class _LoopbackHTTPHandler(urllib.request.HTTPHandler):
    """Enforce the loopback-only boundary on every plain-HTTP connection."""

    def http_open(self, req):
        if req.has_proxy():
            raise EndpointRefused("http cannot use a proxy")
        return self.do_open(_LoopbackHTTPConnection, req)


class _HttpsOnlyProxyHandler(urllib.request.ProxyHandler):
    """Never send plain-HTTP loopback traffic through an environment HTTP proxy."""

    def __init__(self):
        proxies = {
            k: v for k, v in urllib.request.getproxies().items()
            if k.lower() == "https"
        }
        super().__init__(proxies)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """urllib copies request headers onto a redirected request, so following a 3xx
    would replay the Basic-auth header to wherever Location points. Returning None
    makes the redirect surface as an HTTPError instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(
    _HttpsOnlyProxyHandler, _LoopbackHTTPHandler, _NoRedirects
)


def _validate_url(which, url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTP_LOOPBACK_MSG
        )
    if which == "public" and parts.scheme != "https":
        raise EndpointRefused("public_url must be https")
    if parts.scheme == "http":
        try:
            ip = ipaddress.ip_address(parts.hostname.split("%", 1)[0])
        except ValueError:
            ip = None
        if ip is not None and not _is_loopback_ip(ip):
            raise EndpointRefused(_HTTP_LOOPBACK_MSG)


def load_config():
    with open(CONFIG) as f:
        cfg = json.load(f)
    if not (cfg.get("url") or cfg.get("public_url")):
        raise ValueError("bad config")
    return cfg


def _open_dir_at(parent_fd, name, create):
    """Open one path component relative to its parent's descriptor.

    O_NOFOLLOW makes a symlink at this component an error rather than a
    redirect; creating with mkdir(dir_fd=...) means a missing component is made
    inside the directory we already hold, not wherever the path now points.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass  # raced with another run of ourselves; the open below re-checks it
        return os.open(name, flags, dir_fd=parent_fd)


def _check_ancestor(fd):
    """A directory above the state directory must be one nobody else can swap
    our path out of: owned by root or by us, and not writable by others --
    unless it is root-owned and sticky (/tmp), where others may add entries
    but cannot rename or remove ours.
    """
    st = os.fstat(fd)
    if st.st_uid not in (0, os.getuid()):
        raise PermissionError("a directory above the state directory is not ours")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        if not (st.st_uid == 0 and st.st_mode & stat.S_ISVTX):
            raise PermissionError("a directory above the state directory is writable by others")


def _state_dir_fd():
    """A descriptor for the state directory, or an exception.

    The directory is reached by walking its absolute path one component at a
    time from "/", each opened O_NOFOLLOW relative to the descriptor of the one
    before and owner-checked before the walk continues. No component is ever
    looked up by path, so a symlink swapped in anywhere along it -- including
    ~/.local/state itself -- is refused instead of followed, and nothing can be
    renamed out from under a directory we have already checked.

    Every state read and write then goes through the returned descriptor, so
    the state directory cannot be swapped between this check and its use.
    """
    path = os.path.abspath(STATE_DIR)
    parts = [p for p in path.split(os.sep) if p]
    if not parts:
        raise PermissionError("state directory cannot be /")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        _check_ancestor(fd)
        for i, name in enumerate(parts):
            if name in (".", ".."):
                raise PermissionError("state path is not normalised")
            last = i == len(parts) - 1
            nfd = _open_dir_at(fd, name, create=True)
            os.close(fd)
            fd = nfd
            if not last:
                _check_ancestor(fd)
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise PermissionError("state directory is not ours")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            # Anyone who can write here can plant the file we are about to open.
            raise PermissionError("state directory is writable by others")
    except Exception:
        os.close(fd)
        raise
    return fd


def _load_json(path, default):
    dfd = None
    try:
        dfd = _state_dir_fd()
        fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)
        with os.fdopen(fd) as f:
            return json.load(f)
    except Exception:
        return default
    finally:
        if dfd is not None:
            os.close(dfd)


def _save_json(path, data):
    """Publish state atomically, without trusting anything already on disk.

    The temp name is random and created with O_EXCL, so a file already sitting
    at that name is a failure rather than something to write through; O_NOFOLLOW
    means a symlink there is never followed. Without both, the predictable
    "<file>.tmp" name let anything that could write this directory choose which
    file the poll truncated.
    """
    name = os.path.basename(path)
    dfd = None
    tmp = None
    try:
        dfd = _state_dir_fd()
        tmp = ".%s.%s.tmp" % (name, os.urandom(8).hex())
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd
        )
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
    except Exception:
        pass  # remembering the endpoint is an optimisation, never a requirement
    finally:
        if dfd is not None:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=dfd)
                except OSError:
                    pass
            os.close(dfd)


def _post(which, base, cfg, method, params, timeout):
    url = base.rstrip("/") + "/jsonrpc"
    # `public_url` must always be HTTPS. Plain HTTP is allowed only for `url`
    # when the actual connected address is loopback (127.0.0.0/8 or ::1),
    # enforced here for literal IPs and on the socket in _LoopbackHTTPConnection
    # for hostnames, so unattended polling and LAN re-probes never send
    # credentials over plain HTTP to another device on an overlapping network.
    _validate_url(which, url)
    body = {"method": method}
    if params is not None:
        body["params"] = params
    headers = {"Content-Type": "application/json"}
    if cfg.get("user") or cfg.get("password"):
        cred = "%s:%s" % (cfg.get("user", ""), cfg.get("password", ""))
        headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            if r.geturl() != url:
                raise EndpointRefused("redirected")
            raw = r.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise EndpointRefused("response too large")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise EndpointRefused("invalid response")
            return parsed.get("result")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise AuthError("auth failed")
        raise


def rpc(cfg, method, params=None, timeout=None):
    """Call NZBGet, preferring the LAN address and falling back to the public one.

    The endpoint choice is persisted because these scripts run as a fresh process
    per poll: with no memory, every poll away from home would pay the LAN timeout
    before falling back.
    """
    lan, public = cfg.get("url"), cfg.get("public_url")
    state = _load_json(ENDPOINT_FILE, {})
    on_public = state.get("which") == "public"
    fresh = (time.time() - float(state.get("since") or 0)) < PUBLIC_STICKY_SEC

    if on_public and fresh and public:
        order = [("public", public, timeout or PUBLIC_TIMEOUT)]
    else:
        order = ([("lan", lan, timeout or LAN_TIMEOUT)] if lan else []) + \
                ([("public", public, timeout or PUBLIC_TIMEOUT)] if public else [])

    last = None
    for which, base, tmo in order:
        try:
            result = _post(which, base, cfg, method, params, tmo)
            if which != state.get("which") or which == "public":
                _save_json(ENDPOINT_FILE, {"which": which, "since": time.time()})
            return result
        except (AuthError, EndpointRefused):
            raise      # auth or policy refusal; do not fail over to another endpoint
        except Exception as e:
            last = e

    # A sticky public choice can go stale (came home, wifi changed). One retry of
    # the full order beats staying wedged on an endpoint that is gone.
    if on_public and fresh and lan:
        _save_json(ENDPOINT_FILE, {})
        return rpc(cfg, method, params, timeout)

    raise last or RuntimeError("no endpoint configured")


def current_endpoint():
    return _load_json(ENDPOINT_FILE, {}).get("which") or "lan"


# ---- formatting -------------------------------------------------------------

def _clean_text(value, max_len):
    """Coerce a server string to single-line bounded text in O(max_len) time."""
    if not isinstance(value, str) or max_len <= 0:
        return ""
    # Bound the slice before regex/whitespace cleanup so a multi-megabyte
    # string cannot stall formatting.
    head = value[:max(max_len * 4, 256)]
    s = " ".join(_CTRL_RE.sub(" ", head).split())
    if len(s) <= max_len:
        return s
    if max_len == 1:
        return s[:1]
    return s[:max_len - 1].rstrip() + "…"


def _safe_float(value, default=0.0, lo=0.0, hi=_MAX_NUMERIC):
    if value is None or isinstance(value, bool):
        return default
    try:
        v = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(v):
        return default
    if lo is not None and v < lo:
        v = lo
    if hi is not None and v > hi:
        v = hi
    return v


def _safe_int(value, default=0, lo=0, hi=int(_MAX_NUMERIC)):
    if value is None or isinstance(value, bool):
        return default
    try:
        if isinstance(value, int):
            v = value
        else:
            f = float(value)
            if not math.isfinite(f):
                return default
            v = int(f)
    except (TypeError, ValueError, OverflowError):
        return default
    if lo is not None and v < lo:
        v = lo
    if hi is not None and v > hi:
        v = hi
    return v


def fmt_rate(bytes_per_sec):
    """NZBGet reports DownloadRate in bytes/sec.

    Above 10 MB/s the decimal is dropped. This is a layout decision, not a
    precision one: the rate is the bar's own label, so every change in its width
    shoves every widget to its right. On a fast connection `96.3` / `100.2` /
    `117.1` jitters on almost every poll, while whole numbers only change width
    crossing 9->10 and 99->100. Below 10 MB/s the decimal is worth more than the
    stability, because 4.2 and 4.9 are meaningfully different speeds.
    """
    b = _safe_float(bytes_per_sec)
    if b <= 0:
        return "0 B/s"
    for unit, div in (("GB/s", 1024 ** 3), ("MB/s", 1024 ** 2), ("KB/s", 1024)):
        if b >= div:
            v = b / div
            if unit == "MB/s" and v >= 10:
                return "%d %s" % (round(v), unit)
            return "%.1f %s" % (v, unit)
    return "%d B/s" % int(b)


def fmt_size(mb):
    """Sizes arrive in MB. Below a gigabyte, decimals are noise."""
    m = _safe_float(mb)
    if m >= 1024:
        return "%.1f GB" % (m / 1024)
    return "%d MB" % int(round(m))


def fmt_eta(seconds):
    """No ETA at all beats a fabricated one, so None in means empty string out."""
    if seconds is None or isinstance(seconds, bool):
        return ""
    try:
        f = float(seconds)
    except (TypeError, ValueError, OverflowError):
        return ""
    if not math.isfinite(f) or f < 0 or f > _MAX_ETA_SEC:
        return ""
    s = int(f)
    if s < 60:
        return "%ds" % s
    if s < 3600:
        return "%dm %ds" % (s // 60, s % 60)
    h, rem = divmod(s, 3600)
    if h >= 24:
        return "%dd %dh" % (h // 24, h % 24)
    return "%dh %dm" % (h, rem // 60)


# NZBGet's raw status strings are SHOUTY_SNAKE_CASE and leak implementation
# detail (LOADING_PARS means nothing to someone watching a download).
STATUS_TEXT = {
    "QUEUED": "queued",
    "PAUSED": "paused",
    "DOWNLOADING": "downloading",
    "FETCHING": "fetching",
    "PP_QUEUED": "waiting to process",
    "LOADING_PARS": "checking",
    "VERIFYING_SOURCES": "verifying",
    "REPAIRING": "repairing",
    "VERIFYING_REPAIRED": "verifying repair",
    "RENAMING": "renaming",
    "UNPACKING": "unpacking",
    "MOVING": "moving",
    "EXECUTING_SCRIPT": "running script",
    "PP_FINISHED": "finished",
}


def status_text(raw):
    clean = _clean_text(raw, MAX_STATUS_LEN)
    if not clean:
        return ""
    return STATUS_TEXT.get(clean, _clean_text(clean.replace("_", " ").lower(), MAX_STATUS_LEN))


def build(status, groups):
    """Turn a raw (status, listgroups) pair into everything the widget renders.

    Split out from the polling so it can be exercised against synthetic queues.
    Queue length and every string field are capped before formatting so a
    bounded HTTP reply cannot expand into thousands of rows or oversized text.
    """
    status = status if isinstance(status, dict) else {}
    groups = groups if isinstance(groups, list) else []

    rate = _safe_int(status.get("DownloadRate"))
    paused = bool(status.get("DownloadPaused") or status.get("ServerPaused"))
    remaining_mb = _safe_float(status.get("RemainingSizeMB"))
    post_jobs = _safe_int(status.get("PostJobCount"))

    # Overall ETA only means anything while bytes are actually moving. Paused, or
    # mid-repair with the rate at zero, any number here would be a fiction.
    #
    # `paused` is checked explicitly rather than relying on the rate: NZBGet flips
    # DownloadPaused immediately but keeps reporting the last rate for a poll or
    # so afterwards, which is long enough to show a confident ETA on a queue that
    # has already stopped.
    eta_sec = None
    if rate > 0 and remaining_mb > 0 and not paused:
        eta_sec = (remaining_mb * 1024 * 1024) / rate

    total_groups = len(groups)
    items = []
    for g in groups[:MAX_QUEUE_ITEMS]:
        if not isinstance(g, dict):
            continue
        size_mb = _safe_float(g.get("FileSizeMB"))
        rem_mb = _safe_float(g.get("RemainingSizeMB"))

        # par2 files sit in the group as *paused*: counted in FileSizeMB and
        # RemainingSizeMB, but only ever downloaded if a repair is needed. Measured
        # against the raw totals, a healthy download finishes at 91% and sits there
        # through the whole unpack looking stalled. Progress has to be measured
        # against what will actually be fetched.
        paused_mb = _safe_float(g.get("PausedSizeMB"))
        active_total = max(0.0, size_mb - paused_mb)
        active_rem = max(0.0, rem_mb - paused_mb)
        done_mb = max(0.0, active_total - active_rem)
        pct = int(round((done_mb / active_total) * 100)) if active_total > 0 else 0
        raw_status = _clean_text(g.get("Status"), MAX_STATUS_LEN)
        # A global pause outranks the group's own status, which lags it by a poll:
        # left alone, a paused queue shows a row still calling itself
        # "downloading". The group is not downloading -- the whole queue stopped.
        active = raw_status in ("DOWNLOADING", "FETCHING") and not paused
        item_paused = paused or raw_status == "PAUSED"

        # Per-item ETA only for the item actually moving. NZBGet downloads
        # sequentially, so a queued item's "ETA" would depend on everything ahead
        # of it -- a number that looks precise and is not.
        item_eta = None
        if active and rate > 0 and rem_mb > 0:
            item_eta = (rem_mb * 1024 * 1024) / rate

        name = (
            _clean_text(g.get("NZBName"), MAX_NAME_LEN)
            or _clean_text(g.get("NZBNicename"), MAX_NAME_LEN)
            or "unnamed"
        )

        items.append({
            "id": _safe_int(g.get("NZBID"), default=None, lo=0, hi=(1 << 63) - 1),
            "name": name,
            "category": _clean_text(g.get("Category"), MAX_CATEGORY_LEN),
            "size_text": _clean_text(fmt_size(active_total), MAX_METRIC_LEN),
            "done_text": _clean_text(fmt_size(done_mb), MAX_METRIC_LEN),
            "percent": max(0, min(100, pct)),
            "status": "paused" if item_paused else status_text(raw_status),
            "raw_status": raw_status,
            "active": active,
            "paused": item_paused,
            "eta_text": _clean_text(fmt_eta(item_eta), MAX_METRIC_LEN),
        })

    truncated_count = max(0, total_groups - MAX_QUEUE_ITEMS) if items else 0
    total_count = len(items) + truncated_count

    # What the bar says, in priority order: a fault is handled by the caller, a
    # pause outranks a rate, and post-processing outranks an idle rate of zero --
    # showing "0 B/s" while NZBGet is busy unpacking reads as broken.
    if paused:
        bar_text = "paused"
    elif rate > 0:
        bar_text = "↓ " + fmt_rate(rate)
    elif post_jobs > 0:
        bar_text = "processing"
    elif items:
        bar_text = "↓ 0 B/s"
    else:
        bar_text = ""

    free_disk_mb = _safe_float(status.get("FreeDiskSpaceMB"))

    return {
        "ok": True,
        "rate_text": _clean_text(fmt_rate(rate), MAX_METRIC_LEN),
        "rate_bps": rate,
        "bar_text": _clean_text(bar_text, MAX_BAR_TEXT_LEN),
        "paused": paused,
        "post_jobs": post_jobs,
        "remaining_text": _clean_text(fmt_size(remaining_mb), MAX_METRIC_LEN),
        "eta_text": _clean_text(fmt_eta(eta_sec), MAX_METRIC_LEN),
        "limit_kbps": _safe_int(status.get("DownloadLimit")),
        "free_disk_text": _clean_text(fmt_size(free_disk_mb), MAX_METRIC_LEN),
        "free_disk_mb": int(free_disk_mb),
        "count": total_count,
        "truncated_count": truncated_count,
        "items": items,
    }
