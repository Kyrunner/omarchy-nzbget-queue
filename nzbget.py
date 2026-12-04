#!/usr/bin/env python3
"""Shared NZBGet plumbing: config, JSON-RPC, and the presentation formatting.

Formatting lives here rather than in QML on purpose. It is the part most likely
to be wrong on data nobody has seen yet -- an empty queue cannot exercise a
progress bar -- and Python can be tested against synthetic queues while QML can
only be checked by eye on a machine that happens to be downloading something.
"""

import base64
import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
import re
import select
import socket
import ssl
import stat
import threading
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
PUBLIC_TIMEOUT = 10.0
POLL_TOTAL_TIMEOUT = 12.5
CONTROL_TOTAL_TIMEOUT = 12.5

# A reply is read up to this many bytes and no further. `listgroups` for a long
# queue is tens of KB; anything past this is not NZBGet answering us.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_READ_CHUNK_BYTES = 16 * 1024
MAX_CONFIG_BYTES = 64 * 1024
MAX_STATE_BYTES = 4096

# In-process memory of the last working endpoint so multi-RPC polls stay on the
# working address and report it accurately even when endpoint.json is unwritable.
_LAST_ENDPOINT = None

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
_URL_BAD_CHARS_RE = re.compile(r"[\x00-\x20\x7f]")


class AuthError(Exception):
    """Bad credentials. Deliberately never triggers endpoint failover: retrying a
    wrong password against a public edge is how you get banned by your own rate
    limiter."""


class EndpointRefused(Exception):
    """The endpoint is not one the credentials may be sent to, or its reply is not
    one we will parse. The message is what the widget shows."""


class RpcError(Exception):
    """NZBGet returned a JSON-RPC error object. Never triggers failover."""


class ResponseFailed(Exception):
    """A state-changing request was transmitted to the endpoint, but the reply
    failed before a valid result arrived. Never triggers failover because the
    server may already have executed the command."""


_HTTPS_REQUIRED_MSG = "url must be https"
_ENDPOINT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_CERT_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CERT_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CERT_SHA256_COLON_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){31}$")


def _normalize_cert_sha256(value):
    """Validate and normalize an optional TLS leaf certificate SHA-256 pin."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("bad config")
    s = value.strip()
    if not s:
        return ""
    if _CERT_SHA256_HEX_RE.fullmatch(s):
        return s.lower()
    if _CERT_SHA256_COLON_RE.fullmatch(s):
        return s.replace(":", "").lower()
    raise ValueError("bad config")


def is_timeout_error(exc):
    """True when exc (or a URLError's wrapped reason) is a timeout."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(
        exc.reason, (TimeoutError, socket.timeout)
    ):
        return True
    return False


def _remaining(deadline):
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TimeoutError("timed out")
    return rem


def _is_literal_ip(host):
    if not isinstance(host, str):
        return False
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        return False


def _resolve_with_deadline(host, port, deadline):
    """Resolve host:port bounded by a monotonic deadline.

    Literal IP addresses use AI_NUMERICHOST on the fast path without spawning a
    thread. Hostnames resolve in a daemon thread joined up to the remaining
    deadline so a stalled DNS resolver cannot outlive the request budget.
    """
    _remaining(deadline)
    if _is_literal_ip(host):
        return socket.getaddrinfo(
            host, port, 0, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST
        )

    result = []
    err = []

    def worker():
        try:
            result.append(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
        except BaseException as exc:
            err.append(exc)

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout=_remaining(deadline))
    if t.is_alive():
        raise TimeoutError("timed out")
    if err:
        raise err[0]
    if not result:
        raise OSError("name resolution failed")
    return result[0]


def _connect_with_deadline(host, port, deadline, source_address=None):
    infos = _resolve_with_deadline(host, port, deadline)
    if not infos:
        raise OSError("no address")
    last_err = None
    for af, socktype, proto, _canonname, sockaddr in infos:
        rem = _remaining(deadline)
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(rem)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            return sock
        except EndpointRefused:
            if sock is not None:
                sock.close()
            raise
        except TimeoutError:
            if sock is not None:
                sock.close()
            if time.monotonic() >= deadline:
                raise TimeoutError("timed out")
            last_err = TimeoutError("timed out")
        except OSError as e:
            last_err = e
            if sock is not None:
                sock.close()
            if time.monotonic() >= deadline:
                raise TimeoutError("timed out")
    if last_err is not None:
        raise last_err
    raise OSError("connect failed")


class _DeadlineRawIO(io.RawIOBase):
    """Raw readable stream enforcing one monotonic deadline across every recv."""

    def __init__(self, sock, deadline):
        self._sock = sock
        self._deadline = deadline
        self._raw = sock.makefile("rb", buffering=0)

    def readable(self):
        return True

    def fileno(self):
        return self._raw.fileno()

    def readinto(self, b):
        self._checkClosed()
        if isinstance(self._sock, ssl.SSLSocket):
            self._sock.setblocking(False)
            try:
                while True:
                    rem = _remaining(self._deadline)
                    try:
                        return self._sock.recv_into(b)
                    except (ssl.SSLWantReadError, BlockingIOError):
                        r, _, _ = select.select([self._sock], [], [], rem)
                        if not r:
                            raise TimeoutError("timed out")
                    except ssl.SSLWantWriteError:
                        _, w, _ = select.select([], [self._sock], [], rem)
                        if not w:
                            raise TimeoutError("timed out")
            finally:
                try:
                    self._sock.settimeout(max(0.001, self._deadline - time.monotonic()))
                except OSError:
                    pass
        rem = _remaining(self._deadline)
        self._sock.settimeout(rem)
        return self._raw.readinto(b)

    def close(self):
        if not self.closed:
            try:
                self._raw.close()
            finally:
                super().close()


class _DeadlineHTTPResponse(http.client.HTTPResponse):
    """HTTPResponse whose status, headers, chunk framing, and body share one deadline."""

    def __init__(self, sock, deadline, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        old_fp = self.fp
        self.fp = io.BufferedReader(_DeadlineRawIO(sock, deadline))
        old_fp.close()


def _bind_deadline(conn, timeout, deadline):
    if deadline is not None:
        dl = deadline
    elif isinstance(timeout, (int, float)):
        dl = time.monotonic() + float(timeout)
    else:
        dl = time.monotonic() + PUBLIC_TIMEOUT
    conn._deadline = dl
    conn.response_class = lambda sock, *a, **kw: _DeadlineHTTPResponse(sock, dl, *a, **kw)


class _DeadlineHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection preserving default TLS verification, leaf-certificate
    pinning, and a single monotonic deadline across DNS, TCP, TLS, headers, and body."""

    def __init__(self, host, port=None, *, timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
                 source_address=None, context=None, blocksize=8192, deadline=None,
                 tx_state=None, cert_state=None):
        if context is None:
            context = ssl.create_default_context()
        super().__init__(
            host, port, timeout=timeout, source_address=source_address,
            context=context, blocksize=blocksize,
        )
        self._tx_state = tx_state
        self._cert_state = cert_state
        _bind_deadline(self, timeout, deadline)

    def connect(self):
        if self._tunnel_host:
            raise EndpointRefused("proxy tunnel is not allowed")
        if self._tx_state is not None and not self._tx_state["sent"]:
            self._tx_state["connecting"] = True
        sock = _connect_with_deadline(
            self.host,
            self.port,
            self._deadline,
            source_address=self.source_address,
        )
        ssock = None
        try:
            ssock = self._context.wrap_socket(
                sock,
                server_hostname=self.host,
                do_handshake_on_connect=False,
            )
            ssock.setblocking(False)
            while True:
                rem = _remaining(self._deadline)
                try:
                    ssock.do_handshake()
                    break
                except (ssl.SSLWantReadError, BlockingIOError):
                    r, _, _ = select.select([ssock], [], [], rem)
                    if not r:
                        raise TimeoutError("timed out")
                except ssl.SSLWantWriteError:
                    _, w, _ = select.select([], [ssock], [], rem)
                    if not w:
                        raise TimeoutError("timed out")
            # Bind to the verified peer leaf certificate BEFORE returning from
            # connect() so Basic-auth credentials and JSON-RPC commands are never
            # sent to a tunnel or TLS terminator whose leaf certificate changed.
            der = ssock.getpeercert(binary_form=True)
            if not der:
                raise EndpointRefused("missing server certificate")
            cert_fp = hashlib.sha256(der).hexdigest()
            if self._cert_state is not None:
                expected_cert = self._cert_state.get("expected_cert_sha256")
                if expected_cert and cert_fp != expected_cert:
                    raise EndpointRefused("endpoint changed")
                actual_eid = endpoint_id(
                    self._cert_state["which"], self._cert_state["base"], cert_fp
                )
                expected = self._cert_state.get("expected_endpoint_id")
                if expected is not None and actual_eid != expected:
                    raise EndpointRefused("endpoint changed")
                self._cert_state["cert_sha256"] = cert_fp
                self._cert_state["endpoint_id"] = actual_eid
            ssock.settimeout(_remaining(self._deadline))
            self.sock = ssock
            if self._tx_state is not None:
                self._tx_state["connecting"] = False
        except BaseException:
            if ssock is not None:
                try:
                    ssock.close()
                except OSError:
                    pass
            else:
                try:
                    sock.close()
                except OSError:
                    pass
            raise

    def send(self, data):
        if self.sock is None:
            if self.auto_open:
                self.connect()
            else:
                raise http.client.NotConnected()
        self.sock.settimeout(_remaining(self._deadline))
        if self._tx_state is not None:
            self._tx_state["connecting"] = False
            self._tx_state["sent"] = True
        super().send(data)


class _RefuseHTTPHandler(urllib.request.HTTPHandler):
    """Refuse all plain HTTP connections pre-network."""

    def http_open(self, req):
        raise EndpointRefused(_HTTPS_REQUIRED_MSG)


class _DeadlineHTTPSHandler(urllib.request.HTTPSHandler):
    """Enforce no-proxy and total monotonic deadline on every HTTPS connection."""

    def __init__(self, debuglevel=0, context=None):
        urllib.request.AbstractHTTPHandler.__init__(self, debuglevel)
        self._explicit_context = context

    def https_open(self, req):
        if req.has_proxy() or getattr(req, "_tunnel_host", None):
            raise EndpointRefused("proxy is not allowed")
        dl = getattr(req, "_deadline", None)
        tx = getattr(req, "_tx_state", None)
        cs = getattr(req, "_cert_state", None)
        ctx = self._explicit_context
        return self.do_open(
            lambda host, **kw: _DeadlineHTTPSConnection(
                host, context=ctx, deadline=dl, tx_state=tx, cert_state=cs, **kw
            ),
            req,
        )


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """urllib copies request headers onto a redirected request, so following a 3xx
    would replay the Basic-auth header to wherever Location points. Returning None
    makes the redirect surface as an HTTPError instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _RefuseHTTPHandler,
    _DeadlineHTTPSHandler,
    _NoRedirects,
)


def _validate_url(which, url):
    if not isinstance(url, str) or not url or _URL_BAD_CHARS_RE.search(url):
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTPS_REQUIRED_MSG
        )
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTPS_REQUIRED_MSG
        )
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise EndpointRefused("invalid url")
    if parts.query or parts.fragment or "?" in url or "#" in url:
        raise EndpointRefused("invalid url")
    try:
        port = parts.port
    except ValueError:
        raise EndpointRefused("invalid url")
    if port is not None and not (1 <= port <= 65535):
        raise EndpointRefused("invalid url")


def load_config():
    flags = os.O_RDONLY
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(CONFIG, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("bad config")
        if st.st_size > MAX_CONFIG_BYTES:
            raise ValueError("bad config")
        f = os.fdopen(fd, "rb")
        fd = None
    finally:
        if fd is not None:
            os.close(fd)
    with f:
        raw = f.read(MAX_CONFIG_BYTES + 1)
    if len(raw) > MAX_CONFIG_BYTES:
        raise ValueError("bad config")
    try:
        cfg = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("bad config")
    if not isinstance(cfg, dict):
        raise ValueError("bad config")

    out = {}
    for key in ("url", "public_url", "user", "password"):
        val = cfg.get(key)
        if val is None:
            out[key] = ""
        elif isinstance(val, str):
            out[key] = val.strip() if key in ("url", "public_url") else val
        else:
            raise ValueError("bad config")

    for key in ("cert_sha256", "public_cert_sha256"):
        out[key] = _normalize_cert_sha256(cfg.get(key))

    if not (out["url"] or out["public_url"]):
        raise ValueError("bad config")
    return out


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


def _state_dir_fd(create=True):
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
            nfd = _open_dir_at(fd, name, create=create)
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
    fd = None
    try:
        dfd = _state_dir_fd(create=False)
        flags = os.O_RDONLY | os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK
        fd = os.open(os.path.basename(path), flags, dir_fd=dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return default
        if st.st_uid != os.getuid():
            return default
        if st.st_size > MAX_STATE_BYTES:
            return default
        f = os.fdopen(fd, "rb")
        fd = None
        with f:
            raw = f.read(MAX_STATE_BYTES + 1)
        if len(raw) > MAX_STATE_BYTES:
            return default
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else default
    except Exception:
        return default
    finally:
        if fd is not None:
            os.close(fd)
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
        dfd = _state_dir_fd(create=True)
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


def _is_sticky_public(state):
    if not isinstance(state, dict) or state.get("which") != "public":
        return False
    since = state.get("since")
    if isinstance(since, bool) or not isinstance(since, (int, float)):
        return False
    if not math.isfinite(since):
        return False
    age = time.time() - since
    return 0 <= age < PUBLIC_STICKY_SEC


def _read_bounded_body(resp, deadline):
    cl_hdr = resp.headers.get("Content-Length") if resp.headers else None
    if cl_hdr is not None:
        try:
            cl = int(cl_hdr.strip())
        except ValueError:
            cl = None
        if cl is not None and cl > MAX_RESPONSE_BYTES:
            raise EndpointRefused("response too large")
    chunks = []
    total = 0
    while True:
        _remaining(deadline)
        want = min(_READ_CHUNK_BYTES, MAX_RESPONSE_BYTES - total + 1)
        chunk = resp.read(want)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_RESPONSE_BYTES:
            raise EndpointRefused("response too large")
        chunks.append(chunk)
    return b"".join(chunks)


def _post(
    which,
    base,
    cfg,
    method,
    params,
    timeout,
    deadline=None,
    tx_state=None,
    expected_endpoint_id=None,
    cert_info=None,
):
    if not isinstance(base, str):
        raise EndpointRefused(
            "public_url must be https" if which == "public" else _HTTPS_REQUIRED_MSG
        )
    if expected_endpoint_id is not None and (
        not isinstance(expected_endpoint_id, str)
        or not _ENDPOINT_ID_RE.fullmatch(expected_endpoint_id)
    ):
        raise EndpointRefused("invalid endpoint")
    pin_key = "public_cert_sha256" if which == "public" else "cert_sha256"
    try:
        expected_cert_sha256 = _normalize_cert_sha256(cfg.get(pin_key))
    except ValueError:
        raise EndpointRefused("invalid cert pin")
    # Every endpoint (`url` and `public_url`, including local or tunneled hosts)
    # must use verified `https://` on a dedicated single-instance route and match
    # any configured leaf pin (`cert_sha256` / `public_cert_sha256`) plus any
    # follow-up `expected_endpoint_id` before Basic-auth credentials or JSON-RPC
    # commands are written.
    _validate_url(which, base)
    url = base.rstrip("/") + "/jsonrpc"
    _validate_url(which, url)

    now = time.monotonic()
    if deadline is None:
        req_deadline = now + float(timeout)
    elif timeout is not None:
        req_deadline = min(deadline, now + float(timeout))
    else:
        req_deadline = deadline
    rem = _remaining(req_deadline)

    body = {"method": method}
    if params is not None:
        body["params"] = params
    headers = {"Content-Type": "application/json"}
    user = cfg.get("user")
    password = cfg.get("password")
    if user is None:
        user = ""
    if password is None:
        password = ""
    if not isinstance(user, str) or not isinstance(password, str):
        raise ValueError("bad config")
    if user or password:
        cred = "%s:%s" % (user, password)
        headers["Authorization"] = "Basic " + base64.b64encode(cred.encode("utf-8")).decode("ascii")

    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers)
    req._deadline = req_deadline
    cert_state = {
        "which": which,
        "base": base,
        "expected_cert_sha256": expected_cert_sha256 or None,
        "expected_endpoint_id": expected_endpoint_id,
        "cert_sha256": None,
        "endpoint_id": None,
    }
    req._cert_state = cert_state
    if tx_state is not None:
        req._tx_state = tx_state
    try:
        with _OPENER.open(req, timeout=rem) as r:
            if r.geturl() != url:
                raise EndpointRefused("redirected")
            if not cert_state.get("cert_sha256") or not cert_state.get("endpoint_id"):
                raise EndpointRefused("missing server certificate")
            if expected_cert_sha256 and cert_state["cert_sha256"] != expected_cert_sha256:
                raise EndpointRefused("endpoint changed")
            if expected_endpoint_id is not None and cert_state["endpoint_id"] != expected_endpoint_id:
                raise EndpointRefused("endpoint changed")
            if cert_info is not None:
                cert_info["cert_sha256"] = cert_state["cert_sha256"]
                cert_info["endpoint_id"] = cert_state["endpoint_id"]
            raw = _read_bounded_body(r, req_deadline)
            try:
                parsed = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise EndpointRefused("invalid response")
            if not isinstance(parsed, dict):
                raise EndpointRefused("invalid response")
            err_obj = parsed.get("error")
            if err_obj is not None:
                if isinstance(err_obj, dict):
                    if err_obj.get("code") in (401, 403):
                        raise AuthError("auth failed")
                    msg = err_obj.get("message") or err_obj.get("name") or "rpc error"
                    raise RpcError(_clean_text(str(msg), MAX_ERROR_LEN) or "rpc error")
                if isinstance(err_obj, str):
                    raise RpcError(_clean_text(err_obj, MAX_ERROR_LEN) or "rpc error")
                raise RpcError("rpc error")
            if "result" not in parsed:
                raise EndpointRefused("invalid response")
            return parsed["result"]
    except urllib.error.HTTPError as e:
        code = e.code
        try:
            e.close()
        except Exception:
            pass
        if code in (401, 403):
            raise AuthError("auth failed")
        raise


def endpoint_id(which, base, cert_sha256):
    """Stable non-secret identifier binding (endpoint, normalized URL, TLS peer
    leaf cert SHA-256).

    This identifies the verified TLS terminator and URL route. Because NZBGet's
    JSON-RPC API exposes no instance identifier or atomic precondition, each
    configured URL must be a dedicated single-instance route (direct NZBGet
    `SecureControl=yes` with a unique per-instance certificate, or an HTTPS
    reverse proxy route statically bound to one NZBGet backend).
    """
    if not isinstance(cert_sha256, str) or not _CERT_SHA256_RE.fullmatch(cert_sha256):
        raise EndpointRefused("missing server certificate")
    norm = base.rstrip("/") if isinstance(base, str) else ""
    return hashlib.sha256(("%s\0%s\0%s" % (which, norm, cert_sha256)).encode("utf-8")).hexdigest()[:32]


def _endpoint_order(cfg, timeout=None):
    lan = cfg.get("url") or None
    public = cfg.get("public_url") or None
    state = _load_json(ENDPOINT_FILE, {})
    sticky_public = _is_sticky_public(state)
    prefer_public = (_LAST_ENDPOINT == "public") or (_LAST_ENDPOINT is None and sticky_public)

    lan_tmo = timeout if timeout is not None else LAN_TIMEOUT
    pub_tmo = timeout if timeout is not None else PUBLIC_TIMEOUT

    raw_order = []
    if prefer_public and public:
        raw_order.append(("public", public, pub_tmo))
        if lan:
            raw_order.append(("lan", lan, lan_tmo))
    else:
        if lan:
            raw_order.append(("lan", lan, lan_tmo))
        if public:
            raw_order.append(("public", public, pub_tmo))

    order = []
    seen = set()
    for which, base, tmo in raw_order:
        key = base.rstrip("/") if isinstance(base, str) else base
        if key in seen:
            continue
        seen.add(key)
        order.append((which, base, tmo))

    return order, state, sticky_public


def poll(cfg, deadline=None):
    """Fetch a (status, groups, endpoint, base, endpoint_id) snapshot from one
    verified TLS endpoint and peer leaf certificate.

    If `cert_sha256` (for `url`) or `public_cert_sha256` (for `public_url`) is
    configured, even the initial `status` handshake verifies that expected leaf
    certificate SHA-256 before credentials are transmitted (across fresh polls
    and automatic 10-minute LAN re-probes). Otherwise, `status` verifies system
    CA trust and hostname before sending credentials, and `listgroups` (when
    busy) pins its connection to that poll's observed `endpoint_id`.

    If `status` or `listgroups` fails with a transport or HTTP error on the
    first endpoint, its partial result is discarded and the fallback endpoint is
    queried fresh. Any leaf-certificate mismatch raises
    `EndpointRefused("endpoint changed")` inside `connect()` before credentials
    are sent and fails closed immediately. Single-instance consistency requires
    each configured URL to be a dedicated single-instance route (NZBGet's
    JSON-RPC API has no instance identifier behind a backend-switching proxy).
    """
    global _LAST_ENDPOINT
    order, state, sticky_public = _endpoint_order(cfg)
    if not order:
        raise RuntimeError("no endpoint configured")

    last = None
    for which, base, tmo in order:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise last if (last is not None and is_timeout_error(last)) else TimeoutError("timed out")
            status_tmo = min(tmo, rem)
        else:
            status_tmo = tmo

        try:
            cert_info = {}
            status = _post(
                which, base, cfg, "status", None, status_tmo,
                deadline=deadline, cert_info=cert_info,
            )
            if not isinstance(status, dict):
                raise EndpointRefused("invalid response")
            eid = cert_info.get("endpoint_id")
            if not isinstance(eid, str) or not _ENDPOINT_ID_RE.fullmatch(eid):
                raise EndpointRefused("missing server certificate")

            # Only fetch the queue when there is one. An idle NZBGet is the
            # common case and does not need a second round trip to confirm it
            # is empty.
            busy = (
                _safe_float(status.get("RemainingSizeMB")) > 0
                or _safe_int(status.get("PostJobCount")) > 0
                or _safe_int(status.get("UrlCount")) > 0
            )
            if busy:
                if deadline is not None:
                    rem2 = deadline - time.monotonic()
                    if rem2 <= 0:
                        raise TimeoutError("timed out")
                    groups_tmo = min(tmo, rem2)
                else:
                    groups_tmo = tmo
                groups = _post(
                    which, base, cfg, "listgroups", None, groups_tmo,
                    deadline=deadline, expected_endpoint_id=eid,
                )
                if not isinstance(groups, list):
                    raise EndpointRefused("invalid response")
            else:
                groups = []

            _LAST_ENDPOINT = which
            if which != state.get("which") or (which == "public" and not sticky_public):
                _save_json(ENDPOINT_FILE, {"which": which, "since": time.time()})
            return status, groups, which, base, eid
        except (AuthError, EndpointRefused, RpcError, ValueError):
            raise  # auth, policy, invalid payload, config, or JSON-RPC error; never fail over
        except Exception as e:
            last = e

    if sticky_public:
        _save_json(ENDPOINT_FILE, {})

    raise last or RuntimeError("no endpoint configured")


def rpc(
    cfg,
    method,
    params=None,
    timeout=None,
    deadline=None,
    *,
    idempotent=False,
    endpoint=None,
    expected_endpoint_id=None,
):
    """Call NZBGet, preferring the LAN address and falling back to the public one.

    Tries at most one attempt per unique configured endpoint in a single
    non-recursive pass, bounded by one monotonic deadline. The endpoint choice
    is cached on disk as an optimisation, never required for termination.

    When `endpoint` ("lan" or "public") is specified, the call is strictly
    pinned to that configured endpoint AND requires `expected_endpoint_id`
    (verified against the TLS leaf certificate SHA-256 inside connect() before
    any HTTP bytes or credentials are sent, alongside any configured
    `cert_sha256` / `public_cert_sha256` pin): endpoint selection state is
    ignored, failover is disabled even for pre-send failures, and `endpoint.json`
    is not modified. On a dedicated single-instance route, this keeps UI actions
    bound to the verified TLS peer and route the user saw; because NZBGet's
    JSON-RPC API has no server-side instance precondition, reverse proxies must
    not switch NZBGet backends behind the same route/certificate.

    Otherwise, by default (`idempotent=False`), failover is permitted only when
    an attempt is proven to have failed during DNS/TCP/TLS connect before any
    HTTP request bytes were written to the socket; once transmission begins,
    any transport, timeout, or HTTP failure stops immediately so state-changing
    commands are never replayed to the second address.
    """
    global _LAST_ENDPOINT
    pinned = endpoint is not None
    if pinned:
        if endpoint not in ("lan", "public"):
            raise EndpointRefused("invalid endpoint")
        if (
            not isinstance(expected_endpoint_id, str)
            or not _ENDPOINT_ID_RE.fullmatch(expected_endpoint_id)
        ):
            raise EndpointRefused("invalid endpoint")
        base = (cfg.get("url") if endpoint == "lan" else cfg.get("public_url")) or None
        if not base:
            raise EndpointRefused("endpoint not configured")
        tmo = timeout if timeout is not None else (LAN_TIMEOUT if endpoint == "lan" else PUBLIC_TIMEOUT)
        order = [(endpoint, base, tmo)]
        state = {}
        sticky_public = False
    else:
        if expected_endpoint_id is not None:
            raise EndpointRefused("invalid endpoint")
        order, state, sticky_public = _endpoint_order(cfg, timeout=timeout)
        if not order:
            raise RuntimeError("no endpoint configured")

    last = None
    for which, base, tmo in order:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise last if (last is not None and is_timeout_error(last)) else TimeoutError("timed out")
            attempt_tmo = min(tmo, rem)
        else:
            attempt_tmo = tmo
        tx_state = {"connecting": False, "sent": False}
        try:
            result = _post(
                which, base, cfg, method, params, attempt_tmo,
                deadline=deadline, tx_state=tx_state,
                expected_endpoint_id=expected_endpoint_id if pinned else None,
            )
            _LAST_ENDPOINT = which
            if not pinned and (which != state.get("which") or (which == "public" and not sticky_public)):
                _save_json(ENDPOINT_FILE, {"which": which, "since": time.time()})
            return result
        except (AuthError, EndpointRefused, RpcError, ValueError):
            raise  # auth, policy, config, or JSON-RPC error; never fail over
        except Exception as e:
            if pinned or not idempotent:
                # Fail closed for pinned or state-changing requests: pinned
                # calls never fail over; unpinned writes only fail over when
                # the failure happened during connect/DNS/TLS before any HTTP
                # request bytes were written to the socket.
                can_failover = (
                    not pinned
                    and tx_state["connecting"]
                    and not tx_state["sent"]
                    and not isinstance(e, urllib.error.HTTPError)
                )
                if not can_failover:
                    if isinstance(e, urllib.error.HTTPError) or is_timeout_error(e):
                        raise
                    if tx_state["sent"]:
                        raise ResponseFailed("response failed") from e
                    raise
            last = e

    if sticky_public:
        _save_json(ENDPOINT_FILE, {})

    raise last or RuntimeError("no endpoint configured")


def current_endpoint():
    if _LAST_ENDPOINT in ("lan", "public"):
        return _LAST_ENDPOINT
    which = _load_json(ENDPOINT_FILE, {}).get("which")
    return which if which in ("lan", "public") else "lan"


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
