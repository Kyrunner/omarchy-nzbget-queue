#!/usr/bin/env bash
# Where the NZBGet credentials may go, and what reply the plugin will parse.
#
#   bash endpoint-safety.test.sh
#
# Runs against stub JSON-RPC servers on localhost, so it needs no real NZBGet and
# no credentials. Proves where the Basic-auth credentials may go: never over
# plain HTTP to any non-loopback address (including RFC 1918 private LAN IPs),
# never to a plain-HTTP public address, never to an untrusted TLS or plain-HTTP
# peer during an automatic LAN re-probe, never along a redirect, and never into
# a reply larger than 4 MiB. Each stub records the Authorization header it
# received, which is the only way to prove where the credentials actually went.
set -u

PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'kill ${STUB_PID:-} 2>/dev/null; rm -rf "$WORK"' EXIT
export XDG_STATE_HOME="$WORK/state"   # keep the endpoint memory out of the real one

PORT="${NZBGET_TEST_PORT:-8793}"
TLS_PORT=$((PORT + 30)); REDIR_PORT=$((PORT + 31)); CATCH_PORT=$((PORT + 32)); BIG_PORT=$((PORT + 33)); ROGUE_PORT=$((PORT + 34))
GOOD_AUTH="Basic dTpw"                # u:p
export STUB_AUTH="$GOOD_AUTH" STUB_LOG="$WORK/seen-auth.txt" CATCH_LOG="$WORK/caught-auth.txt" ROGUE_LOG="$WORK/rogue-auth.txt"
export STUB_PORT="$PORT" TLS_PORT REDIR_PORT CATCH_PORT BIG_PORT ROGUE_PORT

# The TLS cert is self-signed for 127.0.0.1 and trusted through SSL_CERT_FILE, so
# the HTTPS paths run over real TLS rather than being faked. A second untrusted
# cert simulates a different device on an overlapping LAN during a re-probe.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -keyout "$WORK/rogue-key.pem" -out "$WORK/rogue-cert.pem" >/dev/null 2>&1
export SSL_CERT_FILE="$WORK/cert.pem" STUB_CERT="$WORK/cert.pem" STUB_CERTKEY="$WORK/key.pem"
export ROGUE_CERT="$WORK/rogue-cert.pem" ROGUE_CERTKEY="$WORK/rogue-key.pem"

python3 - <<'PY' &
import http.server, json, os, ssl, threading
AUTH = os.environ["STUB_AUTH"]; LOG = os.environ["STUB_LOG"]; CATCH_LOG = os.environ["CATCH_LOG"]; ROGUE_LOG = os.environ["ROGUE_LOG"]
IDLE = {"DownloadRate": 0, "RemainingSizeMB": 0, "PostJobCount": 0, "UrlCount": 0,
        "DownloadPaused": False, "ServerPaused": False, "FreeDiskSpaceMB": 1024}


def reply(h, code, obj=None, raw=None):
    body = raw if raw is not None else json.dumps(obj).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


def rpc_result(h):
    n = int(h.headers.get("Content-Length") or 0)
    method = (json.loads(h.rfile.read(n) or b"{}")).get("method")
    return IDLE if method == "status" else ([] if method == "listgroups" else True)


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        got = self.headers.get("Authorization", "")
        with open(LOG, "w") as f:
            f.write(got)
        if got != AUTH:
            return reply(self, 401, {})
        reply(self, 200, {"result": rpc_result(self)})

    def log_message(self, *a):
        pass


class Redirect(H):
    def do_POST(self):
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:%s%s" % (os.environ["CATCH_PORT"], self.path))
        self.send_header("Content-Length", "0")
        self.end_headers()


class Catch(H):
    # urllib turns a redirected POST into a GET, so the catcher must answer both --
    # a catcher that 501s a GET never records the header and passes by accident.
    def do_POST(self):
        with open(CATCH_LOG, "w") as f:
            f.write(self.headers.get("Authorization", ""))
        reply(self, 200, {"result": rpc_result(self)})

    def do_GET(self):
        with open(CATCH_LOG, "w") as f:
            f.write(self.headers.get("Authorization", ""))
        reply(self, 200, {"result": IDLE})


class Big(H):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            reply(self, 200, raw=b'{"result": {}, "pad": "' + b"x" * (5 * 1024 * 1024) + b'"}')
        except OSError:
            pass


class Rogue(H):
    def do_POST(self):
        with open(ROGUE_LOG, "w") as f:
            f.write(self.headers.get("Authorization", ""))
        reply(self, 200, {"result": rpc_result(self)})


def serve(port, handler, tls=False, cert=None, key=None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert or os.environ["STUB_CERT"], key or os.environ["STUB_CERTKEY"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


serve(os.environ["STUB_PORT"], H)
serve(os.environ["TLS_PORT"], H, tls=True)
serve(os.environ["REDIR_PORT"], Redirect)
serve(os.environ["CATCH_PORT"], Catch)
serve(os.environ["BIG_PORT"], Big)
serve(os.environ["ROGUE_PORT"], Rogue, tls=True, cert=os.environ["ROGUE_CERT"], key=os.environ["ROGUE_CERTKEY"])
threading.Event().wait()
PY
STUB_PID=$!

for p in "$PORT" "$TLS_PORT" "$REDIR_PORT" "$CATCH_PORT" "$BIG_PORT" "$ROGUE_PORT"; do
  for _ in $(seq 30); do
    (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break
    read -r -t 0.1 < /dev/zero 2>/dev/null || true
  done
done

pass=0
fail=0

run() { # name, expected-substring, config-json, [backend args...]
  local name="$1" want="$2" cfg="$3" out
  shift 3
  rm -f "$STUB_LOG"
  printf '%s' "$cfg" >"$WORK/config.json"
  out=$(OMARCHY_NZBGET_CONFIG="$WORK/config.json" "$PLUGIN/backend.sh" "$@" 2>&1)
  if [[ "$out" == *"$want"* ]]; then
    pass=$((pass + 1)); printf '  ok    %s\n' "$name"
  else
    fail=$((fail + 1)); printf '  FAIL  %s\n        want %s\n        got  %s\n' "$name" "$want" "$out"
  fi
}

# Nothing listens on port 1, so the LAN address fails fast and deterministically.
DEAD="http://127.0.0.1:1"
U="http://127.0.0.1:$PORT"
UT="https://127.0.0.1:$TLS_PORT"
UR="http://127.0.0.1:$REDIR_PORT"
UB="http://127.0.0.1:$BIG_PORT"
UROGUE="https://127.0.0.1:$ROGUE_PORT"
ENDPOINT="$WORK/state/omarchy-nzbget/endpoint.json"
CREDS='"user":"u","password":"p"'
MSG_LOOPBACK='"error": "url must be https unless it is loopback"'

echo "the public address over HTTPS still works:"
rm -f "$ENDPOINT"
run "LAN dead, https public_url answers" '"endpoint": "public"' "{\"url\":\"$DEAD\",\"public_url\":\"$UT\",$CREDS}"
rm -f "$ENDPOINT"   # the public choice above is sticky for 10 minutes
run "LAN alive is reported as lan"       '"endpoint": "lan"'    "{\"url\":\"$U\",\"public_url\":\"$UT\",$CREDS}"

echo "public address safety:"
rm -f "$ENDPOINT"
run "an http:// public_url is refused" '"error": "public_url must be https"' "{\"url\":\"$DEAD\",\"public_url\":\"$U\",$CREDS}"
if [ ! -e "$STUB_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the credentials were never sent to the plain-HTTP public address"
else
  fail=$((fail + 1)); echo "  FAIL  the credentials reached a plain-HTTP public address"
fi
rm -f "$ENDPOINT" "$CATCH_LOG"
run "a redirect is refused, not followed" '"error": "http 302"' "{\"url\":\"$UR\",$CREDS}"
run "a control refuses a redirect too"    '"error": "http 302"' "{\"url\":\"$UR\",$CREDS}" pause
if [ ! -e "$CATCH_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    the redirect target never received the credentials"
else
  fail=$((fail + 1)); echo "  FAIL  the redirect target received the credentials: '$(cat "$CATCH_LOG")'"
fi
rm -f "$ENDPOINT"
run "an oversized response is refused" '"error": "response too large"' "{\"url\":\"$UB\",$CREDS}"

echo "LAN address HTTPS / loopback-only safety:"
rm -f "$ENDPOINT"
run "an RFC 1918 10/8 literal IP over http:// is refused"        "$MSG_LOOPBACK" "{\"url\":\"http://10.0.0.10:6789\",$CREDS}"
run "an RFC 1918 172.16/12 literal IP over http:// is refused"   "$MSG_LOOPBACK" "{\"url\":\"http://172.16.0.10:6789\",$CREDS}"
run "an RFC 1918 192.168/16 literal IP over http:// is refused"  "$MSG_LOOPBACK" "{\"url\":\"http://192.168.50.10:6789\",$CREDS}"
run "an IPv6 ULA literal IP over http:// is refused"             "$MSG_LOOPBACK" "{\"url\":\"http://[fd00::10]:6789\",$CREDS}"
run "a CGNAT literal IP over http:// is refused"                 "$MSG_LOOPBACK" "{\"url\":\"http://100.64.0.10:6789\",$CREDS}"
run "a link-local literal IP over http:// is refused"            "$MSG_LOOPBACK" "{\"url\":\"http://169.254.1.10:6789\",$CREDS}"
run "a public literal IP in url over http:// is refused"         "$MSG_LOOPBACK" "{\"url\":\"http://203.0.113.10:6789\",$CREDS}"
run "a control refuses an RFC 1918 literal IP over http://"      "$MSG_LOOPBACK" "{\"url\":\"http://10.0.0.10:6789\",$CREDS}" pause
run "a control refuses a public literal IP over http://"         "$MSG_LOOPBACK" "{\"url\":\"http://8.8.8.8:6789\",$CREDS}" pause
run "a non-http scheme in url is refused"                        "$MSG_LOOPBACK" "{\"url\":\"file:///etc/passwd\",$CREDS}"
run "a refused plain-HTTP LAN url does not silently fail over"   "$MSG_LOOPBACK" "{\"url\":\"http://10.0.0.10:6789\",\"public_url\":\"$UT\",$CREDS}"
if [ ! -e "$STUB_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    refused plain-HTTP LAN url never silently hammered public_url"
else
  fail=$((fail + 1)); echo "  FAIL  refused plain-HTTP LAN url failed over to public_url"
fi
run "an https:// url is accepted" '"ok": true' "{\"url\":\"$UT\",$CREDS}"

echo "automatic LAN re-probe safety:"
mkdir -p "$(dirname "$ENDPOINT")"
printf '{"which":"public","since":0}' >"$ENDPOINT"
rm -f "$ROGUE_LOG"
run "stale re-probe against untrusted TLS LAN falls back to public" '"endpoint": "public"' "{\"url\":\"$UROGUE\",\"public_url\":\"$UT\",$CREDS}"
if [ ! -e "$ROGUE_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    untrusted TLS LAN endpoint never received the credentials"
else
  fail=$((fail + 1)); echo "  FAIL  untrusted TLS LAN endpoint received credentials: '$(cat "$ROGUE_LOG")'"
fi

printf '{"which":"public","since":0}' >"$ENDPOINT"
rm -f "$CATCH_LOG"
run "stale re-probe against plain-HTTP server on https:// LAN falls back to public" '"endpoint": "public"' "{\"url\":\"https://127.0.0.1:$CATCH_PORT\",\"public_url\":\"$UT\",$CREDS}"
if [ ! -e "$CATCH_LOG" ]; then
  pass=$((pass + 1)); echo "  ok    plain-HTTP server on https:// LAN port never received the credentials"
else
  fail=$((fail + 1)); echo "  FAIL  plain-HTTP server on https:// LAN port received credentials: '$(cat "$CATCH_LOG")'"
fi

printf '{"which":"public","since":0}' >"$ENDPOINT"
run "stale re-probe refuses plain-HTTP RFC 1918 LAN url" "$MSG_LOOPBACK" "{\"url\":\"http://10.0.0.10:6789\",\"public_url\":\"$UT\",$CREDS}"

if python3 - "$PLUGIN" "$PORT" "$STUB_LOG" <<'PY'
import os, socket, sys
sys.path.insert(0, sys.argv[1])
port = int(sys.argv[2])
seen_log = sys.argv[3]
import nzbget

orig = socket.getaddrinfo
cfg = {"user": "u", "password": "p"}

def expect_refused(fake_infos, label):
    if os.path.exists(seen_log):
        os.unlink(seen_log)
    socket.getaddrinfo = lambda h, p, *a, **kw: fake_infos
    try:
        try:
            nzbget._post("lan", "http://box.local:%d" % port, cfg, "status", None, 2.0)
            raise AssertionError("%s: expected EndpointRefused" % label)
        except nzbget.EndpointRefused:
            pass
        assert not os.path.exists(seen_log), "%s: credentials were sent!" % label
    finally:
        socket.getaddrinfo = orig

expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.10", port))], "RFC 1918 10/8 DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.16.0.10", port))], "RFC 1918 172.16/12 DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.50.10", port))], "RFC 1918 192.168/16 DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.10", port))], "CGNAT DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.1.10", port))], "link-local DNS")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00::10", port, 0, 0))], "IPv6 ULA DNS")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::10", port, 0, 0))], "IPv6 link-local DNS")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", port))], "public DNS")
expect_refused([
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.10", port)),
], "mixed loopback+private DNS")
expect_refused([
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", port)),
], "mixed loopback+public DNS")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.10", port, 0, 0))], "ipv4-mapped private")
expect_refused([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:8.8.8.8", port, 0, 0))], "ipv4-mapped public")
expect_refused([(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("0.0.0.0", port))], "unspecified 0.0.0.0")

if os.path.exists(seen_log):
    os.unlink(seen_log)
socket.getaddrinfo = lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
try:
    res = nzbget._post("lan", "http://box.local:%d" % port, cfg, "status", None, 2.0)
    assert isinstance(res, dict)
    assert open(seen_log).read() == "Basic dTpw"
finally:
    socket.getaddrinfo = orig
PY
then
  pass=$((pass + 1)); echo "  ok    connection-level DNS loopback-only boundary enforced"
else
  fail=$((fail + 1)); echo "  FAIL  connection-level DNS loopback-only boundary check failed"
fi

echo
if [ "$fail" -eq 0 ]; then
  echo "endpoint safety: all $pass assertions passed"
else
  echo "endpoint safety: $fail of $((pass + fail)) failed"
fi
[ "$fail" -eq 0 ]
