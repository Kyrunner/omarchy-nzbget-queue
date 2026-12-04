# NZBGet Queue

Omarchy bar widget showing NZBGet's live download speed, with the queue,
pause/resume and a speed limit in the popup.

Hidden entirely while nothing is downloading.

![NZBGet Queue in the Omarchy bar](preview.png)

## Install

```bash
omarchy plugin add https://github.com/Kyrunner/omarchy-nzbget-queue.git --enable
```

## Setup

Create `~/.config/omarchy-nzbget/config.json`:

```json
{
  "url": "https://nzbget.home.arpa:6791",
  "public_url": "",
  "user": "nzbget-control-username",
  "password": "nzbget-control-password"
}
```

`chmod 600` it — those credentials can pause and reconfigure your downloader.

| Key | Meaning |
|-----|---------|
| `url` | LAN (or local/tunneled) address. Always tried first. Must be a dedicated single-instance `https://` route with valid TLS certificate verification — either NZBGet's own TLS listener (`SecureControl=yes` with a unique per-instance certificate, installing any private CA in the system trust store) or an HTTPS reverse proxy route statically mapped to one fixed NZBGet instance (never a multi-backend, load-balanced, or dynamically switched proxy route). Plain `http://` is refused everywhere (including loopback) so a local tunnel whose destination changes can never receive Basic-auth credentials over plain HTTP or look indistinguishable from the original peer. Must not include embedded credentials, query strings, or fragments. |
| `public_url` | Optional. Used only when `url` is unreachable, so the widget keeps working away from home. Must also be a dedicated single-instance `https://` route. On both endpoints, TLS certificates are verified, follow-up requests bind to the verified TLS leaf certificate SHA-256 across multi-RPC polls and pinned control actions, proxies and redirects are refused, every request phase (DNS, connect, TLS handshake, headers, body) shares one monotonic deadline, and replies over 4 MiB are dropped. Leave `""` if NZBGet has no public address. |
| `cert_sha256` | Optional. Expected SHA-256 fingerprint (64 hex chars, with or without `:` separators) of the `url` peer TLS leaf certificate. When set, every poll, automatic 10-minute LAN re-probe, and control action verifies that exact leaf certificate inside `connect()` before sending Basic-auth credentials or JSON-RPC bytes. Omit or leave `""` to rely on system CA + hostname verification for each new poll's first request (with leaf-certificate pinning across `status`→`listgroups` and pinned UI controls). |
| `public_cert_sha256` | Optional. Same as `cert_sha256`, for `public_url`. |
| `user` / `password` | NZBGet's ControlUsername / ControlPassword, sent as HTTP Basic auth. Use distinct credentials per NZBGet instance if you run more than one. |

### Away from home

With `public_url` set, the LAN address is tried first and the public one only on
failure. That order matters: at 3s polling this widget makes ~28,800 requests a
day, and pointing that at a public edge with a rate limiter or an IP-ban daemon
is a good way to get banned from your own server.

The choice is remembered in `~/.local/state/omarchy-nzbget/endpoint.json`,
because `backend.sh` runs as a fresh process on every poll and would otherwise
pay a LAN timeout on every one while you are away. After a fallback it stays on
the public endpoint for 10 minutes, then re-probes the LAN — so coming home
restores the fast path on its own. Because both `url` and `public_url` require
verified `https://`, every new poll and 10-minute LAN re-probe verifies TLS CA
trust and hostname before any credentials are sent (falling back cleanly if an
untrusted or unreachable peer answers on a foreign network). By default, each
new poll establishes its leaf-certificate pin from that poll's `status`
handshake — it does not check a remembered leaf pin across separate polls or
re-probes unless `cert_sha256` (or `public_cert_sha256`) is set in
`config.json`. Setting `cert_sha256` / `public_cert_sha256` enforces expected
peer leaf-certificate verification inside `connect()` before credentials are
transmitted on every poll, re-probe, and control action (failing closed with
`endpoint changed` if a trusted-CA replacement presents a different leaf). Each
configured URL must be a dedicated single-instance route — either NZBGet's
direct TLS listener (`SecureControl=yes` with a unique per-instance certificate)
or an HTTPS reverse proxy route statically dedicated to one NZBGet backend
(multi-backend or dynamically switched reverse proxies are unsupported). The
popup shows `remote` while on the public path.

Bad credentials are never failed over to the public endpoint. Retrying a wrong
password against your own public edge is a good way to get banned by it.

Each poll computes a 32-hex `endpoint_id` digest over `(endpoint, normalized URL,
leaf TLS certificate SHA-256)` from the `status` handshake and pins `listgroups`
(when the queue is busy) to that exact certificate digest right after the TLS
handshake before sending credentials or RPC bytes, so if a tunnel or TLS
endpoint swaps certificates between `status` and `listgroups`, the poll fails
closed (`endpoint changed`) instead of mixing two endpoints' state.
State-changing commands (`pause`, `resume`, `limit`) triggered from the popup
pass both `--endpoint` and `--endpoint-id` from the last successful poll: if the
connection drops, the config URL or configured `cert_sha256` changes, or the
peer's TLS certificate changes before the click lands, the command fails closed
in `connect()` before any credentials or RPC bytes are transmitted. Direct CLI
calls without `--endpoint` still verify any configured `cert_sha256` /
`public_cert_sha256` pin pre-send, and only fail over if the first endpoint
could not be connected to (DNS, TCP, or TLS handshake) before any request bytes
were sent; once a write has been transmitted, a response timeout, dropped
connection, or HTTP error stops immediately instead of resending the command to
the other address.

Note the TLS trust boundary: `endpoint_id` and `cert_sha256` authenticate the
TLS terminator and URL route. Because NZBGet's JSON-RPC API (`status`,
`listgroups`, `pausedownload`, `resumedownload`, `rate`) exposes no server
instance ID or atomic precondition, TLS leaf pinning cannot detect a reverse
proxy that dynamically switches upstream NZBGet instances behind the same TLS
certificate. Keeping polls and controls bound to one NZBGet instance therefore
requires a dedicated single-instance route (direct `SecureControl=yes` with a
unique per-instance certificate, or a statically mapped 1:1 reverse proxy
route), with distinct `ControlUsername`/`ControlPassword` per instance as
defense in depth.

Each poll fetches `status` and (when busy) `listgroups` from the same endpoint
and verified TLS peer certificate: if `listgroups` fails with a transport or
HTTP error on the first endpoint, its `status` is discarded and both calls are
retried fresh on the fallback endpoint so the displayed state and `remote` label
never mix two endpoints, whereas a peer certificate mismatch fails closed
immediately (`endpoint changed`).

Without a `public_url`, leaving the house makes NZBGet unreachable by
definition, and a red `!` saying so tells you nothing you can act on. So that
one case hides from the bar instead (setting **Hide from the bar when away from
home**, on by default). It is deliberately narrow: NZBGet down while you are at
home, or a configured public address that also fails, is a real fault and still
shows as broken. Turn the setting off to see the fault in every case.

The username and password are NZBGet's **Settings → Security →
ControlUsername / ControlPassword**, sent as HTTP Basic auth. NZBGet ships with
defaults (`nzbget` / `tegbzn6789`); if yours still accepts them, change them
before exposing this or anything else to your network.

## Using it

| | |
|---|---|
| Bar | NZBGet mark with the current rate, e.g. `↓ 12.4 MB/s`. Hidden when idle. |
| Bar, `paused` | Mark dimmed, with the word — you paused it, nothing is broken |
| Bar, `processing` | Downloading finished; NZBGet is unpacking or repairing |
| Bar, red `!` | Something has been wrong for 45s straight; the popup names it. Off the home LAN with no `public_url`, the widget hides instead — see *Away from home*. |
| Click | Show the queue |
| ⏸ / ▶ | Pause or resume all downloading |
| `off` `10` `5` `1 MB/s` | Speed limit presets |
| `Space` in popup | Pause / resume |
| Middle-click | Refresh now |
| `r` in popup | Refresh now |
| `Esc` | Close |

## What it shows, and what it refuses to invent

Each queued item gets a progress bar, percentage, transferred and total size, and
its state in plain words — NZBGet's raw `LOADING_PARS` and `VERIFYING_REPAIRED`
say nothing useful to someone watching a download, so they read as `checking` and
`verifying repair`.

**ETA only appears where it means something.** NZBGet reports sizes, not
estimates, so the ETA is computed from the current rate. That makes it honest for
the item actually downloading and meaningless for anything queued behind it —
which would have to guess at everything ahead of it — so queued items simply have
no ETA rather than a confident-looking fiction.

For the same reason, a paused queue shows no ETA at all, and post-processing
shows `processing` rather than `↓ 0 B/s`, which reads as broken when NZBGet is in
fact busy unpacking.

The popup renders at most 50 queue items (showing `+N more in queue` when the
queue is longer) and caps every item name, category, status, and metric field
before formatting and rendering so a large or malformed server reply cannot
stall the shared shell.

## Polling

3s while something is downloading, backing off to 15s when the queue is empty.
A speed readout needs a few seconds to feel live, but an idle NZBGet does not
deserve a wakeup every 3s on a laptop. A failing poll retries at 3s too — the
component never backs off slower than the plugin's own steady interval.

The queue itself is only fetched when `status` says there is one, so an idle
poll is a single small request.

A failure is silent until it has lasted 45 seconds. Inside that window the widget
keeps showing the last known rate, unmarked — nothing on the bar or in the popup
flags it as stale yet; if it has nothing yet — the usual case at boot, since the
bar starts before WiFi associates — it stays hidden rather than appearing just to
say it is broken. Only 45s of *continuous* failure earns the red `!`, marks the
popup last-known, and one good poll clears it.

## Dependencies

| | |
|---|---|
| NZBGet | Developed against **26.2**. Uses only the standard JSON-RPC API. |
| `bash`, `python3` | Standard library only — nothing to `pip install`. |

The bar icon is an SVG, needing `qt6-svg` — already a hard dependency of
`quickshell`.

## Removing it

```bash
omarchy plugin remove ky.nzbget-queue
rm -rf ~/.config/omarchy-nzbget ~/.local/state/omarchy-nzbget
```

The plugin only ever writes `~/.local/state/omarchy-nzbget/endpoint.json`, which
records which address last worked. It reads its config and never edits it.

## Debugging

`backend.sh` is the whole network surface, so it can be run over SSH:

```bash
./backend.sh                                            # rate, queue and disk, as JSON
./backend.sh pause [--endpoint lan|public --endpoint-id <id>]
./backend.sh resume [--endpoint lan|public --endpoint-id <id>]
./backend.sh limit 5120 [--endpoint lan|public --endpoint-id <id>]   # KB/s; 0 = unlimited
```

Delete `~/.local/state/omarchy-nzbget/endpoint.json` to force a LAN re-probe.

`bash poll-output.test.sh` checks what the poll reports when nothing answers,
including the `has_public` flag the bar uses to tell "away from home" from
"broken".

`bash endpoint-safety.test.sh` proves where the credentials may go: never over
plain HTTP (including loopback and RFC 1918 private LAN IPs), never to an
untrusted TLS peer, never to a peer whose TLS certificate identity changed
(`endpoint changed`), never along a redirect, and never into a reply larger than
4 MiB. It runs over real TLS against local stub servers.

`bash state-write-safety.test.sh` proves what the state writes refuse to do: a
symlink planted at the temp name is never followed, a symlinked state file is
never read through, and a state directory other accounts can write is refused
outright rather than written to.

`bash plain-text.test.sh` proves every Text element in every `.qml` file sets
`textFormat: Text.PlainText`, so a download name or status from the server is
always drawn as text and never interpreted as markup.

`python3 -B queue-bounds.test.py` and `node QueueBounds.test.js` prove that
large or malformed queues are capped to 50 items and bounded single-line fields
both in `nzbget.py` before formatting and in QML (`QueueBounds.js`,
`NzbgetService.qml`, `Panel.qml`) before rendering.

`python3 -B hardening.test.py` proves total wall-clock deadlines across slow
DNS, stalled TLS handshakes, and trickled headers/bodies, non-recursive
single-pass failover when the state directory is unwritable, single-endpoint
poll consistency across `status` and `listgroups`, pinned control endpoint
targeting (no endpoint re-selection or failover on connection/config changes),
no post-send failover on unpinned state-changing control commands, JSON-RPC
error and control result verification, strict CLI/config/URL validation, and
clean `SIGTERM` timeout reporting.

`bash license.test.sh` verifies that both the project's MIT `LICENSE` and the
bundled Apache-2.0 license text for `nzbget.svg` (`LICENSES/Apache-2.0.txt`)
are present and referenced in `README.md`.

Failures are distinct on purpose — `not configured`, `bad config`,
`auth failed`, `unreachable`, `timed out`, `response failed`, `http <code>`,
`public_url must be https`, `url must be https`,
`invalid url`, `invalid endpoint`, `invalid cert pin`, `endpoint not configured`,
`endpoint changed`, `missing server certificate`, `response too large`, `invalid response`,
`command rejected` — because a dead downloader and an idle one must never look
the same.

## Design

See [DESIGN.md](DESIGN.md) for why the formatting lives in Python rather than
QML, and why the bar item is built from a Row instead of the usual bar button.

## Icons

`nzbget.svg` is from [dashboard-icons](https://github.com/homarr-labs/dashboard-icons)
(Bjorn Lammers, Meier Lukas, Thomas Camlong, and Homarr Labs), redistributed
under the [Apache License, Version 2.0](LICENSES/Apache-2.0.txt) — the same
source as the author's other Omarchy plugins. The rest of this plugin is
licensed under the [MIT License](LICENSE).

## Preview image

`preview.png` is a real session with the release name replaced by
*Night of the Living Dead* (1968), which is public domain in the US — its
original release prints omitted the copyright notice. Every other value in it
(speed, progress, sizes, free space) is unaltered.
