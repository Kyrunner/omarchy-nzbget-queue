// Bounds and sanitises poll/action payloads and queue items before QML renders
// them. Pure on purpose (no Qt APIs) so the exact code path run by
// NzbgetService.qml and Panel.qml can be tested under node.
//
// Even though nzbget.py enforces the same caps before formatting, enforcing
// them again at the QML boundary ensures neither a malformed backend line nor
// a direct model assignment can expand into thousands of Repeater delegates or
// multi-kilobyte text layouts in the shared shell.

var MAX_PAYLOAD_CHARS = 262144
var MAX_ITEMS = 50
var MAX_NAME_LEN = 200
var MAX_CATEGORY_LEN = 64
var MAX_STATUS_LEN = 48
var MAX_METRIC_LEN = 32
var MAX_BAR_TEXT_LEN = 48
var MAX_ENDPOINT_LEN = 32
var MAX_ERROR_LEN = 160
var MAX_COUNT = 1000000000
var ENDPOINT_ID_RE = /^[0-9a-f]{16}$/

function clipText(value, maxLen) {
  if (typeof value !== "string" || maxLen <= 0) return ""
  // Slice before regex cleanup so an oversized string cannot stall the shell.
  var head = value.slice(0, Math.max(maxLen * 4, 256))
  var s = head.replace(/[\x00-\x1f\x7f\u2028\u2029]+/g, " ").replace(/\s+/g, " ").trim()
  if (s.length <= maxLen) return s
  if (maxLen === 1) return s.slice(0, 1)
  return s.slice(0, maxLen - 1).replace(/\s+$/, "") + "…"
}

function clampInt(value, min, max, fallback) {
  if (value === null || value === undefined || typeof value === "boolean" || value === "") {
    return fallback
  }
  var n = Number(value)
  if (!isFinite(n)) return fallback
  n = Math.round(n)
  if (n < min) return min
  if (n > max) return max
  return n
}

function sanitizeItem(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null
  return {
    name: clipText(raw.name, MAX_NAME_LEN) || "unnamed",
    category: clipText(raw.category, MAX_CATEGORY_LEN),
    size_text: clipText(raw.size_text, MAX_METRIC_LEN),
    done_text: clipText(raw.done_text, MAX_METRIC_LEN),
    percent: clampInt(raw.percent, 0, 100, 0),
    status: clipText(raw.status, MAX_STATUS_LEN),
    active: !!raw.active,
    paused: !!raw.paused,
    eta_text: clipText(raw.eta_text, MAX_METRIC_LEN)
  }
}

function sanitizeItems(rawItems, limit) {
  var cap = (typeof limit === "number" && isFinite(limit) && limit > 0)
            ? Math.min(Math.floor(limit), MAX_ITEMS) : MAX_ITEMS
  if (!Array.isArray(rawItems)) return { items: [], dropped: 0 }
  var items = []
  var n = Math.min(rawItems.length, cap)
  for (var i = 0; i < n; i++) {
    var item = sanitizeItem(rawItems[i])
    if (item !== null) items.push(item)
  }
  var dropped = items.length > 0 ? Math.max(0, rawItems.length - cap) : 0
  return { items: items, dropped: dropped }
}

function parsePollPayload(rawText) {
  if (typeof rawText !== "string") return { ok: false, error: "no output" }
  if (rawText.length > MAX_PAYLOAD_CHARS) return { ok: false, error: "response too large" }
  var trimmed = rawText.trim()
  if (trimmed === "") return { ok: false, error: "no output" }
  var d
  try {
    d = JSON.parse(trimmed)
  } catch (e) {
    return { ok: false, error: "unparseable" }
  }
  if (!d || typeof d !== "object" || Array.isArray(d)) {
    return { ok: false, error: "unparseable" }
  }

  var hasPublic = typeof d.has_public === "boolean" ? d.has_public : undefined
  if (d.ok !== true) {
    var err = typeof d.error === "string" ? clipText(d.error, MAX_ERROR_LEN) : ""
    return { ok: false, error: err || "error", hasPublic: hasPublic }
  }

  var bounded = sanitizeItems(d.items, MAX_ITEMS)
  var backendTruncated = clampInt(d.truncated_count, 0, MAX_COUNT, 0)
  var truncatedCount = bounded.items.length > 0 ? Math.max(backendTruncated, bounded.dropped) : 0
  var backendCount = clampInt(d.count, 0, MAX_COUNT, bounded.items.length)
  var totalCount = bounded.items.length > 0
                   ? Math.max(backendCount, bounded.items.length + truncatedCount) : 0

  return {
    ok: true,
    error: "",
    hasPublic: hasPublic,
    barText: clipText(d.bar_text, MAX_BAR_TEXT_LEN),
    rateText: clipText(d.rate_text, MAX_METRIC_LEN) || "0 B/s",
    etaText: clipText(d.eta_text, MAX_METRIC_LEN),
    remainingText: clipText(d.remaining_text, MAX_METRIC_LEN),
    freeDiskText: clipText(d.free_disk_text, MAX_METRIC_LEN),
    limitKbps: clampInt(d.limit_kbps, 0, MAX_COUNT, 0),
    endpoint: clipText(d.endpoint, MAX_ENDPOINT_LEN),
    endpointId: typeof d.endpoint_id === "string" && ENDPOINT_ID_RE.test(d.endpoint_id)
                ? d.endpoint_id : "",
    paused: !!d.paused,
    postJobs: clampInt(d.post_jobs, 0, MAX_COUNT, 0),
    items: bounded.items,
    totalCount: totalCount,
    truncatedCount: truncatedCount
  }
}

function parseActionPayload(rawText) {
  if (typeof rawText !== "string") return { ok: false, error: "failed" }
  if (rawText.length > MAX_PAYLOAD_CHARS) return { ok: false, error: "response too large" }
  var trimmed = rawText.trim()
  if (trimmed === "") return { ok: false, error: "failed" }
  try {
    var d = JSON.parse(trimmed)
    if (d && typeof d === "object" && !Array.isArray(d)) {
      if (d.ok === true) return { ok: true, error: "" }
      var msg = typeof d.error === "string" ? clipText(d.error, MAX_ERROR_LEN) : ""
      return { ok: false, error: msg || "failed" }
    }
  } catch (e) {}
  return { ok: false, error: "failed" }
}

function buildActionArgs(args, endpoint, endpointId) {
  if (!Array.isArray(args) || args.length === 0) return null
  if (endpoint !== "lan" && endpoint !== "public") return null
  var out = args.slice()
  out.push("--endpoint", endpoint)
  if (typeof endpointId === "string" && ENDPOINT_ID_RE.test(endpointId)) {
    out.push("--endpoint-id", endpointId)
  }
  return out
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    MAX_PAYLOAD_CHARS: MAX_PAYLOAD_CHARS,
    MAX_ITEMS: MAX_ITEMS,
    MAX_NAME_LEN: MAX_NAME_LEN,
    MAX_CATEGORY_LEN: MAX_CATEGORY_LEN,
    MAX_STATUS_LEN: MAX_STATUS_LEN,
    MAX_METRIC_LEN: MAX_METRIC_LEN,
    MAX_BAR_TEXT_LEN: MAX_BAR_TEXT_LEN,
    MAX_ENDPOINT_LEN: MAX_ENDPOINT_LEN,
    MAX_ERROR_LEN: MAX_ERROR_LEN,
    clipText: clipText,
    clampInt: clampInt,
    sanitizeItem: sanitizeItem,
    sanitizeItems: sanitizeItems,
    parsePollPayload: parsePollPayload,
    parseActionPayload: parseActionPayload,
    buildActionArgs: buildActionArgs
  }
}
