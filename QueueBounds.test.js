const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
const B = require("./QueueBounds.js")

// clipText preserves normal strings and bounds + sanitises oversized/multiline input.
assert.equal(B.clipText("Sample.Release.001", B.MAX_NAME_LEN), "Sample.Release.001")
assert.equal(B.clipText("a\nb\tc\x00d\u2028e", 50), "a b c d e")
assert.equal(B.clipText(null, 50), "")
assert.equal(B.clipText({ huge: "x" }, 50), "")

const clipped = B.clipText("X".repeat(50000), B.MAX_NAME_LEN)
assert.equal(clipped.length, B.MAX_NAME_LEN)
assert.ok(clipped.endsWith("…"))

// sanitizeItem bounds every field, clamps percent, and drops extra properties.
const item = B.sanitizeItem({
  name: "Line1\n" + "N".repeat(2000),
  category: "Cat\t" + "C".repeat(500),
  size_text: "9".repeat(200),
  done_text: "8".repeat(200),
  percent: 999,
  status: "S".repeat(500),
  active: 1,
  paused: 0,
  eta_text: "E".repeat(200),
  extra: "Z".repeat(50000)
})
assert.equal(item.name.length, B.MAX_NAME_LEN)
assert.ok(!item.name.includes("\n"))
assert.equal(item.category.length, B.MAX_CATEGORY_LEN)
assert.equal(item.size_text.length, B.MAX_METRIC_LEN)
assert.equal(item.done_text.length, B.MAX_METRIC_LEN)
assert.equal(item.status.length, B.MAX_STATUS_LEN)
assert.equal(item.eta_text.length, B.MAX_METRIC_LEN)
assert.equal(item.percent, 100)
assert.equal(item.active, true)
assert.equal(item.paused, false)
assert.equal("extra" in item, false)

assert.equal(B.sanitizeItem({ name: "   ", percent: -25 }).name, "unnamed")
assert.equal(B.sanitizeItem({ name: "ok", percent: -25 }).percent, 0)
assert.equal(B.sanitizeItem({ name: "ok", percent: "NaN" }).percent, 0)
assert.equal(B.sanitizeItem("not-an-object"), null)
assert.equal(B.sanitizeItem([1, 2, 3]), null)

// sanitizeItems caps rows to MAX_ITEMS and reports dropped count.
const many = Array.from({ length: 2000 }, (_, i) => ({
  name: "Item-" + i,
  percent: 50,
  status: "queued"
}))
const bounded = B.sanitizeItems(many, B.MAX_ITEMS)
assert.equal(bounded.items.length, B.MAX_ITEMS)
assert.equal(bounded.dropped, 2000 - B.MAX_ITEMS)
assert.equal(bounded.items[0].name, "Item-0")
assert.equal(bounded.items[B.MAX_ITEMS - 1].name, "Item-" + (B.MAX_ITEMS - 1))

// An array of garbage elements yields zero items and zero dropped.
const garbage = B.sanitizeItems(Array.from({ length: 500 }, () => "bad"), B.MAX_ITEMS)
assert.equal(garbage.items.length, 0)
assert.equal(garbage.dropped, 0)

// parsePollPayload handles empty, malformed, oversized, error, and large ok payloads.
assert.deepEqual(B.parsePollPayload(""), { ok: false, error: "no output" })
assert.deepEqual(B.parsePollPayload("   \n"), { ok: false, error: "no output" })
assert.deepEqual(B.parsePollPayload("{broken"), { ok: false, error: "unparseable" })
assert.deepEqual(B.parsePollPayload("[]"), { ok: false, error: "unparseable" })
assert.deepEqual(
  B.parsePollPayload("x".repeat(B.MAX_PAYLOAD_CHARS + 1)),
  { ok: false, error: "response too large" }
)

const errParsed = B.parsePollPayload(JSON.stringify({
  ok: false,
  error: "boom\n" + "E".repeat(1000),
  has_public: true
}))
assert.equal(errParsed.ok, false)
assert.equal(errParsed.hasPublic, true)
assert.equal(errParsed.error.length, B.MAX_ERROR_LEN)
assert.ok(!errParsed.error.includes("\n"))

// Backend already capped at MAX_ITEMS with truncated_count > 0.
const preCapped = B.parsePollPayload(JSON.stringify({
  ok: true,
  bar_text: "↓ 12 MB/s",
  rate_text: "12 MB/s",
  eta_text: "4m 10s",
  remaining_text: "2.5 GB",
  free_disk_text: "100.0 GB",
  limit_kbps: 5120,
  endpoint: "lan",
  endpoint_id: "0123456789abcdef0123456789abcdef",
  paused: false,
  post_jobs: 0,
  count: 120,
  truncated_count: 70,
  items: many.slice(0, B.MAX_ITEMS)
}))
assert.equal(preCapped.ok, true)
assert.equal(preCapped.endpoint, "lan")
assert.equal(preCapped.endpointId, "0123456789abcdef0123456789abcdef")
assert.equal(preCapped.items.length, B.MAX_ITEMS)
assert.equal(preCapped.totalCount, 120)
assert.equal(preCapped.truncatedCount, 70)

// Malformed endpoint_id values (including 16-hex digests) are ignored cleanly.
for (const badId of ["", "short", "0123456789abcdef", "0123456789ABCDEF0123456789ABCDEF", "z".repeat(32), 123, null]) {
  const parsedBadId = B.parsePollPayload(JSON.stringify({
    ok: true,
    endpoint: "public",
    endpoint_id: badId,
    items: []
  }))
  assert.equal(parsedBadId.ok, true)
  assert.equal(parsedBadId.endpointId, "")
}

// buildActionArgs always pins actions to a valid displayed endpoint AND 32-hex endpoint_id.
assert.deepEqual(
  B.buildActionArgs(["pause"], "lan", "0123456789abcdef0123456789abcdef"),
  ["pause", "--endpoint", "lan", "--endpoint-id", "0123456789abcdef0123456789abcdef"]
)
assert.deepEqual(
  B.buildActionArgs(["limit", "5120"], "public", "fedcba9876543210fedcba9876543210"),
  ["limit", "5120", "--endpoint", "public", "--endpoint-id", "fedcba9876543210fedcba9876543210"]
)
assert.equal(B.buildActionArgs(["resume"], "lan", ""), null)
assert.equal(B.buildActionArgs(["resume"], "public", "not-a-valid-id"), null)
assert.equal(B.buildActionArgs(["resume"], "lan", "0123456789abcdef"), null)
assert.equal(B.buildActionArgs(["pause"], "", "0123456789abcdef0123456789abcdef"), null)
assert.equal(B.buildActionArgs(["pause"], "other", "0123456789abcdef0123456789abcdef"), null)
assert.equal(B.buildActionArgs([], "lan", "0123456789abcdef0123456789abcdef"), null)
assert.equal(B.buildActionArgs(null, "lan", "0123456789abcdef0123456789abcdef"), null)

// Uncapped payload within MAX_PAYLOAD_CHARS fed directly into QML is still
// capped at MAX_ITEMS and bounded per field.
const uncappedPayload = B.parsePollPayload(JSON.stringify({
  ok: true,
  bar_text: "B".repeat(500),
  rate_text: "R".repeat(500),
  eta_text: "T".repeat(500),
  remaining_text: "M".repeat(500),
  free_disk_text: "D".repeat(500),
  endpoint: "E".repeat(500),
  items: Array.from({ length: 200 }, (_, i) => ({
    name: "N-" + i + "-" + "A".repeat(400),
    category: "C".repeat(200),
    status: "S".repeat(200),
    percent: 42
  }))
}))
assert.equal(uncappedPayload.ok, true)
assert.equal(uncappedPayload.items.length, B.MAX_ITEMS)
assert.equal(uncappedPayload.totalCount, 200)
assert.equal(uncappedPayload.truncatedCount, 200 - B.MAX_ITEMS)
assert.equal(uncappedPayload.barText.length, B.MAX_BAR_TEXT_LEN)
assert.equal(uncappedPayload.rateText.length, B.MAX_METRIC_LEN)
assert.equal(uncappedPayload.endpoint.length, B.MAX_ENDPOINT_LEN)
assert.equal(uncappedPayload.items[0].name.length, B.MAX_NAME_LEN)
assert.equal(uncappedPayload.items[0].category.length, B.MAX_CATEGORY_LEN)
assert.equal(uncappedPayload.items[0].status.length, B.MAX_STATUS_LEN)

// A payload exceeding MAX_PAYLOAD_CHARS is refused before JSON.parse.
const tooBigJson = JSON.stringify({
  ok: true,
  items: Array.from({ length: 400 }, (_, i) => ({
    name: "N-" + i + "-" + "A".repeat(400),
    category: "C".repeat(200),
    status: "S".repeat(200),
    percent: 42
  }))
})
assert.ok(tooBigJson.length > B.MAX_PAYLOAD_CHARS)
assert.deepEqual(B.parsePollPayload(tooBigJson), { ok: false, error: "response too large" })

// parseActionPayload caps error text and rejects oversized replies.
assert.deepEqual(B.parseActionPayload(JSON.stringify({ ok: true })), { ok: true, error: "" })
const actErr = B.parseActionPayload(JSON.stringify({ ok: false, error: "fail " + "F".repeat(500) }))
assert.equal(actErr.ok, false)
assert.equal(actErr.error.length, B.MAX_ERROR_LEN)
assert.deepEqual(
  B.parseActionPayload("x".repeat(B.MAX_PAYLOAD_CHARS + 1)),
  { ok: false, error: "response too large" }
)

// Strict ok === true check and non-string/empty error fallbacks.
for (const truthy of ["yes", 1, {}, []]) {
  const p = B.parsePollPayload(JSON.stringify({ ok: truthy }))
  assert.equal(p.ok, false)
  assert.equal(p.error, "error")
  const a = B.parseActionPayload(JSON.stringify({ ok: truthy }))
  assert.equal(a.ok, false)
  assert.equal(a.error, "failed")
}
assert.deepEqual(
  B.parsePollPayload(JSON.stringify({ ok: false, error: { nested: 1 } })),
  { ok: false, error: "error", hasPublic: undefined }
)
assert.deepEqual(
  B.parsePollPayload(JSON.stringify({ ok: false, error: "   \n  " })),
  { ok: false, error: "error", hasPublic: undefined }
)
assert.deepEqual(
  B.parseActionPayload(JSON.stringify({ ok: false, error: { nested: 1 } })),
  { ok: false, error: "failed" }
)
assert.deepEqual(
  B.parseActionPayload(JSON.stringify({ ok: false, error: "   " })),
  { ok: false, error: "failed" }
)

// QML files must wire QueueBounds.js, watchdogs, decodeURIComponent, and row bounds.
const svcQml = fs.readFileSync(path.join(__dirname, "NzbgetService.qml"), "utf8")
assert.ok(svcQml.includes('import "QueueBounds.js" as Bounds'))
assert.ok(svcQml.includes("Bounds.parsePollPayload("))
assert.ok(svcQml.includes("Bounds.parseActionPayload("))
assert.ok(svcQml.includes("Bounds.buildActionArgs("))
assert.ok(svcQml.includes("property string endpointId:"))
assert.ok(svcQml.includes("if (!svc.ok) return"))
assert.ok(svcQml.includes("decodeURIComponent("))
assert.ok(svcQml.includes("id: pollWatchdog"))
assert.ok(svcQml.includes("id: actionWatchdog"))
assert.ok(svcQml.includes("onExited:"))
assert.ok(svcQml.includes('error === "timed out"'))

const panelQml = fs.readFileSync(path.join(__dirname, "Panel.qml"), "utf8")
assert.ok(panelQml.includes('import "QueueBounds.js" as Bounds'))
assert.ok(panelQml.includes("Bounds.sanitizeItems("))
assert.ok(panelQml.includes("model: root.visibleItems"))
assert.ok(panelQml.includes("root.svc && root.svc.ok"))
assert.ok(panelQml.includes("maximumLineCount: 1"))
assert.ok(panelQml.includes("maximumLineCount: 2"))

console.log("QueueBounds: all assertions passed")
