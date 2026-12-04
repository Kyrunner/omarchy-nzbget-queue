// Owns the poll, the parsed state, and the pause/resume/limit commands.
// Knows nothing about how any of it is drawn.
import QtQuick
import Quickshell.Io
import "QueueBounds.js" as Bounds

Item {
  id: svc

  property int refreshIntervalSec: 3
  readonly property string pluginDir: decodeURIComponent(
    Qt.resolvedUrl(".").toString().replace(/^file:\/\//, "")
  ).replace(/\/+$/, "")

  // ---- state the widgets read ----
  property bool ok: false
  property string error: "starting"
  property string barText: ""
  property string rateText: "0 B/s"
  property string etaText: ""
  property string remainingText: ""
  property string freeDiskText: ""
  property int limitKbps: 0
  property string endpoint: ""
  property string endpointId: ""
  property bool hasPublic: false      // config offers a public address to fall back to
  property bool paused: false
  property int postJobs: 0
  property var items: []
  property int totalCount: 0
  property int truncatedCount: 0
  property bool stale: false

  // True only once a failure has persisted past the grace window, or when the
  // problem is a configuration one, which is never transient. Panels render
  // errors from this, not from !ok, so a cold boot stays quiet.
  readonly property bool faulted: readiness.faulted
                                  || svc.error === "not configured"
                                  || svc.error === "bad config"

  property string busyAction: ""
  property string actionError: ""

  // Guards for watchdog-killed or early-exiting processes so a late
  // onStreamFinished cannot double-fire readiness.failed() or clobber a newer run.
  property bool pollTimedOut: false
  property bool pollHandled: false
  property int pollSeq: 0
  property bool actionTimedOut: false
  property bool actionHandled: false
  property int actionSeq: 0

  readonly property int count: totalCount > 0 ? totalCount : (items ? items.length : 0)
  readonly property bool idle: ok && barText === ""
  // Unreachable or timed out on a LAN-only config: the laptop has left the
  // house and there is nothing to fall back to. Not a fault anyone can act on
  // from here, which is why the bar may hide it. With a public address
  // configured the same error IS a fault -- every address failed -- and stays
  // visible.
  readonly property bool away: faulted
                               && (error === "unreachable" || error === "timed out")
                               && !hasPublic
  readonly property string summary: {
    if (!ok) return error
    if (idle) return "nothing downloading"
    if (paused) return "paused · " + count + (count === 1 ? " item" : " items")
    return rateText + " · " + count + (count === 1 ? " item" : " items")
  }

  // Watchdogs sit above backend.sh's 15s hard timeout so a wedged child cannot
  // permanently pin poll.running or busyAction in the shared shell.
  Timer {
    id: pollWatchdog
    interval: 17000
    repeat: false
    onTriggered: {
      if (svc.pollHandled) return
      pollExitTimer.stop()
      svc.pollTimedOut = true
      svc.pollHandled = true
      poll.running = false
      svc.ok = false
      svc.error = "timed out"
      svc.stale = svc.count > 0
      readiness.failed()
    }
  }

  Timer {
    id: pollExitTimer
    property int expectedSeq: 0
    interval: 50
    repeat: false
    onTriggered: {
      if (svc.pollSeq !== expectedSeq || svc.pollTimedOut || svc.pollHandled) return
      svc.pollHandled = true
      svc.ok = false
      svc.error = "no output"
      svc.stale = svc.count > 0
      readiness.failed()
    }
  }

  Timer {
    id: actionWatchdog
    interval: 17000
    repeat: false
    onTriggered: {
      if (svc.actionHandled) return
      actionExitTimer.stop()
      svc.actionTimedOut = true
      svc.actionHandled = true
      action.running = false
      svc.actionError = "timed out"
      svc.busyAction = ""
      svc.refresh()
    }
  }

  Timer {
    id: actionExitTimer
    property int expectedSeq: 0
    interval: 50
    repeat: false
    onTriggered: {
      if (svc.actionSeq !== expectedSeq || svc.actionTimedOut || svc.actionHandled) return
      svc.actionHandled = true
      svc.actionError = "failed"
      svc.busyAction = ""
      svc.refresh()
    }
  }

  Process {
    id: poll
    command: ["bash", svc.pluginDir + "/backend.sh"]
    running: false
    onExited: function(exitCode, exitStatus) {
      pollWatchdog.stop()
      if (svc.pollTimedOut || svc.pollHandled) return
      pollExitTimer.expectedSeq = svc.pollSeq
      pollExitTimer.restart()
    }
    stdout: StdioCollector {
      onStreamFinished: {
        pollWatchdog.stop()
        pollExitTimer.stop()
        if (svc.pollTimedOut || svc.pollHandled) return
        svc.pollHandled = true
        var parsed = Bounds.parsePollPayload(this.text)
        svc.ok = parsed.ok
        svc.error = parsed.error
        if (parsed.hasPublic !== undefined) svc.hasPublic = parsed.hasPublic
        if (parsed.ok) {
          svc.barText = parsed.barText
          svc.rateText = parsed.rateText
          svc.etaText = parsed.etaText
          svc.remainingText = parsed.remainingText
          svc.freeDiskText = parsed.freeDiskText
          svc.limitKbps = parsed.limitKbps
          svc.endpoint = parsed.endpoint
          svc.endpointId = parsed.endpointId
          svc.paused = parsed.paused
          svc.postJobs = parsed.postJobs
          svc.items = parsed.items
          svc.totalCount = parsed.totalCount
          svc.truncatedCount = parsed.truncatedCount
          svc.stale = false
          readiness.succeeded()
        } else {
          svc.stale = svc.count > 0
          readiness.failed()
        }
      }
    }
  }

  Process {
    id: action
    running: false
    onExited: function(exitCode, exitStatus) {
      actionWatchdog.stop()
      if (svc.actionTimedOut || svc.actionHandled) return
      actionExitTimer.expectedSeq = svc.actionSeq
      actionExitTimer.restart()
    }
    stdout: StdioCollector {
      onStreamFinished: {
        actionWatchdog.stop()
        actionExitTimer.stop()
        if (svc.actionTimedOut || svc.actionHandled) return
        svc.actionHandled = true
        var parsed = Bounds.parseActionPayload(this.text)
        svc.actionError = parsed.ok ? "" : parsed.error
        svc.busyAction = ""
        svc.refresh()   // NZBGet is the authority on what actually changed
      }
    }
  }

  function refresh() {
    if (poll.running) return
    pollExitTimer.stop()
    svc.pollSeq += 1
    svc.pollTimedOut = false
    svc.pollHandled = false
    pollWatchdog.restart()
    poll.running = true
  }

  function run(args, label) {
    if (action.running || busyAction !== "") return
    if (!svc.ok) return
    var fullArgs = Bounds.buildActionArgs(args, svc.endpoint, svc.endpointId)
    if (!fullArgs) {
      svc.actionError = "endpoint unknown"
      return
    }
    actionExitTimer.stop()
    svc.actionSeq += 1
    svc.actionTimedOut = false
    svc.actionHandled = false
    busyAction = label
    actionError = ""
    action.command = ["bash", pluginDir + "/backend.sh"].concat(fullArgs)
    actionWatchdog.restart()
    action.running = true
  }

  function pause()  { run(["pause"], "pause") }
  function resume() { run(["resume"], "resume") }
  function setLimit(kbps) { run(["limit", String(kbps)], "limit") }

  Readiness {
    // A speed readout needs a few seconds to feel live, but an idle NZBGet does
    // not deserve a wakeup every 3s on a laptop. Nothing in the queue means
    // nothing worth watching closely.
    id: readiness
    refreshIntervalSec: svc.idle ? 15 : Math.max(2, svc.refreshIntervalSec)
    onPoll: svc.refresh()
  }
}
