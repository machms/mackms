import Foundation
import ServiceManagement

// Drive the GUI state machine directly, without an XPC service or user data.
@main @MainActor struct ManagerTests {
  @MainActor private final class Fixture {
    var actions: [String] = []
    var delay = ""
    var pending: CheckedContinuation<Reply, Never>?
    var serviceBuild: String?
    var saveError: String?
    var replacements = 0

    func send(_ request: Request) async -> Reply {
      actions.append(request.action)
      if delay == request.action {
        delay = ""
        return await withCheckedContinuation { pending = $0 }
      }
      if request.action == "save", let saveError { return Reply(error: saveError) }
      return Reply(locked: request.action == "lock", serviceBuild: serviceBuild)
    }
    func waitForRequest() async {
      for _ in 0..<1000 {
        if pending != nil { return }
        await Task.yield()
      }
      fatalError("request not received")
    }
    func resume(_ reply: Reply) {
      pending!.resume(returning: reply)
      pending = nil
    }
  }

  private static func checkUpdateAndRetry() async {
    let fixture = Fixture()
    let current = "1.2.3 (12)"
    let model = Manager(
      serviceStatus: { .enabled }, expectedBuild: current,
      replaceService: {
        fixture.replacements += 1
        if fixture.replacements == 1 { throw Failure("test registration failure") }
        fixture.serviceBuild = current
      }
    ) { request, _ in await fixture.send(request) }
    await model.refresh()
    precondition(model.needsServiceUpdate && fixture.replacements == 0)
    let save = Request(action: "save", name: "analytics", kind: "trino", port: 18082, access: "session")
    fixture.saveError = "代理类型、本地端口或访问策略无效"
    let failed = await model.perform(save)
    precondition(!failed && !model.busy && model.failure != fixture.saveError)
    await model.updateService()
    precondition(model.needsServiceUpdate && !model.busy && model.failure != nil)
    fixture.serviceBuild = "1.2.3 (11)"
    await model.refresh()
    precondition(model.needsServiceUpdate && fixture.replacements == 1)
    await model.updateService()
    precondition(!model.needsServiceUpdate && !model.busy && model.failure == nil)
    await model.updateService()
    precondition(fixture.replacements == 2)
    fixture.saveError = nil
    let retried = await model.perform(save)
    precondition(retried && !model.busy && !model.needsServiceUpdate)
    fixture.serviceBuild = nil
    await model.refresh()
    model.screenLocked()
    await model.updateService()
    precondition(fixture.replacements == 2 && !model.needsServiceUpdate)
  }

  static func main() async {
    await checkUpdateAndRetry()
    let runtime = RuntimeInfo(
      id: "active", name: "analytics", kind: "trino", port: 18082, access: "session",
      connections: 0, source: "test", started: 10, expires: 20, sessions: [])
    let debug = Fixture()
    let logModel = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { request, _ in
      if request.action == "status" { return Reply(running: [runtime]) }
      precondition(request.name == runtime.id && request.debugMode == .read)
      return await debug.send(request)
    })
    await logModel.refresh()
    let missing = try? await logModel.debug("expired", command: .read)
    precondition(missing == nil && debug.actions.isEmpty)
    debug.delay = "debug"
    let log = Task { try? await logModel.debug(runtime.id, command: .read) }
    await debug.waitForRequest()
    logModel.screenLocked()
    await logModel.refresh()
    debug.resume(Reply(debug: DebugSnapshot(mode: .detail, lines: ["private"])))
    let result = await log.value
    precondition(result == nil, "a delayed debug snapshot survived a screen lock")
    var hasProxies = true
    let screen = Manager(serviceStatus: { .enabled }, request: { request, _ in
      if request.action == "lock" { hasProxies = false }
      return Reply(locked: request.action != "unlock", hasRunningProxies: hasProxies)
    })
    await screen.refresh()
    precondition(screen.locked && screen.proxiesWhileLocked && screen.running.isEmpty)
    let stoppedWhileLocked = await screen.perform(Request(action: "lock"))
    precondition(stoppedWhileLocked && screen.locked && !screen.proxiesWhileLocked && !hasProxies)
    let fixture = Fixture()
    let model = Manager(serviceStatus: { .enabled }, request: { request, _ in
      await fixture.send(request)
    })
    let stale = Reply(
      profiles: [Profile(name: "old", kind: "env", values: ["key": "demo"]).summary],
      locked: false)
    await model.refresh()
    precondition(model.connected && !model.locked)

    // Neither confirmations nor explicit locks may be lost to background polling.
    fixture.delay = "status"
    let poll = Task { await model.refresh() }
    await fixture.waitForRequest()
    precondition(!model.busy)
    let stopped = await model.perform(Request(action: "stop-all"))
    precondition(stopped && fixture.actions.suffix(2) == ["stop-all", "status"])
    fixture.resume(stale)
    await poll.value
    precondition(model.profiles.isEmpty)

    fixture.delay = "status"
    let next = Task { await model.refresh() }
    await fixture.waitForRequest()
    let locked = await model.perform(Request(action: "lock"))
    precondition(locked && model.locked && fixture.actions.last == "lock")
    fixture.resume(stale)
    await next.value
    precondition(model.locked && model.profiles.isEmpty && !model.busy)

    let unlocked = await model.perform(Request(action: "unlock"))
    precondition(unlocked && !model.locked)
    fixture.delay = "save"
    let pending = Task { await model.perform(Request(action: "save")) }
    await fixture.waitForRequest()
    precondition(model.busy)
    let conflicting = await model.perform(Request(action: "remove"))
    precondition(!conflicting && model.failure != nil)
    let interrupted = await model.perform(Request(action: "lock"))
    precondition(interrupted && model.locked && !model.busy)
    fixture.resume(Reply(error: "old error"))
    let saved = await pending.value
    precondition(!saved && model.failure == nil && model.locked)
    for (language, message) in [
      (AppLanguage.chinese, "MacKMS 已锁定，请先解锁。"),
      (AppLanguage.english, "Unlock MacKMS to continue."),
    ] {
      let edited = await AppLanguage.$current.withValue(language) {
        await model.perform(Request(action: "save"))
      }
      precondition(!edited && model.failure == message)
    }
    print("Manager polling, locking and stale reply handling OK")
  }
}
