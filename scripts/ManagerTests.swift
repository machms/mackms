import Foundation
import ServiceManagement

// Anonymous connections exercise the actual timeout and reply handling without
// registering a job or contacting a user's kmsd.
private final class TestPeer: NSObject, NSXPCListenerDelegate, KMSAPI {
  enum Mode { case slowPing, slowStatus, online }
  let mode: Mode
  init(_ mode: Mode) { self.mode = mode }
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
    -> Bool
  {
    connection.exportedInterface = NSXPCInterface(with: KMSAPI.self)
    connection.exportedObject = self
    connection.resume()
    return true
  }
  func ping(_ reply: @escaping (Bool) -> Void) {
    if mode == .slowPing {
      DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { reply(true) }
    } else {
      reply(true)
    }
  }
  func send(_ data: Data, reply: @escaping (Data) -> Void) {
    precondition(mode != .slowPing)
    let bytes = try! JSONEncoder().encode(Reply(serviceBuild: "new"))
    if mode == .slowStatus {
      DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { reply(bytes) }
    } else {
      reply(bytes)
    }
  }
}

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

  private static func checkTimeouts() {
    for mode in [TestPeer.Mode.slowPing, .slowStatus, .online] {
      let peer = TestPeer(mode)
      let listener = NSXPCListener.anonymous()
      listener.delegate = peer
      listener.resume()
      defer { listener.invalidate() }
      let result = withExtendedLifetime(peer) {
        exchange(
          Request(action: "status"), connection: NSXPCConnection(listenerEndpoint: listener.endpoint),
          timeout: .milliseconds(200))
      }
      if mode == .online {
        precondition(result.error == nil && result.serviceBuild == "new")
      } else {
        precondition(result.error == L("后台服务响应超时。", "The background service timed out."))
      }
    }
  }

  private static func checkRegistration() async throws {
    var removals = 0
    var registrations = 0
    let domain = "SMAppServiceErrorDomain"
    try await reregisterAgent(status: { .notRegistered }, unregister: {
      removals += 1
      throw NSError(domain: domain, code: kSMErrorJobNotFound)
    }, register: {
      registrations += 1
      if registrations == 1 { throw NSError(domain: domain, code: Int(EPERM)) }
    })
    precondition(removals == 1 && registrations == 2)
    try await reregisterAgent(status: { .requiresApproval }, unregister: {}, register: {
      preconditionFailure("registered without approval")
    })
    do {
      try await reregisterAgent(status: { .enabled }, unregister: {
        throw NSError(domain: domain, code: kSMErrorInvalidSignature)
      }, register: { preconditionFailure("ignored an invalid signature") })
      preconditionFailure("lost the registration error")
    } catch {}
  }

  private static func checkDisconnectedRepair() async {
    let fixture = Fixture()
    var status: SMAppService.Status = .enabled
    var unavailable = true
    let model = Manager(
      serviceStatus: { status }, expectedBuild: "current",
      replaceService: {
        fixture.replacements += 1
        if fixture.replacements == 1 { throw Failure("registration failed") }
        unavailable = false
        fixture.serviceBuild = "current"
      }
    ) { request, _ in
      if unavailable && fixture.delay.isEmpty { return Reply(error: "unreachable") }
      return await fixture.send(request)
    }
    precondition(model.serviceChange == nil)
    await model.refresh()
    await model.reconnect()
    precondition(!model.connected && model.connectionError == "unreachable")
    precondition(model.serviceChange == .repair && !model.needsServiceUpdate)
    await model.updateService()
    status = .requiresApproval
    await model.updateService(.repair)
    await model.refresh()
    precondition(model.serviceChange == nil && fixture.replacements == 0)
    status = .enabled
    await model.refresh()
    await model.updateService(.repair)
    precondition(model.failure != nil && model.serviceChange == .repair && !model.busy)
    fixture.delay = "status"
    let stalePoll = Task { await model.refresh() }
    await fixture.waitForRequest()
    await model.updateService(.repair)
    fixture.resume(Reply(error: "old failure"))
    await stalePoll.value
    precondition(model.connected && model.connectionError == nil && model.failure == nil)
    precondition(model.serviceChange == nil && !model.busy)
    // A reconnect, lock or change in approval while the dialog is up cancels repair.
    unavailable = true
    await model.refresh()
    unavailable = false
    await model.refresh()
    await model.updateService(.repair)
    unavailable = true
    await model.refresh()
    model.screenLocked()
    await model.updateService(.repair)
    precondition(fixture.replacements == 2)
  }

  private static func checkMenuQuit() async {
    let fixture = Fixture()
    let model = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { request, _ in
      await fixture.send(request)
    })
    await model.refresh()
    fixture.delay = "status"
    let poll = Task { await model.refresh() }
    await fixture.waitForRequest()
    model.pausePolling()
    fixture.resume(Reply(locked: false, serviceBuild: "old"))
    await poll.value
    await model.refresh()
    let stopped = await model.perform(Request(action: "stop-all"))
    precondition(!stopped && model.pollingPaused && !model.connected && model.serviceChange == nil)
    precondition(fixture.actions == ["status", "status"])
    await model.reconnect()
    precondition(model.connected && !model.pollingPaused && fixture.actions.count == 3)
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

  static func main() async throws {
    checkTimeouts()
    try await checkRegistration()
    await checkDisconnectedRepair()
    await checkMenuQuit()
    await checkUpdateAndRetry()
    let runtime = RuntimeInfo(
      id: "active", name: "analytics", kind: "trino", port: 18082, access: "session",
      connections: 0, source: "test", started: 10, expires: 20, sessions: [])
    let audit = Fixture()
    let auditModel = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { request, _ in
      if request.action == "status", audit.delay.isEmpty { return Reply(running: [runtime]) }
      return await audit.send(request)
    })
    await auditModel.refresh()
    audit.delay = "status"
    let slowPoll = Task { await auditModel.refresh() }
    await audit.waitForRequest()
    audit.resume(Reply(error: "timeout", timedOut: true))
    await slowPoll.value
    precondition(auditModel.connected && auditModel.running.count == 1)
    audit.delay = "clear-audit"
    let clear = Task { try? await auditModel.audit(clear: true) }
    await audit.waitForRequest()
    precondition(auditModel.busy)
    await auditModel.refresh()
    precondition(audit.actions.last == "clear-audit")
    auditModel.screenLocked()
    audit.resume(Reply(audit: []))
    let cleared = await clear.value
    precondition(cleared == nil && auditModel.locked && !auditModel.busy && auditModel.running.isEmpty)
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
    print("Manager XPC timeouts, service repair, menu quit, polling, locking and stale replies OK")
  }
}
