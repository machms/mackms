import Foundation
import ServiceManagement
import SwiftUI

// The GUI never opens the vault, including when the service is unreachable.
func exchange(_ request: Request, team: String) -> Reply {
  let service = "dev.machms.\(team).kmsd"
  let connection = NSXPCConnection(machServiceName: service + ".gui")
  connection.setCodeSigningRequirement(requirement(team, service))
  return exchange(request, connection: connection)
}

func exchange(
  _ request: Request, connection: NSXPCConnection, timeout: DispatchTimeInterval = .seconds(5)
) -> Reply {
  var request = request
  request.language = AppLanguage.current.rawValue
  connection.remoteObjectInterface = NSXPCInterface(with: KMSAPI.self)
  connection.resume()
  defer { connection.invalidate() }
  let unavailable = Reply(error: L("无法连接已验签的后台服务", "Could not connect to the verified background service."))
  let timedOut = Reply(error: L("后台服务响应超时。", "The background service timed out."), timedOut: true)
  // A stale LaunchAgent can hold a Mach port without ever replying. Bound the
  // handshake and status poll, but allow authenticated operations to finish.
  let deadline = DispatchTime.now() + timeout
  let done = DispatchSemaphore(value: 0)
  guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in done.signal() }) as? KMSAPI
  else { return unavailable }
  var ready = false
  proxy.ping {
    ready = $0
    done.signal()
  }
  guard done.wait(timeout: deadline) == .success else { return timedOut }
  guard ready, let message = try? JSONEncoder().encode(request) else { return unavailable }
  var response: Data?
  proxy.send(message) {
    response = $0
    done.signal()
  }
  guard done.wait(timeout: request.action == "status" ? deadline : .distantFuture) == .success
  else { return timedOut }
  guard let response else { return unavailable }
  return (try? JSONDecoder().decode(Reply.self, from: response))
    ?? Reply(error: L("无法识别后台服务的响应。", "Could not read the background service response."))
}

enum ServiceChange {
  case update, repair
}

protocol AgentRegistration {
  var status: SMAppService.Status { get }
  func register() throws
  func unregister() async throws
}
extension SMAppService: AgentRegistration {}

private let serviceErrorDomain = "SMAppServiceErrorDomain"  // The exported constant requires macOS 15.

@MainActor private func removeAgent(_ unregister: () async throws -> Void) async throws {
  do {
    try await unregister()
  } catch let error as NSError where error.domain == serviceErrorDomain && error.code == kSMErrorJobNotFound {
    // The old registration already disappeared during installation.
  }
}

// ServiceManagement may still be retiring the old job just after the async
// unregister completes. Retry registration only, never tear down a second job.
@MainActor private func registerAgent(
  status: () -> SMAppService.Status, register: () throws -> Void
) async throws {
  var delays = [250, 750, 1000].makeIterator()
  while status() != .requiresApproval {
    do {
      try register()
      return
    } catch let error as NSError {
      guard error.domain == serviceErrorDomain, error.code == EPERM || error.code == kSMErrorAlreadyRegistered,
        let delay = delays.next()
      else { throw error }
      try await Task.sleep(for: .milliseconds(delay))
    }
  }
}

@MainActor func reregisterAgent(
  status: () -> SMAppService.Status, unregister: () async throws -> Void, register: () throws -> Void
) async throws {
  try await removeAgent(unregister)
  try await registerAgent(status: status, register: register)
}

@MainActor final class Manager: ObservableObject {
  @Published var environments = [EnvironmentProfile]()
  @Published var profiles = [Summary]()
  @Published var running = [RuntimeInfo]()
  @Published var failure: String?
  @Published var connected = false
  @Published var locked = false
  @Published private(set) var proxiesWhileLocked = false
  @Published var busy = false
  @Published var status: SMAppService.Status = .notRegistered
  @Published private(set) var needsServiceUpdate = false
  @Published private(set) var connectionError: String?
  @Published private(set) var pollingPaused = false
  @Published private(set) var installingApplication = false
  private let agent: AgentRegistration
  private let serviceStatus: () -> SMAppService.Status
  private let expectedBuild: String?
  private let replaceService: () async throws -> Void
  private let request: (Request, String) async -> Reply
  private var refreshID: UUID?
  private var missedStatus = false
  private var generation = 0
  private var locking = false

  var serviceChange: ServiceChange? {
    guard status == .enabled, !locked, !pollingPaused, !installingApplication else { return nil }
    if connected { return needsServiceUpdate ? .update : nil }
    return connectionError == nil ? nil : .repair
  }

  init(
    agent: AgentRegistration = SMAppService.agent(plistName: "kmsd.plist"),
    serviceStatus: (() -> SMAppService.Status)? = nil,
    expectedBuild: String? = MacKMSVersion.serviceBuild,
    replaceService: (() async throws -> Void)? = nil,
    request: @escaping (Request, String) async -> Reply = { q, team in
      guard team.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil else {
        return Reply(error: L("请使用已签名的 MacKMS.app", "Use a signed copy of MacKMS.app."))
      }
      let language = AppLanguage.current
      return await Task.detached {
        AppLanguage.$current.withValue(language) { exchange(q, team: team) }
      }.value
    }
  ) {
    self.agent = agent
    self.serviceStatus = serviceStatus ?? { [agent] in agent.status }
    self.expectedBuild = expectedBuild
    self.replaceService = replaceService ?? { [agent] in
      try await reregisterAgent(
        status: { agent.status }, unregister: { try await agent.unregister() },
        register: { try agent.register() })
    }
    self.request = request
  }
  var team: String {
    let id = Bundle.main.bundleIdentifier?.split(separator: ".") ?? []
    return id.count == 4 ? String(id[2]) : ""
  }

  func enable() {
    guard !busy, !installingApplication else { return }
    pollingPaused = false
    do {
      if agent.status == .requiresApproval {
        SMAppService.openSystemSettingsLoginItems()
      } else if agent.status != .enabled {
        try agent.register()
      }
      status = agent.status
      Task { await refresh() }
    } catch {
      failure = L(
        "注册失败，请确认已将签名版 MacKMS.app 放入「应用程序」，并允许后台运行。",
        "Registration failed. Move the signed MacKMS.app to Applications and allow it to run in the background.")
    }
  }

  // Only the newly launched app can register the service from its own bundle.
  // Preserve an enabled registration across the swap, never enable a disabled one.
  private static let resumeKey = "MacKMS.resumeServiceForVersion"

  func resumeAfterUpdate(version: String = MacKMSVersion.current, defaults: UserDefaults = .standard) async {
    guard defaults.string(forKey: Self.resumeKey) == version else { return }
    defaults.removeObject(forKey: Self.resumeKey)
    guard agent.status == .notRegistered else { return }
    do {
      try await registerAgent(status: { agent.status }, register: { try agent.register() })
    } catch {
      if agent.status != .requiresApproval {
        failure = L("应用已更新，请重新启用后台服务。", "MacKMS was updated. Enable the background service again.")
      }
    }
  }

  func installApplication(
    version: String, defaults: UserDefaults = .standard, replace: () async throws -> Void
  ) async throws {
    guard !busy, !locked, !installingApplication else {
      throw Failure(L("请先解锁并等待当前操作完成。", "Unlock MacKMS and wait for the current operation to finish."))
    }
    installingApplication = true
    generation += 1
    let epoch = generation
    refreshID = nil
    let enabled = agent.status == .enabled
    do {
      if enabled {
        try await removeAgent { try await agent.unregister() }
        defaults.set(version, forKey: Self.resumeKey)
        defaults.synchronize()
      }
      guard generation == epoch else {
        throw Failure(L("服务状态已改变，请重试。", "Service state changed. Try again."))
      }
      try await replace()
      // The caller quits immediately. Keep polling suspended until it does.
    } catch {
      if enabled {
        defaults.removeObject(forKey: Self.resumeKey)
        if agent.status == .notRegistered {
          try? await registerAgent(status: { agent.status }, register: { try agent.register() })
        }
      }
      installingApplication = false
      await refresh()
      throw error
    }
  }

  private func clearLists() {
    running = []
    profiles = []
    environments = []
  }
  // Only invoked after confirmation. Re-registering terminates existing sessions.
  func updateService(_ change: ServiceChange = .update) async {
    guard serviceChange == change, !busy, serviceStatus() == .enabled else { return }
    generation += 1
    let epoch = generation
    refreshID = nil
    busy = true
    failure = nil
    connected = false
    connectionError = nil
    needsServiceUpdate = false
    clearLists()
    do {
      try await replaceService()
    } catch {
      guard generation == epoch else { return }
      if serviceStatus() != .requiresApproval {
        failure = L(
          "无法重新注册后台服务。请从「应用程序」打开 MacKMS 并重新启用后台服务。",
          "Could not register the service again. Open MacKMS from Applications and enable the service.")
      }
    }
    guard generation == epoch else { return }
    busy = false
    await refresh()
  }
  func screenLocked() {
    locked = true
    resetSession()
  }
  // A menu quit is a one-way hint to stop polling. It must never authorize
  // operations, terminate processes or change the user's registration.
  func pausePolling() {
    guard status == .enabled else { return }
    pollingPaused = true
    connected = false
    resetSession()
  }
  func reconnect() async {
    pollingPaused = false
    await refresh()
  }
  private func resetSession() {
    generation += 1
    refreshID = nil
    busy = false
    locking = false
    proxiesWhileLocked = false
    needsServiceUpdate = false
    connectionError = nil
    failure = nil
    clearLists()
  }
  func refresh() async {
    guard !busy, !installingApplication, refreshID == nil else { return }
    status = serviceStatus()
    guard status == .enabled, !pollingPaused else {
      connected = false
      connectionError = nil
      needsServiceUpdate = false
      clearLists()
      return
    }
    let id = UUID()
    refreshID = id
    let reply = await request(Request(action: "status"), team)
    guard refreshID == id else { return }
    refreshID = nil
    // Preserve the editor on a transient status timeout. An explicit lock
    // or disconnect still invalidates the workspace immediately.
    if connected, reply.timedOut == true, !missedStatus, !locked {
      missedStatus = true
      return
    }
    missedStatus = false
    connectionError = reply.error
    connected = reply.error == nil
    if reply.locked == true {
      if !locked { screenLocked() }
      proxiesWhileLocked = reply.hasRunningProxies == true
      return
    }
    guard connected else {
      needsServiceUpdate = false
      clearLists()
      return
    }
    locked = false
    proxiesWhileLocked = false
    // Legacy agents did not identify their build. They may lack newer protocols.
    needsServiceUpdate = expectedBuild != nil && reply.serviceBuild != expectedBuild
    profiles = reply.profiles ?? []
    environments = reply.environments ?? []
    running = reply.running ?? []
  }
  func audit(clear: Bool) async throws -> [AuditEntry] {
    guard !busy, connected, !locked, !locking, !installingApplication, !pollingPaused else {
      throw Failure(L("请先解锁并等待当前操作完成。", "Unlock MacKMS and wait for the current operation to finish."))
    }
    let epoch = generation
    refreshID = nil
    busy = true
    defer { if generation == epoch { busy = false } }
    let result = await request(Request(action: clear ? "clear-audit" : "audit"), team)
    guard !Task.isCancelled, connected, !locked, !locking, generation == epoch, let rows = result.audit
    else { throw Failure(result.error ?? L("无法读取审计记录。", "Cannot read audit history.")) }
    return rows
  }

  func httpConfig(for original: Summary) async throws -> HTTPConfig {
    guard !pollingPaused, !installingApplication else {
      throw Failure(L("请先重新连接后台服务。", "Reconnect to the background service first."))
    }
    let epoch = generation
    let result = await request(
      Request(action: "http-config", name: original.name, version: original.version), team)
    guard let config = result.http, connected, !locked, generation == epoch else {
      throw Failure(result.error ?? L("无法载入 HTTP 配置", "Could not load the HTTP configuration."))
    }
    return config
  }

  // Keep SQL and result previews out of published state and regular status polls.
  func debug(_ id: String, command: DebugCommand) async throws -> DebugSnapshot {
    let epoch = generation
    let unavailable = Failure(L("代理未运行或实例已变更", "The proxy is no longer running or the instance has changed."))
    func current() -> Bool {
      connected && !locked && !locking && !installingApplication && !needsServiceUpdate && generation == epoch
        && running.contains { $0.id == id }
    }
    guard current(), !Task.isCancelled else { throw unavailable }
    let result = await request(Request(action: "debug", name: id, debugMode: command), team)
    guard current(), !Task.isCancelled else { throw unavailable }
    guard let log = result.debug, result.error == nil else {
      throw Failure(result.error ?? L("无法读取调试日志。", "Could not read the debug log."))
    }
    return log
  }

  func perform(_ q: Request) async -> Bool {
    guard !pollingPaused, !installingApplication else {
      failure = L("请先重新连接后台服务。", "Reconnect to the background service first.")
      return false
    }
    if q.action == "lock" {
      guard !locking else { return false }
      locking = true
      generation += 1
    } else if busy {
      failure = L("请等待当前操作完成后重试。", "Wait for the current operation to finish and try again.")
      return false
    } else if locked && q.action != "unlock" {
      failure = L("MacKMS 已锁定，请先解锁。", "Unlock MacKMS to continue.")
      return false
    }
    // A write supersedes any pending status reply. An explicit lock also
    // supersedes the previous write, including its error and refresh callbacks.
    refreshID = nil
    let epoch = generation
    busy = true
    let result = await request(q, team)
    guard epoch == generation else { return false }
    busy = false
    locking = false
    if let error = result.error {
      if q.action == "save", let kind = q.kind, let spec = proxySpecs[kind],
        let port = q.port, (1024...65535).contains(port), let mode = q.access,
        spec.accessModes.contains(mode),
        ["代理类型、本地端口或访问策略无效", "Invalid proxy type, local port or access policy."].contains(error)
      {
        needsServiceUpdate = true
        failure = L(
          "后台服务未识别此配置。请关闭编辑窗口，点击「更新后台服务」后重试。",
          "The service did not recognize this configuration. Close the editor, choose Update Service and retry.")
      } else {
        failure = error
      }
      return false
    }
    if q.action == "lock" {
      screenLocked()
      return true
    }
    await refresh()
    return generation == epoch
  }
}
