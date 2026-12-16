import Foundation
import ServiceManagement
import SwiftUI

// The GUI never opens the vault, including when the service is unreachable.
func exchange(_ request: Request, team: String) -> Reply {
  var request = request
  request.language = AppLanguage.current.rawValue
  let service = "dev.machms.\(team).kmsd"
  let connection = NSXPCConnection(machServiceName: service + ".gui")
  connection.remoteObjectInterface = NSXPCInterface(with: KMSAPI.self)
  connection.setCodeSigningRequirement(requirement(team, service))
  connection.resume()
  defer { connection.invalidate() }
  let unavailable = Reply(error: L("无法连接已验签的后台服务", "Could not connect to the verified background service."))
  let proxy = connection.synchronousRemoteObjectProxyWithErrorHandler { _ in } as? KMSAPI
  var ready = false
  proxy?.ping { ready = $0 }
  guard ready, let message = try? JSONEncoder().encode(request) else { return unavailable }
  var result = unavailable
  proxy?.send(message) { data in
    result = (try? JSONDecoder().decode(Reply.self, from: data)) ?? unavailable
  }
  return result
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
  private let agent = SMAppService.agent(plistName: "kmsd.plist")
  private let serviceStatus: () -> SMAppService.Status
  private let expectedBuild: String?
  private let replaceService: () async throws -> Void
  private let request: (Request, String) async -> Reply
  private var refreshID: UUID?
  private var generation = 0
  private var locking = false

  init(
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
    self.serviceStatus = serviceStatus ?? { [agent] in agent.status }
    self.expectedBuild = expectedBuild
    self.replaceService = replaceService ?? { [agent] in
      try await agent.unregister()
      try agent.register()
    }
    self.request = request
  }
  var team: String {
    let id = Bundle.main.bundleIdentifier?.split(separator: ".") ?? []
    return id.count == 4 ? String(id[2]) : ""
  }

  func enable() {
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

  private func clearLists() {
    running = []
    profiles = []
    environments = []
  }
  // Only invoked after confirmation. Re-registering terminates existing sessions.
  func updateService() async {
    guard needsServiceUpdate, connected, !busy, !locked, serviceStatus() == .enabled else { return }
    generation += 1
    let epoch = generation
    refreshID = nil
    busy = true
    failure = nil
    do {
      try await replaceService()
    } catch {
      guard generation == epoch else { return }
      failure = L(
        "后台服务更新失败。请从「应用程序」打开 MacKMS 并重新启用后台服务。",
        "Could not update the background service. Open MacKMS from Applications and enable the service again.")
    }
    guard generation == epoch else { return }
    busy = false
    await refresh()
  }
  func screenLocked() {
    generation += 1
    refreshID = nil
    busy = false
    locking = false
    locked = true
    proxiesWhileLocked = false
    needsServiceUpdate = false
    failure = nil
    clearLists()
  }
  func refresh() async {
    guard !busy, refreshID == nil else { return }
    status = serviceStatus()
    guard status == .enabled else {
      connected = false
      needsServiceUpdate = false
      clearLists()
      return
    }
    let id = UUID()
    refreshID = id
    let reply = await request(Request(action: "status"), team)
    guard refreshID == id else { return }
    refreshID = nil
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
  func httpConfig(for original: Summary) async throws -> HTTPConfig {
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
      connected && !locked && !locking && !needsServiceUpdate && generation == epoch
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
