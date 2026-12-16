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
  @Published var busy = false
  @Published var status: SMAppService.Status = .notRegistered
  private let agent = SMAppService.agent(plistName: "kmsd.plist")
  private let serviceStatus: () -> SMAppService.Status
  private let request: (Request, String) async -> Reply
  private var refreshID: UUID?
  private var generation = 0
  private var locking = false

  init(
    serviceStatus: (() -> SMAppService.Status)? = nil,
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
  func screenLocked() {
    generation += 1
    refreshID = nil
    busy = false
    locking = false
    locked = true
    failure = nil
    clearLists()
  }
  func refresh() async {
    guard !busy, refreshID == nil else { return }
    status = serviceStatus()
    guard status == .enabled else {
      connected = false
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
      return
    }
    guard connected else {
      clearLists()
      return
    }
    locked = false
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
      failure = error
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
