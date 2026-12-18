import AppKit
import Foundation
import Security

final class Client: NSObject, KMSAPI {
  let cli: Bool
  let pid: pid_t
  let service: Service

  init(cli: Bool, pid: pid_t, service: Service) {
    self.cli = cli
    self.pid = pid
    self.service = service
  }
  func ping(_ reply: @escaping (Bool) -> Void) { reply(true) }
  func send(_ data: Data, reply: @escaping (Data) -> Void) {
    guard data.count < 128 * 1024, let q = try? JSONDecoder().decode(Request.self, from: data)
    else {
      let invalid = Reply(error: L("无效请求", "Invalid request."))
      reply((try? JSONEncoder().encode(invalid)) ?? Data())
      return
    }
    // Stopping access never reads the vault and must not queue behind authentication.
    let urgent = ["lock", "stop", "stop-all", "revoke"].contains(q.action)
    let queue = urgent ? DispatchQueue.global(qos: .userInitiated) : service.queue(for: q.action)
    queue.async {
      let response = self.service.response(to: q, cli: self.cli, pid: self.pid)
      reply((try? JSONEncoder().encode(response)) ?? Data())
    }
  }
}

final class Agent: NSObject, NSXPCListenerDelegate {
  let service: Service
  let cli, gui: NSXPCListener
  init(team: String, bundle: String, service: Service) {
    self.service = service
    cli = NSXPCListener(machServiceName: bundle + ".cli")
    gui = NSXPCListener(machServiceName: bundle + ".gui")
    super.init()
    for listener in [cli, gui] {
      listener.delegate = self
      let identifier = "dev.machms.\(team)." + (listener === cli ? "cli" : "gui")
      listener.setConnectionCodeSigningRequirement(requirement(team, identifier))
    }
  }
  func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)
    -> Bool
  {
    var session: SecuritySessionId = 0
    guard connection.effectiveUserIdentifier == geteuid(),
      SessionGetInfo(callerSecuritySession, &session, nil) == errSecSuccess,
      UInt32(bitPattern: connection.auditSessionIdentifier) == session
    else { return false }
    connection.exportedInterface = NSXPCInterface(with: KMSAPI.self)
    connection.exportedObject = Client(
      cli: listener === cli, pid: connection.processIdentifier, service: service)
    connection.resume()
    return true
  }
  func start() {
    let workspace = NSWorkspace.shared.notificationCenter
    let lockScreen: (Notification) -> Void = { [service] _ in service.lockForScreen() }
    for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification] {
      workspace.addObserver(forName: name, object: nil, queue: .main, using: lockScreen)
    }
    DistributedNotificationCenter.default().addObserver(
      forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: lockScreen
    )
    workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) {
      [service] _ in service.proxies.expireAfterWake()
    }
    for name in [NSWorkspace.sessionDidResignActiveNotification, NSWorkspace.willPowerOffNotification] {
      workspace.addObserver(forName: name, object: nil, queue: .main) { [service] _ in service.lock() }
    }
    cli.resume()
    gui.resume()
  }
}
