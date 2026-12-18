import AppKit
import Security

guard let task = SecTaskCreateFromSelf(nil),
  let group = SecTaskCopyValueForEntitlement(
    task, "com.apple.application-identifier" as CFString, nil) as? String,
  let team = SecTaskCopyValueForEntitlement(
    task, "com.apple.developer.team-identifier" as CFString, nil) as? String,
  let bundle = Bundle.main.bundleIdentifier, group == "\(team).\(bundle)",
  bundle == "dev.machms.\(team).kmsd"
else {
  fputs(L("kmsd 缺少所需的应用签名。\n", "kmsd is missing the required application signature.\n"), stderr)
  exit(1)
}
if CommandLine.arguments == [CommandLine.arguments[0], "--check-isolation"] {
  do { try probe(group: group) } catch {
    fputs(
      "\((error as? Failure)?.message ?? L("Keychain 验证失败", "Keychain verification failed"))\n",
      stderr)
    exit(1)
  }
  exit(0)
}

signal(SIGPIPE, SIG_IGN)
let application = NSApplication.shared
application.setActivationPolicy(.accessory)
let service = Service(
  vault: Vault(group: group, service: bundle + ".profiles"), proxies: Proxies(team: team, audit: AuditLedger()))
let agent = Agent(team: team, bundle: bundle, service: service)
func shutdown() -> Never {
  service.lock()
  service.proxies.audit?.flush()
  exit(0)
}
signal(SIGTERM, SIG_IGN)
let termination = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
termination.setEventHandler { shutdown() }
termination.resume()
agent.start()
MainActor.assumeIsolated {
  let serviceMenu = ServiceMenu(team: team) {
    // Only an explicit quit pauses the GUI. An upgrade sends SIGTERM instead.
    DistributedNotificationCenter.default().postNotificationName(
      .serviceWillQuit(team: team), object: nil, userInfo: nil, deliverImmediately: true)
    shutdown()
  }
  serviceMenu.show()
  withExtendedLifetime(serviceMenu) { application.run() }
}
