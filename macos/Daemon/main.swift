import Foundation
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
let service = Service(
  vault: Vault(group: group, service: bundle + ".profiles"), proxies: Proxies(team: team))
let agent = Agent(team: team, bundle: bundle, service: service)
signal(SIGTERM, SIG_IGN)
let termination = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
termination.setEventHandler {
  service.lock()
  exit(0)
}
termination.resume()
agent.start()
RunLoop.main.run()
