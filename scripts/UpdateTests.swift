import Foundation
import ServiceManagement

private final class TestAgent: AgentRegistration {
  var status: SMAppService.Status
  var actions = [String]()
  init(_ status: SMAppService.Status) { self.status = status }
  func register() throws {
    actions.append("register")
    status = .enabled
  }
  func unregister() async throws {
    actions.append("unregister")
    status = .notRegistered
  }
}

@main @MainActor struct UpdateTests {
  private static func checkVersions() throws {
    precondition(GitHubRelease.latest.absoluteString == "https://api.github.com/repos/machms/mackms/releases/latest")
    let installed = ReleaseVersion("0.1.9-beta-dev", local: true)!
    precondition(ReleaseVersion("0.1.6-beta")! < installed)
    precondition(ReleaseVersion("0.1.9-beta") == installed)
    precondition(installed < ReleaseVersion("0.1.9")!)
    precondition(ReleaseVersion("0.1.9")! < ReleaseVersion("0.1.10-beta")!)
    precondition(ReleaseVersion("0.10.1")! > ReleaseVersion("0.9.99")!)
    for text in ["1.2", "-1.0.0", "01.0.2", "1.2.0-beta-dev", "2.1.0/other", "1.2.3\n"] {
      precondition(ReleaseVersion(text) == nil)
    }

    let tag = "v0.1.10-beta"
    let name = "MacKMS-0.1.10-beta-arm64.dmg"
    let host = "https://github.com/machms/mackms/releases/download/\(tag)/"
    let digest = String(repeating: "a", count: 64)
    func asset(_ file: String) -> [String: Any] {
      ["name": file, "size": 99, "digest": "sha256:" + digest, "state": "uploaded",
       "browser_download_url": host + file]
    }
    func parse(_ assets: [[String: Any]], _ changes: [String: Any] = [:]) throws -> GitHubRelease.Check {
      var release: [String: Any] = ["tag_name": tag, "draft": false, "prerelease": false, "assets": assets]
      release.merge(changes) { _, new in new }
      return try GitHubRelease.parse(JSONSerialization.data(withJSONObject: release), architecture: "arm64")
    }
    let good = asset(name)
    let latest = try parse([good])
    precondition(latest.version > installed && latest.package?.name == name)
    precondition(latest.package?.sha256 == digest && latest.package?.url.absoluteString == host + name)
    for changes in [["draft": true], ["prerelease": true], ["tag_name": "v1.0.0-dev"]] as [[String: Any]] {
      precondition((try? parse([good], changes)) == nil)
    }
    for changes in [
      ["browser_download_url": "https://example.com/" + name], ["state": "pending"],
      ["digest": "sha256:bad"], ["size": -1], ["size": 999_999_999],
    ] as [[String: Any]] {
      let check = try parse([good.merging(changes) { _, other in other }])
      precondition(check.package == nil)
    }
    let ignored = try parse(["x86_64", "dev-arm64", "preview-arm64"].map {
      asset("MacKMS-0.1.10-beta-\($0).dmg")
    })
    precondition(ignored.package == nil)
    var legacy = good
    legacy["digest"] = nil
    let missing = try parse([legacy])
    let sidecar = try parse([legacy, asset(name + ".sha256")])
    precondition(missing.package == nil && sidecar.package?.name == name)
  }

  private static func checkFiles(_ root: URL) async throws {
    let file = root.appendingPathComponent("test.dmg")
    try Data("abc".utf8).write(to: file)
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    try GitHubRelease.verify(file, bytes: 3, digest: digest)
    precondition((try? GitHubRelease.verify(file, bytes: 2, digest: digest)) == nil)
    precondition((try? GitHubRelease.verify(file, bytes: 3, digest: "different")) == nil)
    precondition((try? UpdateInstaller.verifySignature(file, team: "TEST123456", role: "gui.dmg")) == nil)
    let app = root.appendingPathComponent("MacKMS.app")
    let staged = root.appendingPathComponent("staged.app")
    for url in [app, staged] {
      try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
    }
    precondition(!UpdateInstaller.canInstall(at: app))
    try Data().write(to: app.appendingPathComponent("old"))
    try Data().write(to: staged.appendingPathComponent("new"))
    func has(_ url: URL, _ name: String) -> Bool {
      FileManager.default.fileExists(atPath: url.appendingPathComponent(name).path)
    }
    do {
      try await UpdateInstaller.replace(app: app, staged: staged) { url in
        precondition(url == app && has(app, "new") && has(staged, "old"))
        throw Failure("simulated launch error")
      }
      preconditionFailure("did not report launch failure")
    } catch is Failure {}
    precondition(has(app, "old") && has(staged, "new"))
    try await UpdateInstaller.replace(app: app, staged: staged) { _ in }
    precondition(has(app, "new") && has(staged, "old"))
  }

  private static func checkService() async throws {
    let suite = "dev.machms.tests." + UUID().uuidString
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let version = "1.1.0-beta"
    for initial in [SMAppService.Status.enabled, .notRegistered, .requiresApproval] {
      let agent = TestAgent(initial)
      let old = Manager(agent: agent, request: { _, _ in preconditionFailure("resumed polling during swap") })
      try await old.installApplication(version: version, defaults: defaults) {
        precondition(old.installingApplication && agent.status != .enabled)
        await old.refresh()
      }
      let new = Manager(agent: agent)
      await new.resumeAfterUpdate(version: "other", defaults: defaults)
      precondition(!agent.actions.contains("register"))
      await new.resumeAfterUpdate(version: version, defaults: defaults)
      precondition(agent.status == initial)
      agent.status = .notRegistered
      await new.resumeAfterUpdate(version: version, defaults: defaults)
      precondition(agent.actions == (initial == .enabled ? ["unregister", "register"] : []))
    }
    let agent = TestAgent(.enabled)
    let model = Manager(agent: agent, request: { _, _ in Reply(locked: false) })
    do {
      try await model.installApplication(version: version, defaults: defaults) { throw Failure("swap failed") }
      preconditionFailure("did not report swap failure")
    } catch is Failure {}
    precondition(!model.installingApplication && model.connected && agent.status == .enabled)
    model.screenLocked()
    do {
      try await model.installApplication(version: version, defaults: defaults) { preconditionFailure("locked") }
      preconditionFailure("accepted update while locked")
    } catch is Failure {}
    precondition(agent.actions == ["unregister", "register"])
  }

  static func main() async throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? fm.removeItem(at: root) }
    try checkVersions()
    try await checkFiles(root)
    try await checkService()
    print("GitHub Latest, version checks, package validation, atomic swap, rollback and service handoff OK")
  }
}
