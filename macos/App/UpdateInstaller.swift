import AppKit
import Foundation

enum UpdateInstaller {
  private struct RollbackFailed: Error {}
  static func canInstall(at app: URL) -> Bool {
    let fm = FileManager.default
    let folder = app.deletingLastPathComponent()
    let locations = ["/Applications", fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path]
    return app.lastPathComponent == "MacKMS.app" && locations.contains(folder.path)
      && app.resolvingSymlinksInPath().path == app.path && fm.isWritableFile(atPath: folder.path)
      && fm.isWritableFile(atPath: app.path)
  }

  // Use absolute system tool paths, with no shell or inherited installer options.
  private static func run(_ command: String, _ arguments: [String]) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: command)
    process.arguments = arguments
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
    try process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
      throw Failure(L("无法处理更新镜像。请重新下载或手动安装。", "Could not process the update image. Download it again or install manually."))
    }
  }

  static func verifySignature(_ file: URL, team: String, role: String) throws {
    guard team.range(of: #"^[A-Z0-9]{10}\z"#, options: .regularExpression) != nil else {
      throw Failure(L("请使用签名版 MacKMS。", "Use a signed copy of MacKMS."))
    }
    let rule = requirement(team, "dev.machms.\(team).\(role)")
      + " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
      + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and notarized"
    do {
      try run("/usr/bin/codesign", ["--verify", "--strict", "--all-architectures", "--deep", "-R=" + rule, file.path])
    } catch {
      throw Failure(L("更新未通过 Developer ID 签名或 Apple 公证检查。", "Developer ID signature or Apple notarization check failed."))
    }
  }

  static func validateBundle(_ app: URL, team: String, version: ReleaseVersion) throws {
    let helpers = app.appendingPathComponent("Contents/Helpers")
    guard app.resolvingSymlinksInPath().path == app.path else { throw invalidBundle }
    try verifySignature(app, team: team, role: "gui")
    for (file, role) in [("kmsd.app", "kmsd"), ("mkms", "cli"), ("kms-proxy", "proxy"), ("kms-python", "python")] {
      try verifySignature(helpers.appendingPathComponent(file), team: team, role: role)
    }
    guard let bundle = Bundle(url: app), let info = bundle.infoDictionary,
      bundle.bundleIdentifier == "dev.machms.\(team).gui",
      info["MacKMSVersion"] as? String == version.label,
      info["CFBundleShortVersionString"] as? String == version.numeric,
      let daemon = Bundle(url: helpers.appendingPathComponent("kmsd.app")),
      daemon.infoDictionary?["CFBundleShortVersionString"] as? String == version.numeric,
      let build = info["CFBundleVersion"] as? String, daemon.infoDictionary?["CFBundleVersion"] as? String == build,
      let archs = bundle.executableArchitectures,
      archs.contains(NSNumber(value: GitHubRelease.architecture == "arm64" ? CPU_TYPE_ARM64 : CPU_TYPE_X86_64))
    else { throw invalidBundle }
    if let minimum = info["LSMinimumSystemVersion"] as? String {
      let system = ProcessInfo.processInfo.operatingSystemVersion
      let current = "\(system.majorVersion).\(system.minorVersion).\(system.patchVersion)"
      guard current.compare(minimum, options: .numeric) != .orderedAscending else {
        throw Failure(L("此版本需要 macOS \(minimum) 或更高版本。", "This update requires macOS \(minimum) or later."))
      }
    }
  }

  private static var invalidBundle: Failure {
    Failure(L("应用版本、架构或组件与更新不匹配。", "The app version, architecture or components do not match the update."))
  }

  // Copy the complete bundle to the destination volume before touching the
  // installed app or stopping any proxies. Never run anything from the image.
  static func stage(
    image: URL, folder: URL, version: ReleaseVersion, team: String
  ) throws -> URL {
    try verifySignature(image, team: team, role: "gui.dmg")
    let fm = FileManager.default
    let mount = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try fm.createDirectory(at: mount, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { _ = rmdir(mount.path) }
    try run("/usr/bin/hdiutil", ["attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mount.path, image.path])
    let staged = folder.appendingPathComponent("MacKMS.app")
    do {
      let source = mount.appendingPathComponent("MacKMS.app")
      guard try source.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink == false
      else { throw invalidBundle }
      try fm.copyItem(at: source, to: staged)
    } catch {
      try? run("/usr/bin/hdiutil", ["detach", mount.path])
      throw error
    }
    try run("/usr/bin/hdiutil", ["detach", mount.path])
    try validateBundle(staged, team: team, version: version)
    return staged
  }

  private static func swap(_ app: URL, _ staged: URL) throws {
    guard renamex_np(app.path, staged.path, UInt32(RENAME_SWAP)) == 0 else {
      throw Failure(L("无法替换应用。请保存 DMG 后手动安装。", "Could not replace the app. Save the DMG and install manually."))
    }
  }

  @MainActor static func launch(_ app: URL) async throws {
    let config = NSWorkspace.OpenConfiguration()
    config.createsNewApplicationInstance = true
    let launched = try await NSWorkspace.shared.openApplication(at: app, configuration: config)
    guard launched.processIdentifier != getpid(), !launched.isTerminated else { throw invalidBundle }
  }

  // After a successful swap the staging path holds the user's previous app.
  // Only discard it after launch succeeds or after successfully swapping back.
  @MainActor static func replace(
    app: URL, staged: URL, launch: (URL) async throws -> Void
  ) async throws {
    try swap(app, staged)
    do {
      try await launch(app)
    } catch {
      do { try swap(app, staged) } catch { throw RollbackFailed() }
      throw Failure(L("新版启动失败，已恢复旧版本。", "The new app failed to launch. The previous version was restored."))
    }
  }

  @MainActor static func install(
    image: URL, release: GitHubRelease.Check, manager: Manager
  ) async throws {
    let app = Bundle.main.bundleURL
    guard canInstall(at: app), let local = ReleaseVersion(MacKMSVersion.current, local: true),
      release.version > local, try await GitHubRelease.check() == release
    else { throw Failure(L("可用版本或安装位置已改变，请重新检查更新。", "The release or install location changed. Check for updates again.")) }
    let fm = FileManager.default
    func installedFileNumber() throws -> NSNumber {
      guard let number = try fm.attributesOfItem(atPath: app.path)[.systemFileNumber] as? NSNumber
      else { throw invalidBundle }
      return number
    }
    let installedID = try installedFileNumber()
    let folder = app.deletingLastPathComponent().appendingPathComponent(".MacKMS-\(UUID().uuidString)")
    try fm.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    var keepBackup = false
    defer { if !keepBackup { try? fm.removeItem(at: folder) } }
    let team = manager.team
    let staged = try await Task.detached {
      try stage(image: image, folder: folder, version: release.version, team: team)
    }.value
    try Task.checkCancellation()
    let info = try Data(contentsOf: app.appendingPathComponent("Contents/Info.plist"))
    let fields = try PropertyListSerialization.propertyList(from: info, format: nil) as? [String: Any]
    guard fields?["MacKMSVersion"] as? String == MacKMSVersion.current,
      fields?["CFBundleIdentifier"] as? String == Bundle.main.bundleIdentifier,
      canInstall(at: app) else { throw invalidBundle }
    try await manager.installApplication(version: release.version.label) {
      // Don't overwrite a different install if Finder or another updater got here first.
      guard try installedFileNumber() == installedID else { throw invalidBundle }
      do {
        try await replace(app: app, staged: staged, launch: launch)
      } catch is RollbackFailed {
        keepBackup = true
        throw Failure(L("无法恢复旧版本。备份保留在 \(staged.path)", "Could not restore the previous version. Backup saved at \(staged.path)"))
      }
    }
  }
}
