import AppKit
import SwiftUI
import UniformTypeIdentifiers

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    UpdateWindow.isInstalling ? .terminateCancel : .terminateNow
  }
}

// A single, non-restorable window. Only explicit user actions start a check.
@MainActor final class UpdateWindow: NSObject, ObservableObject, NSWindowDelegate {
  enum Operation { case check, download, install }
  private static var current: UpdateWindow?
  static var isInstalling: Bool { current?.operation == .install }
  private var window: NSWindow?
  private var task: Task<Void, Never>?
  private let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  private let manager: Manager
  private let check: () async throws -> UpdateRelease
  let installed: String
  let local: ReleaseVersion?
  @Published private(set) var operation: Operation?
  @Published private(set) var release: UpdateRelease?
  @Published private(set) var image: URL?
  @Published private(set) var errorMessage: String?

  init(
    manager: Manager, installed: String = MacKMSVersion.current,
    check: @escaping () async throws -> UpdateRelease = { try await UpdateFeed.check(.manual) }
  ) {
    self.manager = manager
    self.installed = installed
    self.local = ReleaseVersion(installed, local: true)
    self.check = check
  }

  static func open(manager: Manager) {
    if let existing = current {
      existing.window?.makeKeyAndOrderFront(nil)
      if existing.image == nil { existing.start(.check) }
      return
    }
    let controller = UpdateWindow(manager: manager)
    current = controller
    let content = NSHostingController(rootView: UpdateView(update: controller))
    let window = NSWindow(contentViewController: content)
    controller.window = window
    window.title = L("软件更新", "Software Update")
    window.styleMask = [.titled, .closable]
    window.delegate = controller
    window.isRestorable = false
    window.isReleasedWhenClosed = false
    window.center()
    window.makeKeyAndOrderFront(nil)
    controller.start(.check)
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool { operation != .install }

  func windowWillClose(_ notification: Notification) {
    task?.cancel()
    try? FileManager.default.removeItem(at: directory)
    window = nil
    Self.current = nil
  }

  func start(_ next: Operation) {
    guard operation == nil else { return }
    operation = next
    errorMessage = nil
    task = Task {
      defer {
        operation = nil
        task = nil
      }
      do {
        try Task.checkCancellation()
        guard let local else { throw Failure(L("无法识别本机版本。", "Unrecognized local version.")) }
        switch next {
        case .check:
          release = nil
          release = try await check()
        case .download:
          guard let release, release.version > local, release.supports(), let package = release.package else { return }
          try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
          image = try await UpdateFeed.download(package, to: directory, team: manager.team)
        case .install:
          guard let release, let image, release.version > local else { return }
          try await UpdateInstaller.install(image: image, release: release, manager: manager)
          try? FileManager.default.removeItem(at: directory)
          operation = nil
          NSApp.terminate(nil)
        }
      } catch {
        if Task.isCancelled { return }
        if next == .install {
          // A pause, changed manifest or invalid image invalidates the saved selection.
          image = nil
          release = nil
          try? FileManager.default.removeItem(at: directory)
        }
        errorMessage = (error as? Failure)?.message ?? L(
          "更新失败，请检查网络和磁盘空间后重试。", "Check your connection and available disk space, then try again.")
      }
    }
  }

  func saveImage() {
    guard let image, let window else { return }
    let panel = NSSavePanel()
    panel.nameFieldStringValue = image.lastPathComponent
    panel.allowedContentTypes = [.diskImage]
    panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
    panel.beginSheetModal(for: window) { [weak self] result in
      guard result == .OK, let url = panel.url else { return }
      do {
        try Data(contentsOf: image, options: .mappedIfSafe).write(to: url, options: .atomic)
        NSWorkspace.shared.activateFileViewerSelecting([url])
      } catch {
        self?.errorMessage = L("无法保存 DMG，请选择其他位置。", "Could not save the DMG. Choose another location.")
      }
    }
  }

  func close() { window?.performClose(nil) }
}

struct UpdateView: View {
  @ObservedObject var update: UpdateWindow
  @State private var confirming = false
  private var canInstall: Bool { UpdateInstaller.canInstall(at: Bundle.main.bundleURL) }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 14) {
        Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 60, height: 60)
        VStack(alignment: .leading, spacing: 5) {
          Text("MacKMS").font(.title2.bold())
          Text(L("本机版本", "Installed") + "  " + update.installed + "  ·  " + UpdateFeed.architecture)
            .foregroundStyle(.secondary)
        }
      }
      Divider()
      VStack(alignment: .leading, spacing: 8) {
        if let operation = update.operation {
          HStack(spacing: 10) {
            ProgressView().controlSize(.small)
            switch operation {
            case .check: Text(L("正在检查更新…", "Checking for updates…"))
            case .download: Text(L("正在下载并验证安装包…", "Downloading and verifying the installer…"))
            case .install: Text(L("正在验证并安装更新，请勿退出…", "Verifying and installing. Keep MacKMS open…"))
            }
          }
        } else if let release = update.release, let local = update.local {
          let label = release.version.label
          if update.image != nil {
            Text(L("已验证 MacKMS \(label)", "MacKMS \(label) verified")).font(.headline)
            Text(canInstall
              ? L("可以直接安装，也可以保存 DMG 稍后安装。", "Install now or save the DMG for later.")
              : L("当前位置不支持直接更新。请保存 DMG，退出应用和后台服务后，将新版拖入「应用程序」。",
                  "Save the DMG, quit MacKMS and its background service, then drag the new app to Applications."))
          } else if release.version > local {
            Text(L("有新版本 \(label)", "MacKMS \(label) is available")).font(.headline)
            if !release.supports() {
              Text(L("此版本需要 macOS \(release.minimumMacOS) 或更高版本。",
                     "This update requires macOS \(release.minimumMacOS) or later."))
            } else if let package = release.package {
              Text(package.name + "  ·  " + ByteCountFormatter.string(fromByteCount: package.size, countStyle: .file))
                .foregroundStyle(.secondary)
            } else {
              Text(L("此版本没有适用于 \(UpdateFeed.architecture) 的安装包。",
                     "No installer is available for \(UpdateFeed.architecture)."))
            }
          } else {
            Text(release.version == local
              ? L("已是最新版本", "MacKMS is up to date")
              : L("本机版本高于当前发布版本", "This Mac has a newer version")).font(.headline)
            Text(L("当前发布版本", "Latest release") + "  " + label).foregroundStyle(.secondary)
          }
        }
        if let error = update.errorMessage {
          Text(error).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
        }
      }.frame(maxWidth: .infinity, minHeight: 74, alignment: .leading)
      Text(L("手动检查更新会发起请求获取最新版本。", "A manual check sends a request for the latest version."))
        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      HStack {
        Link(L("查看发布说明", "Release Notes"),
          destination: update.release?.page ?? UpdateFeed.releases.appendingPathComponent("latest"))
        Spacer()
        if update.operation == nil {
          if update.image != nil {
            Button(L("保存 DMG…", "Save DMG…")) { update.saveImage() }
            if canInstall {
              Button(L("安装并重启…", "Install and Relaunch…")) { confirming = true }
                .buttonStyle(.borderedProminent)
            }
          } else if let release = update.release, let local = update.local,
            release.version > local && release.supports() && release.package != nil
          {
            if update.errorMessage == nil {
              Button(L("稍后", "Later")) { update.close() }
            } else {
              Button(L("重新检查", "Check Again")) { update.start(.check) }
            }
            Button(L("下载更新", "Download Update")) { update.start(.download) }
              .buttonStyle(.borderedProminent)
          } else {
            Button(L("重新检查", "Check Again")) { update.start(.check) }
            Button(L("完成", "Done")) { update.close() }.keyboardShortcut(.defaultAction)
          }
        } else if update.operation != .install {
          Button(L("取消", "Cancel")) { update.close() }.keyboardShortcut(.cancelAction)
        }
      }
    }
    .padding(22).frame(width: 488)
    .alert(L("安装更新并重新启动 MacKMS？", "Install and relaunch MacKMS?"), isPresented: $confirming) {
      Button(L("取消", "Cancel"), role: .cancel) {}
      Button(L("安装并重启", "Install and Relaunch"), role: .destructive) { update.start(.install) }
    } message: {
      Text(L("请先保存编辑内容。更新会停止所有代理并结束会话，保留已保存的密钥和配置。重启后需要手动启动代理。",
             "Save any edits first. Updating stops all proxies and ends sessions. Saved secrets and settings are kept. Start proxies again after relaunch."))
    }
  }
}
