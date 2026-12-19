import AppKit
import os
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
  enum DownloadStage: Equatable {
    case downloading(DownloadProgress)
    case verifying
  }
  typealias Downloader = (
    UpdateRelease.Package, URL, String,
    @escaping @Sendable (DownloadProgress) -> Void,
    @escaping @Sendable () async -> Void
  ) async throws -> URL

  private struct PendingProgress {
    var latest: DownloadProgress?
    var scheduled = false
  }

  private static var current: UpdateWindow?
  static var isInstalling: Bool { current?.operation == .install }
  private var window: NSWindow?
  private var task: Task<Void, Never>?
  private var sequence = 0
  private let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  private let manager: Manager
  private let check: () async throws -> UpdateRelease
  private let download: Downloader
  let installed: String
  let local: ReleaseVersion?
  @Published private(set) var operation: Operation?
  @Published private(set) var downloadStage: DownloadStage?
  @Published private(set) var release: UpdateRelease?
  @Published private(set) var image: URL?
  @Published private(set) var errorMessage: String?

  init(
    manager: Manager, installed: String = MacKMSVersion.current,
    check: @escaping () async throws -> UpdateRelease = { try await UpdateFeed.check(.manual) },
    download: @escaping Downloader = { package, directory, team, onProgress, onVerifying in
      try await UpdateFeed.download(
        package, to: directory, team: team, onProgress: onProgress, onVerifying: onVerifying)
    }
  ) {
    self.manager = manager
    self.installed = installed
    self.local = ReleaseVersion(installed, local: true)
    self.check = check
    self.download = download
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
    sequence += 1
    task?.cancel()
    task = nil
    operation = nil
    downloadStage = nil
    image = nil
    try? FileManager.default.removeItem(at: directory)
    window = nil
    Self.current = nil
  }

  func cancel() {
    guard let current = operation, current != .install else { return }
    sequence += 1
    task?.cancel()
    task = nil
    operation = nil
    downloadStage = nil
    errorMessage = nil
    try? FileManager.default.removeItem(at: directory)
  }

  private func applyDownloadProgress(_ progress: DownloadProgress, for id: Int) {
    guard sequence == id, operation == .download, case .downloading(let current) = downloadStage else { return }
    let updated = DownloadProgress(received: max(current.received, progress.received), total: progress.total)
    if updated != current { downloadStage = .downloading(updated) }
  }

  private func beginVerification(for id: Int) {
    guard sequence == id, operation == .download else { return }
    downloadStage = .verifying
  }

  func start(_ next: Operation) {
    guard operation == nil else { return }
    sequence += 1
    let id = sequence
    operation = next
    errorMessage = nil
    downloadStage = nil
    if next == .check || next == .download {
      image = nil
      try? FileManager.default.removeItem(at: directory)
    }
    if next == .download, let package = release?.package {
      downloadStage = .downloading(DownloadProgress(received: 0, total: package.size))
    }
    task = Task {
      defer {
        if sequence == id {
          operation = nil
          downloadStage = nil
          task = nil
        }
      }
      do {
        try Task.checkCancellation()
        guard let local else { throw Failure(L("无法识别本机版本。", "Unrecognized local version.")) }
        switch next {
        case .check:
          release = nil
          let latest = try await check()
          guard sequence == id, !Task.isCancelled else { return }
          release = latest
        case .download:
          guard let release, release.version > local, release.supports(), let package = release.package else { return }
          downloadStage = .downloading(DownloadProgress(received: 0, total: package.size))
          try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
          let pending = OSAllocatedUnfairLock(initialState: PendingProgress())
          let downloaded = try await download(
            package, directory, manager.team,
            { progress in
              let shouldSchedule = pending.withLock { state -> Bool in
                if let existing = state.latest {
                  state.latest = DownloadProgress(
                    received: max(existing.received, progress.received), total: progress.total)
                } else {
                  state.latest = progress
                }
                guard !state.scheduled else { return false }
                state.scheduled = true
                return true
              }
              guard shouldSchedule else { return }
              Task { @MainActor in
                let latest = pending.withLock { state -> DownloadProgress? in
                  state.scheduled = false
                  defer { state.latest = nil }
                  return state.latest
                }
                guard let latest else { return }
                self.applyDownloadProgress(latest, for: id)
              }
            },
            {
              await self.beginVerification(for: id)
            })
          guard sequence == id, !Task.isCancelled else {
            try? FileManager.default.removeItem(at: downloaded)
            return
          }
          image = downloaded
        case .install:
          guard let release, let image, release.version > local else { return }
          try await UpdateInstaller.install(image: image, release: release, manager: manager)
          try? FileManager.default.removeItem(at: directory)
          operation = nil
          NSApp.terminate(nil)
        }
      } catch {
        guard sequence == id, !Task.isCancelled else { return }
        if next == .download {
          image = nil
          try? FileManager.default.removeItem(at: directory)
        } else if next == .install {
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

  private static func byteSummary(_ progress: DownloadProgress) -> String {
    let formatter = ByteCountFormatter()
    formatter.countStyle = .file
    formatter.allowsNonnumericFormatting = false
    return formatter.string(fromByteCount: progress.received)
      + " / " + formatter.string(fromByteCount: progress.total)
  }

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
          switch operation {
          case .check:
            HStack(spacing: 10) {
              ProgressView().controlSize(.small)
              Text(L("正在检查更新…", "Checking for updates…"))
            }
          case .download:
            switch update.downloadStage {
            case .downloading(let progress):
              VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline) {
                  Text(L("正在下载安装包…", "Downloading installer…"))
                  Spacer()
                  Text("\(progress.percent)%")
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                }
                ProgressView(value: progress.fraction, total: 1)
                  .progressViewStyle(.linear)
                Text(Self.byteSummary(progress))
                  .font(.caption)
                  .foregroundStyle(.secondary)
                  .monospacedDigit()
              }
            case .verifying:
              HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text(L("正在验证安装包…", "Verifying installer…"))
              }
            case nil:
              HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text(L("正在下载安装包…", "Downloading installer…"))
              }
            }
          case .install:
            HStack(spacing: 10) {
              ProgressView().controlSize(.small)
              Text(L("正在验证并安装更新，请勿退出…", "Verifying and installing. Keep MacKMS open…"))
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
        } else if update.operation == .download {
          Button(L("取消", "Cancel")) { update.cancel() }.keyboardShortcut(.cancelAction)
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
