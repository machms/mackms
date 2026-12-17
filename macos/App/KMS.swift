import AppKit
import ServiceManagement
import SwiftUI

@main struct KMSApp: App {
  @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
  @StateObject private var model = Manager()
  private static let supportEmail = "help@machms.dev"

  private static func copyCLICommand(uninstall: Bool) {
    let installer = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/install-mkms.sh")
    let path = installer.path.replacingOccurrences(of: "'", with: "'\\''")
    let command = "/bin/bash '\(path)'" + (uninstall ? " --uninstall" : "")
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(command, forType: .string)
  }

  init() {
    if CommandLine.arguments.dropFirst() == ["--check-connection"] {
      guard let team = Bundle.main.bundleIdentifier?.split(separator: ".").dropFirst(2).first,
        exchange(Request(action: "status"), team: String(team)).error == nil
      else { exit(1) }
      print("GUI XPC OK")
      exit(0)
    }
  }
  var body: some Scene {
    Window("MacKMS", id: "main") {
      Dashboard().environmentObject(model).task {
        await model.resumeAfterUpdate()
        while !Task.isCancelled {
          await model.refresh()
          try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
      }
    }
      .defaultSize(width: 1000, height: 620)
      .commands {
        CommandGroup(replacing: .appInfo) {
          Button(L("关于 MacKMS", "About MacKMS")) {
            let contact = NSAttributedString(
              string: Self.supportEmail,
              attributes: [.foregroundColor: NSColor.labelColor, .font: NSFont.systemFont(ofSize: 13)])
            NSApp.orderFrontStandardAboutPanel(options: [
              .applicationVersion: MacKMSVersion.about, .credits: contact,
            ])
          }
        }
        CommandGroup(after: .appInfo) {
          Button(L("检查更新…", "Check for Updates…")) { UpdateWindow.open(manager: model) }
          Divider()
          Menu(L("命令行工具", "Command Line Tools")) {
            Button(L("复制 mkms 安装命令", "Copy mkms Install Command")) {
              Self.copyCLICommand(uninstall: false)
            }
            Button(L("复制 mkms 卸载命令", "Copy mkms Uninstall Command")) {
              Self.copyCLICommand(uninstall: true)
            }
          }
        }
        CommandGroup(replacing: .help) {
          Text(verbatim: Self.supportEmail)
        }
      }
    Settings { MCPIntegration() }
  }
}
