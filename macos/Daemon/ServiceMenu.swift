import AppKit

// The menu belongs to the LaunchAgent, so it also works with only CLI clients.
@MainActor final class ServiceMenu: NSObject {
  let menu = NSMenu()
  private var item: NSStatusItem?
  private let team: String
  private let confirmQuit: () -> Bool
  private let quit: () -> Void

  init(team: String, confirmQuit: (() -> Bool)? = nil, quit: @escaping () -> Void) {
    self.team = team
    self.confirmQuit = confirmQuit ?? Self.askToQuit
    self.quit = quit
    super.init()
    let title = "MacKMS" + (MacKMSVersion.serviceBuild.map { " · " + $0 } ?? "")
    menu.addItem(withTitle: title, action: nil, keyEquivalent: "").isEnabled = false
    menu.addItem(.separator())
    menu.addItem(
      withTitle: L("打开 MacKMS", "Open MacKMS"), action: #selector(openManager), keyEquivalent: ""
    ).target = self
    menu.addItem(
      withTitle: L("退出后台服务…", "Quit Background Service…"), action: #selector(quitService),
      keyEquivalent: ""
    ).target = self
  }

  func show() {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    let label = L("MacKMS 后台服务", "MacKMS Background Service")
    item.button?.image = NSImage(systemSymbolName: "square.3.layers.3d", accessibilityDescription: label)
    item.button?.toolTip = label
    item.button?.sendAction(on: [.leftMouseDown, .rightMouseDown])
    item.menu = menu
    self.item = item
  }

  @objc private func openManager() {
    let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent()
    do {
      _ = try verifiedHelper(app, team: team, role: "gui")
      NSWorkspace.shared.openApplication(at: app, configuration: .init())
    } catch {
      let alert = NSAlert()
      alert.messageText = L("请从「应用程序」打开签名版 MacKMS。", "Open a signed copy of MacKMS from Applications.")
      alert.runModal()
    }
  }

  private static func askToQuit() -> Bool {
    let alert = NSAlert()
    alert.messageText = L("退出 MacKMS 后台服务？", "Quit the MacKMS background service?")
    alert.informativeText = L(
      "将停止所有代理并结束会话，已保存的密钥和配置会保留。下次连接时服务会重新启动。",
      "All proxies will stop and sessions will end. Saved secrets and settings are kept. The service will restart on the next connection.")
    alert.addButton(withTitle: L("取消", "Cancel")).keyEquivalent = "\u{1b}"
    alert.addButton(withTitle: L("退出后台服务", "Quit Background Service")).hasDestructiveAction = true
    NSApp.activate(ignoringOtherApps: true)
    return alert.runModal() == .alertSecondButtonReturn
  }

  @objc private func quitService() {
    guard confirmQuit() else { return }
    quit()
  }
}
