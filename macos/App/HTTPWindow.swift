import AppKit
import SwiftUI

// Only the alias is used for window identity. Keep drafts out of restoration data.
@MainActor final class HTTPWindow: NSObject, ObservableObject, NSWindowDelegate {
  private static var editors = [String: HTTPWindow]()
  private let key: String
  private var window: NSWindow?
  @Published var closeRequest = 0

  init(_ key: String) { self.key = key }

  static func open(
    _ original: Summary?, model: Manager, back: (() -> Void)? = nil, saved: ((String, String) -> Void)? = nil
  ) {
    let key = original?.name ?? ""
    if let w = editors[key]?.window {
      w.makeKeyAndOrderFront(nil)
      return
    }
    let editor = HTTPWindow(key)
    editors[key] = editor
    let view = HTTPSettings(original: original, back: back, editor: editor, saved: saved).environmentObject(model)
    let controller = NSHostingController(rootView: view)
    let w = NSWindow(contentViewController: controller)
    editor.window = w
    w.isRestorable = false
    w.isReleasedWhenClosed = false
    w.delegate = editor
    w.styleMask = [.closable, .resizable, .titled, .miniaturizable]
    w.title = key.isEmpty ? L("新增 HTTP / HTTPS 代理", "New HTTP/HTTPS Proxy") : "HTTP · \(key)"
    w.contentMinSize = NSSize(width: 730, height: 500)
    let screen = NSScreen.main?.visibleFrame.size ?? NSSize(width: 1280, height: 800)
    w.setContentSize(
      NSSize(width: min(1180, screen.width - 44), height: min(760, screen.height - 86)))
    w.center()
    w.makeKeyAndOrderFront(nil)
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    closeRequest += 1
    return false
  }

  func close() {
    if let sheet = window?.attachedSheet { window?.endSheet(sheet) }
    window?.close()
  }

  func windowWillClose(_ notification: Notification) {
    window = nil
    Self.editors.removeValue(forKey: key)
  }
}
