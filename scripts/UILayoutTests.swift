import AppKit
import SwiftUI

// Render only views created by this process. No service, user preferences,
// accessibility automation, screenshots of the desktop, or live records.
@main @MainActor struct UILayoutTests {
  static func main() throws {
    _ = NSApplication.shared
    for language in [AppLanguage.chinese, .english] {
      try AppLanguage.$current.withValue(language) { try check(language) }
    }
  }

  private static func check(_ language: AppLanguage) throws {
    let profiles = [
      Profile(name: "dev/billing", kind: "env", values: ["token": "fixture"]).summary,
      Profile(name: "dev/maps", kind: "env", values: ["api_key": "fixture"]).summary,
    ]
    let env = EnvironmentProfile(
      name: "orders-dev",
      mappings: [
        EnvironmentMapping(path: "dev/billing", field: "token", variable: "BILLING_TOKEN"),
        EnvironmentMapping(path: "dev/maps", field: "api_key", variable: "MAPS_API_KEY"),
      ])
    let manager = Manager(serviceStatus: { .enabled }) { _, _ in
      Reply(profiles: profiles, locked: false, environments: [env])
    }
    manager.connected = true
    manager.profiles = profiles
    manager.environments = [env]
    precondition(env.command == "mkms run -p orders-dev -- python ./xx.py")
    let fields = ["token", "api_key"]
    let duplicate = language == .chinese ? "字段名已存在" : "This field name is already in use."
    precondition(AddFieldSheet.issue(for: "token", existing: fields) == duplicate)
    let version = language == .chinese ? "1.0 内测版" : "1.0 Beta"
    precondition(MacKMSVersion.display("1.0-beta") == version)
    for name in ["", " ", "token", "api_key", "1token", "bad-key", "key\n", "密钥",
                 String(repeating: "a", count: 129)] {
      precondition(AddFieldSheet.issue(for: name, existing: fields) != nil)
    }
    for name in ["TOKEN", "_key2", String(repeating: "a", count: 128)] {
      precondition(AddFieldSheet.issue(for: name, existing: fields) == nil)
    }
    let original = Profile(name: "test", kind: "env", values: ["token": "x", "api_key": "y"])
    var secret = SecretDraft(original.summary)
    precondition(!secret.complete)
    secret.remove("api_key")
    precondition(secret.complete)
    let deletion = secret.request(name: original.name)
    precondition(deletion.action == "save-secret-fields" && deletion.version == original.version)
    precondition(deletion.removedFields == ["api_key"] && deletion.values == [:])
    secret.undoRemoval("api_key")
    precondition(!secret.complete && secret.request(name: original.name).removedFields == nil)
    secret.set("token", to: "draft")
    secret.remove("token")
    precondition(secret.request(name: original.name).values == [:])
    secret.undoRemoval("token")
    precondition(secret.request(name: original.name).values == ["token": "draft"])
    secret.remove("token")
    secret.remove("api_key")
    precondition(!secret.complete)
    secret.add("fresh")
    precondition(!secret.complete)
    secret.set("fresh", to: "new")
    precondition(secret.complete)
    let mixed = secret.request(name: original.name)
    precondition(mixed.values == ["fresh": "new"] && mixed.removedFields == ["api_key", "token"])
    secret.remove("fresh")
    secret.set("fresh", to: "late update")
    precondition(!secret.complete && secret.values["fresh"] == nil)
    var created = SecretDraft(nil)
    created.add("only")
    created.set("only", to: "fixture")
    precondition(created.complete && created.request(name: "new").action == "save")
    created.remove("only")
    precondition(!created.complete && created.removed.isEmpty && created.values.isEmpty)
    let route = HTTPRoute(
      name: "订单详情", regex: true,
      path: "^/(?P<region>[a-z]{2})/orders/(?P<id>[0-9]+)$", output: "/v2/purchases/${id}",
      pre: HTTPScript(name: "sign_order", source: "def pre(ctx):\n    pass", read: "KEY"))
    let host = HTTPDomain(
      input: "orders.long-domain-for-layout-check.example.test",
      origin: "https://orders.example.test:8080", routes: [route])
    let old = HTTPConfig(hosts: [host])
    var next = old
    next.hosts[0].routes[0].pre.mode = "pooled"
    let lines = next.differences(from: old, oldPort: 18081, port: "18081")
    let transition = language == .chinese ? "独立进程 → 进程池执行" : "Separate Process → Process Pool"
    let memory = language == .chinese ? "内存" : "memory"
    precondition(lines.contains { $0.contains(transition) })
    precondition(lines.contains { $0.contains("KEY") && $0.contains(memory) })
    precondition(lines.contains { $0.contains(route.name) })
    precondition(old.differences(from: old, oldPort: 18081, port: "18081").isEmpty)
    let directory = URL(fileURLWithPath: "build/ui-tests/\(language.rawValue)", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    func render<V: View>(
      _ view: V, _ label: String, _ width: CGFloat, _ height: CGFloat, _ dark: Bool
    ) throws {
      let size = NSSize(width: width, height: height)
      let window = NSWindow(
        contentRect: NSRect(origin: .zero, size: size),
        styleMask: [.borderless], backing: .buffered, defer: false)
      window.isReleasedWhenClosed = false
      window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
      let content = NSHostingView(
        rootView: view.environmentObject(manager)
          .environment(\.locale, Locale(identifier: language.rawValue))
          .environment(\.colorScheme, dark ? .dark : .light).environment(\.dynamicTypeSize, .xLarge)
          .background(Color(nsColor: .windowBackgroundColor)))
      window.contentView = content
      window.setContentSize(size)
      defer { window.close() }
      RunLoop.current.run(until: Date().addingTimeInterval(0.12))
      content.layoutSubtreeIfNeeded()
      guard content.bounds.width <= width + 1, content.bounds.height <= height + 1,
        let image = content.bitmapImageRepForCachingDisplay(in: content.bounds)
      else { throw Failure("layout overflow: \(label) \(content.bounds)") }
      content.cacheDisplay(in: content.bounds, to: image)
      guard let png = image.representation(using: .png, properties: [:]), png.count > 5000 else {
        throw Failure("empty view: \(label)")
      }
      try png.write(to: directory.appendingPathComponent(label + ".png"))
    }
    for width: CGFloat in [760, 940, 1280] {
      for dark in [false, true] {
        try render(
          HTTPSettings(original: nil, back: nil, editor: HTTPWindow("")),
          "access-\(Int(width))-\(dark ? "dark" : "light")", width, 570, dark)
        let editor = HTTPDomainEditor(
          host: .constant(host), wide: width >= 1120,
          navigation: .constant(DomainNavigation()),
          selection: .constant(route.id), focused: .constant(nil), test: { _, _ in }, remove: {})
        try render(
          editor, "route-\(Int(width))-\(dark ? "dark" : "light")",
          width < 850 ? width : width - 190, 530, dark)
      }
    }
    let trial = HTTPTrial(domain: host, route: route, mode: "pre")
    precondition(trial.sample("pre").body.isEmpty)
    precondition(trial.sample("post").body.contains("token"))
    try render(EnvironmentProfiles(copy: { _ in }), "profile", 585, 425, false)
    try render(ConfigurationSheet(item: EditItem(original: nil, kind: "")), "protocols", 490, 620, false)
    try render(
      HTTPTrialView(trial: HTTPTrial(domain: host, route: route, mode: "pre")), "trial", 665, 640,
      true)
    try render(Editor(EditItem(original: nil, kind: "redis")), "redis", 520, 590, false)
    try render(Editor(EditItem(original: nil, kind: "env")), "new-secret", 520, 590, false)
    try render(
      Editor(EditItem(original: profiles[0], kind: "env")), "edit-secret", 520, 590, true)
    try render(AddFieldSheet(existing: fields, add: { _ in }), "add-field", 360, 150, false)
    for spec in protocolList {
      let user = LocalLogin.usesUsername(spec.id) ? "orders" : ""
      let login = LocalLogin(username: user, password: "test-local-only")
      precondition(login.issue(for: spec.id) == nil)
      precondition(LocalLogin(username: user).issue(for: spec.id) != nil)
      precondition(LocalLogin(username: user, password: "bad\n").issue(for: spec.id) != nil)
      var p = Profile(name: "dev-\(spec.id)", kind: spec.id, values: [:],
                      port: spec.defaultPort, access: "session")
      if spec.id == "http" { p.http = HTTPConfig(group: "apps") }
      try render(ConnectionSettings(proxy: p.summary, copy: { _ in }),
                 "connection-\(spec.id)", 510, 505, false)
      if spec.id == "trino" {
        precondition(LocalLogin(username: user, password: "a b").issue(for: spec.id) != nil)
        precondition(LocalLogin(username: user, password: "口令").issue(for: spec.id) != nil)
      }
      if spec.supportsBucketMode || spec.id == "trino" {
        let height: CGFloat = spec.id == "trino" ? 640 : 590
        try render(Editor(EditItem(original: nil, kind: spec.id)), "new-\(spec.id)", 520, height, false)
        p.values = Dictionary(uniqueKeysWithValues: spec.fields.filter { spec.id == "trino" || $0.required }
          .map { ($0.key, "fixture") })
        precondition(p.summary.bucketMode == nil)
        try render(Editor(EditItem(original: p.summary, kind: spec.id)), "edit-\(spec.id)", 520, height, true)
      }
      if spec.supportsBucketMode {
        p.bucketMode = .original
        precondition(p.summary.bucketMode == .original)
      }
      p.localLogin = login
      let summary = try JSONEncoder().encode(p.summary)
      precondition(p.summary.localUsername == user && !String(decoding: summary, as: UTF8.self).contains(login.password))
      try render(ConnectionSettings(proxy: p.summary, copy: { _ in }),
                 "connected-\(spec.id)", 510, 505, true)
    }
    print("SwiftUI OK · \(language.rawValue) · 760 / 940 / 1280 pt, light and dark, Profile, secrets, Redis, Trino and simulation")
  }
}
