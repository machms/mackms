import AppKit
import SwiftUI

// Render only views created by this process. No service, user preferences,
// accessibility automation, screenshots of the desktop, or live records.
@main @MainActor struct UILayoutTests {
  static func main() async throws {
    _ = NSApplication.shared
    for language in [AppLanguage.chinese, .english] {
      try await AppLanguage.$current.withValue(language) {
        checkServiceMenu(language)
        try await checkProxyDraft(language)
        try check(language)
      }
    }
  }

  private static func checkServiceMenu(_ language: AppLanguage) {
    var confirmed = false
    var quits = 0
    let tray = ServiceMenu(team: "TEST", confirmQuit: { confirmed }) { quits += 1 }
    let menu = tray.menu
    let open = menu.indexOfItem(withTitle: language == .chinese ? "打开 MacKMS" : "Open MacKMS")
    let quit = menu.indexOfItem(
      withTitle: language == .chinese ? "退出后台服务…" : "Quit Background Service…")
    precondition(open >= 0 && quit > open)
    precondition(menu.item(at: open)?.target === tray && menu.item(at: quit)?.target === tray)
    menu.performActionForItem(at: quit)
    precondition(quits == 0)
    confirmed = true
    menu.performActionForItem(at: quit)
    precondition(quits == 1)
  }

  private static func checkProxyDraft(_ language: AppLanguage) async throws {
    try checkSQLInterceptor()
    let name = "orders"
    var saves = [Request]()
    let manager = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { q, _ in
      guard q.action == "save" else { return Reply(locked: false) }
      saves.append(q)
      return saves.count < 3 ? Reply(error: "fixture") : Reply()
    })
    var draft = ProxyDraft(EditItem(original: nil, kind: "trino"))
    func checkIssue(_ label: String, alias: String = "orders", profiles: [Summary] = []) throws {
      do {
        _ = try draft.request(name: alias, profiles: profiles)
        preconditionFailure("Invalid proxy draft was accepted")
      } catch let failure as Failure {
        precondition(failure.message.contains(label))
      }
    }
    precondition(draft.entries == ["auth": "PASSWORD"])
    try checkIssue(language == .chinese ? "别名" : "alias", alias: "")
    draft.port = "1023"
    try checkIssue("1024")
    draft.port = "18082"
    draft.access = "loopback"
    try checkIssue(language == .chinese ? "访问策略" : "access policy")
    draft.access = "session"
    let host = language == .chinese ? "上游主机" : "Upstream Host"
    try checkIssue(host)
    draft.entries["host"] = "https://coordinator.example.test"
    try checkIssue(host)
    draft.entries["host"] = "coordinator.example.test"
    draft.entries["username"] = "fixture"
    try checkIssue(language == .chinese ? "密码或 JWT" : "Password or JWT")
    draft.entries["password"] = "fixture"
    draft.entries["auth"] = "JWT"
    let first = try draft.request(name: name, profiles: [])
    precondition(first.values?["port"] == "8443" && first.values?["auth"] == "JWT")
    for _ in 0..<2 {
      let request = try draft.request(name: name, profiles: manager.profiles)
      let saved = await manager.perform(request)
      precondition(!saved && !manager.busy && manager.failure == "fixture")
      precondition(request.values == first.values)
      manager.failure = nil
    }
    // Discard the failed draft, switch protocols, then reuse the same alias.
    draft = ProxyDraft(EditItem(original: nil, kind: "redis"))
    precondition(draft.entries.isEmpty)
    draft = ProxyDraft(EditItem(original: nil, kind: "trino"))
    precondition(draft.entries == ["auth": "PASSWORD"])
    try checkIssue(host)
    draft.entries["host"] = "other.example.test"
    draft.entries["username"] = "new-user"
    draft.entries["password"] = "new-password"
    let retry = try draft.request(name: name, profiles: manager.profiles)
    let saved = await manager.perform(retry)
    precondition(saved && saves.count == 3 && saves.allSatisfy { $0.name == name })
    precondition(retry.values?["auth"] == "PASSWORD" && retry.values?["password"] == "new-password")
    let old = Profile(name: name, kind: "trino", values: first.values!, port: 18082, access: "session").summary
    try checkIssue(language == .chinese ? "别名" : "alias", profiles: [old])
    try checkIssue(language == .chinese ? "本地端口" : "local port", alias: "new", profiles: [old])
    draft = ProxyDraft(EditItem(original: old, kind: old.kind))
    precondition(draft.entries.isEmpty && draft.retained("auth"))
    draft.entries["password"] = "replacement"
    let rotation = try draft.request(name: name, profiles: [old])
    precondition(rotation.version == old.version && rotation.values == ["password": "replacement"])
  }

  private static func checkSQLInterceptor() throws {
    let fm = FileManager.default
    let dir = URL(fileURLWithPath: "build").appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: dir, withIntermediateDirectories: false)
    defer { try? fm.removeItem(at: dir) }
    let script = dir.appendingPathComponent("policy.py")
    let src = Data("def intercept(ctx): return False".utf8)
    try src.write(to: script)
    var p = Profile(name: "fixture", kind: "trino", values: [:], port: 18082, access: "session")
    var settings = ConnectionDraft(p.summary)
    let snapshot = try SQLInterceptor.snapshot("policy.py", in: dir)
    let choice = try SQLInterceptor.read("policy.py", in: dir)
    precondition(snapshot.selection == choice)
    settings.interceptor = snapshot.selection
    let selected = try settings.request(profiles: [], scripts: dir)
    precondition(selected.interceptor == "policy.py" && selected.interceptorSHA256?.count == 64)
    p.interceptor = selected.interceptor
    p.interceptorSHA256 = selected.interceptorSHA256
    try Data("def intercept(ctx): return True".utf8).write(to: script)
    precondition(Data(snapshot.source.utf8) == src)
    precondition((try? settings.request(profiles: [], scripts: dir)) == nil)
    settings = ConnectionDraft(p.summary)
    settings.port = "19000"
    let portOnly = try settings.request(profiles: [], scripts: dir)
    precondition(portOnly.interceptor == nil && portOnly.interceptorSHA256 == nil)
    settings.interceptor = try SQLInterceptor.read("policy.py", in: dir)
    let refreshed = try settings.request(profiles: [], scripts: dir)
    precondition(refreshed.interceptorSHA256 != choice.digest && refreshed.interceptor == "policy.py")
    settings.interceptor = nil
    let disabled = try settings.request(profiles: [], scripts: dir)
    precondition(disabled.interceptor == "" && disabled.interceptorSHA256 == nil)
    try fm.createSymbolicLink(at: dir.appendingPathComponent("link.py"), withDestinationURL: script)
    for name in ["link.py", "../policy.py", "policy", "a/b.py", "a.py\n"] {
      precondition((try? SQLInterceptor.snapshot(name, in: dir)) == nil)
    }
  }

  private static func checkMCP() throws {
    let bundle = URL(fileURLWithPath: "/Applications/开发 \"Local\"/Agent's MacKMS.app")
    let view = MCPIntegration(bundle: bundle)
    precondition(view.command == bundle.path + "/Contents/Helpers/mkms")
    guard let configuration = view.configuration,
      let json = try JSONSerialization.jsonObject(with: Data(configuration.utf8)) as? [String: [String: [String: Any]]],
      let servers = json["mcpServers"], let server = servers["mackms"]
    else { preconditionFailure("Invalid MCP configuration") }
    precondition(json.count == 1 && servers.count == 1 && server.count == 2)
    precondition(server["command"] as? String == view.command && server["args"] as? [String] == ["mcp"])
  }

  private static func check(_ language: AppLanguage) throws {
    try checkMCP()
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
    let manager = Manager(serviceStatus: { .enabled }, request: { q, _ in
      if q.action == "debug" {
        return Reply(debug: DebugSnapshot(mode: .detail, lines: [
          "2026-01-01 08:00:00.000 connection.open conn=1",
          "2026-01-01 08:00:00.450 trino.sql conn=1 sql=\"SELECT 1\"",
        ]))
      }
      return Reply(profiles: profiles, locked: false, environments: [env])
    })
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
    let update = UpdateWindow(manager: manager, installed: "0.1.9-beta-dev") {
      GitHubRelease.Check(
        version: ReleaseVersion("0.1.10-beta")!, page: GitHubRelease.site,
        package: GitHubRelease.Package(
          url: GitHubRelease.site.appendingPathComponent("MacKMS-0.1.10-beta-arm64.dmg"),
          size: 30_000_000, sha256: nil))
    }
    update.start(.check)
    try render(UpdateView(update: update), "update-available", 488, 275, false)
    precondition(update.release?.version.label == "0.1.10-beta" && update.operation == nil)
    let current = UpdateWindow(manager: manager, installed: "0.1.10-beta") { update.release! }
    current.start(.check)
    try render(UpdateView(update: current), "update-current", 488, 275, true)
    precondition(current.release?.version == current.local && current.operation == nil)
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
    var proxy = Profile(name: "orders", kind: "http", values: [:], port: 18081, access: "session",
                        http: HTTPConfig(group: "apps"))
    let edit = EditItem(original: proxy.summary, kind: proxy.kind)
    precondition(edit.aliasIssue("bad/name", profiles: []) != nil)
    precondition(edit.aliasIssue("orders-new", profiles: []) == nil)
    precondition(edit.aliasIssue("orders", profiles: [proxy.summary]) == nil)
    try render(RenameProxySheet(proxy: proxy.summary), "rename-proxy", 430, 230, false)
    let live = RuntimeInfo(
      id: "fixture", name: "analytics", kind: "trino", port: 18082, access: "session",
      connections: 1, source: "test", started: 1, expires: 2, sessions: [], debugMode: .detail)
    manager.running = [live]
    try render(DebugLogSheet(proxy: live), "debug-log", 720, 460, false)
    let bundle = URL(fileURLWithPath: "/Applications/MacKMS.app")
    try render(MCPIntegration(bundle: bundle), "mcp-settings", 580, 420, false)
    try render(MCPIntegration(bundle: bundle, asSheet: true), "mcp-sheet", 580, 420, true)
    let script = try SQLInterceptor.snapshot("read_only.py", in: URL(fileURLWithPath: "macos/Resources/Interceptors"))
    try render(SQLInterceptorReview(snapshot: script, selected: .constant(script.selection)),
               "interceptor-review", 600, 420, false)
    try render(SQLInterceptorReview(snapshot: script, selected: .constant(.init(file: "read_only.py", digest: ""))),
               "interceptor-reload", 600, 420, true)
    manager.running = []
    for kind in ["redis", "http"] {
      proxy = Profile(name: "example", kind: kind, values: [:], port: 18082,
                      access: kind == "redis" ? "loopback" : "session")
      let options = ProxyDuration.allCases.map { $0.start(proxy.summary) }
      precondition(options.map(\.ttl) == [1800, 3600, 28800, nil])
      precondition(options.last?.untilShutdown == true && options.dropLast().allSatisfy { $0.untilShutdown == nil })
      if kind == "redis" {
        precondition(options.allSatisfy { $0.action == "start" && $0.names == [proxy.name] && $0.access == "loopback" })
      } else {
        precondition(options.allSatisfy { $0.action == "start-local" && $0.name == proxy.name && $0.version == proxy.version })
      }
    }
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
                 "connection-\(spec.id)", 540, 565, false)
      var settings = ConnectionDraft(p.summary)
      settings.port = "1023"
      precondition((try? settings.request(profiles: [])) == nil)
      settings.port = "12345"
      let portOnly = try settings.request(profiles: [])
      precondition(portOnly.port == 12345 && portOnly.localLogin == nil && portOnly.values == nil)
      let peer = Profile(name: "peer", kind: spec.id, values: [:], port: 12345, access: "session")
      precondition((try? settings.request(profiles: [peer.summary])) == nil)
      settings.login = login
      let create = try settings.request(profiles: [])
      precondition(create.localLogin == login && create.action == "update-connection" && create.port == 12345)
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
      settings = ConnectionDraft(p.summary)
      precondition(settings.login.password.isEmpty && (try? settings.request(profiles: [])) == nil)
      if !user.isEmpty {
        settings.login.username = "changed"
        let rename = try settings.request(profiles: [])
        precondition(rename.localLogin == LocalLogin(username: "changed") && rename.port == nil)
        settings.login.username = user
      }
      settings.login.password = "changed"
      let rotate = try settings.request(profiles: [])
      precondition(rotate.localLogin == LocalLogin(username: user, password: "changed"))
      precondition(rotate.port == nil && rotate.access == nil && rotate.bucketMode == nil)
      if spec.accessModes.contains("loopback") {
        settings.access = "loopback"
        let switched = try settings.request(profiles: [])
        precondition(switched.access == "loopback" && switched.localLogin == nil)
      }
      let summary = try JSONEncoder().encode(p.summary)
      precondition(p.summary.localUsername == user && !String(decoding: summary, as: UTF8.self).contains(login.password))
      try render(ConnectionSettings(proxy: p.summary, copy: { _ in }),
                 "connected-\(spec.id)", 540, 565, true)
      if spec.id == "redis" {
        p.localLogin = nil
        p.access = "loopback"
        try render(ConnectionSettings(proxy: p.summary, copy: { _ in }), "connection-loopback", 540, 565, false)
      }
    }
    print("SwiftUI OK · \(language.rawValue) · 760 / 940 / 1280 pt, light and dark, Profile, secrets, Redis, Trino and simulation")
  }
}
