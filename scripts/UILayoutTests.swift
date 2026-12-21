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
        checkConnectionCommands()
        try await checkProxyDraft(language)
        try await check(language)
      }
    }
    await checkProfileRefresh()
    print("Profile refresh, conflicts, delayed saves and lock OK")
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

  private static func checkConnectionCommands() {
    func text(_ kind: String, port: String = "12222", access: String = "session", user: String = "",
              database: String? = nil) -> String? {
      (try? ConnectionCommand.make(kind: kind, name: "orders", port: port, access: access,
                                   username: user, database: database))??.text
    }
    func rejected(_ kind: String, port: String = "12222", access: String = "session") -> Bool {
      text(kind, port: port, access: access) == nil
    }
    precondition(text("ssh", user: "dev") == "ssh dev@127.0.0.1 -p 12222")
    precondition(text("ssh", access: "loopback", user: "dev") == "ssh 127.0.0.1 -p 12222")
    precondition(rejected("ssh") && rejected("ssh", port: "1023") && rejected("mysql", port: ""))
    precondition(text("mysql", port: "13306", database: "orders") == "jdbc:mysql://127.0.0.1:13306/orders")
    precondition(text("mysql", port: "13306", database: "a b/?") == "jdbc:mysql://127.0.0.1:13306/a%20b%2F%3F")
    precondition(text("mysql", port: "13306") == "jdbc:mysql://127.0.0.1:13306")
    precondition(text("redis", port: "16379", database: "2") == "redis://127.0.0.1:16379/2")
    precondition(text("redis", port: "16379", database: "x") == "redis://127.0.0.1:16379")
    precondition(text("kafka") == nil)
    let mysql = Profile(name: "orders", kind: "mysql", values: ["database": "sales", "password": "upstream-secret"])
    let redis = Profile(name: "cache", kind: "redis", values: ["db": "", "password": "upstream-secret"])
    precondition(mysql.summary.clientDatabase == "sales" && redis.summary.clientDatabase == nil)
    let encoded = (try? JSONEncoder().encode(mysql.summary)).map { String(decoding: $0, as: UTF8.self) } ?? ""
    precondition(!encoded.contains("upstream-secret"))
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
    precondition(!ProxyDraft(EditItem(original: nil, kind: "ssh")).supportsUpstreamTransport)
    precondition(!ProxyDraft(EditItem(original: nil, kind: "aliyun-oss")).supportsUpstreamTransport)
    let fingerprint = String(repeating: "ab", count: 32)
    for kind in ["mysql", "redis", "kafka", "trino", "s3"] {
      draft = ProxyDraft(EditItem(original: nil, kind: kind))
      precondition(draft.supportsUpstreamTransport)
      switch kind {
      case "mysql", "redis":
        draft.entries = [
          "host": "db.example.test", "username": "sample", "password": "fixture",
          "tls_server_name": "  db.example.test  ", "tls_cert_sha256": "  \(fingerprint)  ",
          "local_tls": "enabled",
        ]
      case "kafka":
        draft.entries = [
          "brokers": "broker.example.test:9092", "mechanism": "PLAIN",
          "username": "sample", "password": "fixture",
          "tls_server_name": "  broker.example.test  ", "tls_cert_sha256": "  \(fingerprint)  ",
        ]
      case "trino":
        draft.entries = [
          "host": "trino.example.test", "username": "sample",
          "auth": "PASSWORD", "password": "fixture",
          "tls_server_name": "  trino.example.test  ", "tls_cert_sha256": "  \(fingerprint)  ",
        ]
      case "s3":
        draft.entries = [
          "endpoint": "objects.example.test:9000", "region": "us-east-1",
          "bucket": "sample-bucket", "ak": "example-ak", "sk": "example-sk",
          "tls_server_name": "  objects.example.test  ", "tls_cert_sha256": "  \(fingerprint)  ",
        ]
      default: preconditionFailure("unexpected protocol \(kind)")
      }
      precondition(!draft.plaintextUpstream && !draft.hiddenTLSField("tls_server_name"))
      let trimmed = try draft.request(name: name, profiles: [])
      precondition(trimmed.values?["tls_server_name"]?.hasPrefix(" ") == false)
      precondition(trimmed.values?["tls_server_name"]?.hasSuffix(" ") == false)
      precondition(trimmed.values?["tls_cert_sha256"] == fingerprint)
      draft.plaintextUpstream = true
      precondition(draft.hiddenTLSField("tls_server_name") && draft.hiddenTLSField("tls_cert_sha256"))
      let clear = try draft.request(name: name, profiles: [])
      precondition(clear.values?["tls_server_name"] == "" && clear.values?["tls_cert_sha256"] == "")
      precondition(clear.values?["upstream_transport"] == "plaintext")
      if kind == "mysql" || kind == "redis" {
        precondition(clear.values?["local_tls"] == "enabled")
      }
      let saved = Profile(name: name, kind: kind, values: clear.values!.filter { !$0.value.isEmpty },
                          port: clear.port, access: "session").summary
      draft = ProxyDraft(EditItem(original: saved, kind: kind))
      precondition(draft.plaintextUpstream && draft.hiddenTLSField("tls_cert_sha256"))
      draft.plaintextUpstream = false
      let secured = try draft.request(name: name, profiles: [])
      precondition(secured.values?["upstream_transport"] == "tls")
    }
    // Partial edit: clear/undo optional field and host-only edit omits untouched fields.
    let mysqlSaved = Profile(
      name: name, kind: "mysql",
      values: ["host": "old.example.test", "port": "3306", "username": "sample",
               "password": "pw", "database": "sales", "local_tls": "enabled"],
      port: 13306, access: "session").summary
    draft = ProxyDraft(EditItem(original: mysqlSaved, kind: "mysql"))
    precondition(draft.currentLocalTLS == "enabled")
    draft.currentLocalTLS = ""
    let mysqlLocalOff = try draft.request(name: name, profiles: [mysqlSaved])
    precondition(mysqlLocalOff.values == ["local_tls": ""])
    draft.currentLocalTLS = "enabled"
    precondition(draft.entries.isEmpty)
    draft.clear("database")
    precondition(draft.cleared.contains("database") && !draft.retained("database"))
    let mysqlCleared = try draft.request(name: name, profiles: [mysqlSaved])
    precondition(mysqlCleared.values == ["database": ""])
    draft.undoClear("database")
    precondition(!draft.cleared.contains("database") && draft.retained("database"))
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [mysqlSaved])
    draft.setInput("database", to: "other")
    precondition(draft.entries["database"] == "other")
    draft.setInput("database", to: "")
    precondition(draft.entries["database"] == nil && draft.retained("database"))
    draft.setInput("host", to: "new.example.test")
    let mysqlHostOnly = try draft.request(name: name, profiles: [mysqlSaved])
    precondition(mysqlHostOnly.values == ["host": "new.example.test"])
    // Typing then clearing or whitespace-only on unconfigured optional fields keeps no-changes guard.
    let mysqlMinimal = Profile(
      name: name, kind: "mysql",
      values: ["host": "old.example.test", "port": "3306", "username": "sample", "password": "pw"],
      port: 13306, access: "session").summary
    draft = ProxyDraft(EditItem(original: mysqlMinimal, kind: "mysql"))
    draft.setInput("database", to: "temp")
    draft.setInput("database", to: "")
    precondition(draft.entries["database"] == nil)
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [mysqlMinimal])
    draft.setInput("tls_server_name", to: "   ")
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [mysqlMinimal])
    draft.setInput("host", to: "next.example.test")
    let mysqlNextHostOnly = try draft.request(name: name, profiles: [mysqlMinimal])
    precondition(mysqlNextHostOnly.values == ["host": "next.example.test"])
    // Legacy Keychain Summary with local_tls in fields but nil localTLS must preserve or explicitly change.
    for kind in ["mysql", "redis"] {
      let legacyLocalPort = kind == "mysql" ? 13306 : 16379
      let legacySummary = Summary(
        name: name, kind: kind,
        fields: ["host", "port", "username", "password", "local_tls"],
        port: legacyLocalPort, access: "session", version: "legacy-v1", localTLS: nil)
      draft = ProxyDraft(EditItem(original: legacySummary, kind: kind))
      precondition(draft.legacyLocalTLS && draft.currentLocalTLS == "keep")
      try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [legacySummary])
      draft.currentLocalTLS = ""
      let disableLegacy = try draft.request(name: name, profiles: [legacySummary])
      precondition(disableLegacy.values == ["local_tls": ""])
      draft.currentLocalTLS = "enabled"
      let enableLegacy = try draft.request(name: name, profiles: [legacySummary])
      precondition(enableLegacy.values == ["local_tls": "enabled"])
      draft.currentLocalTLS = "keep"
      precondition(draft.entries["local_tls"] == nil)
      try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [legacySummary])
    }
    let redisPlainSaved = Profile(
      name: name, kind: "redis",
      values: ["host": "old.example.test", "port": "6379", "password": "pw",
               "upstream_transport": "plaintext"],
      port: 16379, access: "session").summary
    draft = ProxyDraft(EditItem(original: redisPlainSaved, kind: "redis"))
    precondition(draft.currentLocalTLS == "" && draft.plaintextUpstream)
    draft.setInput("host", to: "new.example.test")
    let redisHostOnly = try draft.request(name: name, profiles: [redisPlainSaved])
    precondition(redisHostOnly.values == ["host": "new.example.test"])
    draft.currentLocalTLS = "enabled"
    let redisHostAndTLS = try draft.request(name: name, profiles: [redisPlainSaved])
    precondition(redisHostAndTLS.values == ["host": "new.example.test", "local_tls": "enabled"])
    let redisTLSSaved = Profile(
      name: name, kind: "redis",
      values: ["host": "old.example.test", "port": "6379", "password": "pw",
               "tls_server_name": "old.example.test", "tls_cert_sha256": fingerprint],
      port: 16379, access: "session").summary
    draft = ProxyDraft(EditItem(original: redisTLSSaved, kind: "redis"))
    draft.setInput("tls_server_name", to: "   ")
    draft.setInput("tls_cert_sha256", to: "   ")
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [redisTLSSaved])
    draft.setInput("host", to: "new.example.test")
    let redisKeepTLS = try draft.request(name: name, profiles: [redisTLSSaved])
    precondition(redisKeepTLS.values == ["host": "new.example.test"])
    // Kafka mechanism switching & legacy summary fallback.
    let kafkaPlain = Profile(
      name: name, kind: "kafka",
      values: ["brokers": "b:9092", "mechanism": "PLAIN", "username": "u", "password": "p"],
      port: 19092, access: "session").summary
    draft = ProxyDraft(EditItem(original: kafkaPlain, kind: "kafka"))
    precondition(draft.currentMechanism == "PLAIN" && !draft.kafkaNoAuth)
    draft.currentMechanism = "NONE"
    precondition(draft.kafkaNoAuth && draft.hiddenField("username") && draft.hiddenField("password"))
    let kafkaToNone = try draft.request(name: name, profiles: [kafkaPlain])
    precondition(kafkaToNone.values == ["mechanism": "NONE", "username": "", "password": ""])
    let kafkaNone = Profile(
      name: name, kind: "kafka",
      values: ["brokers": "b:9092", "mechanism": "NONE"],
      port: 19092, access: "session").summary
    draft = ProxyDraft(EditItem(original: kafkaNone, kind: "kafka"))
    precondition(draft.currentMechanism == "NONE" && draft.kafkaNoAuth)
    precondition(draft.hiddenField("username") && draft.hiddenField("password"))
    draft.currentMechanism = "PLAIN"
    precondition(!draft.hiddenField("username") && !draft.hiddenField("password"))
    try checkIssue(language == .chinese ? "用户名" : "Username", profiles: [kafkaNone])
    draft.setInput("username", to: "u")
    try checkIssue(language == .chinese ? "密码" : "Password", profiles: [kafkaNone])
    draft.setInput("password", to: "p")
    let kafkaToPlain = try draft.request(name: name, profiles: [kafkaNone])
    precondition(kafkaToPlain.values == ["mechanism": "PLAIN", "username": "u", "password": "p"])
    var legacyKafkaNoPw = kafkaNone
    legacyKafkaNoPw.upstreamAuth = nil
    draft = ProxyDraft(EditItem(original: legacyKafkaNoPw, kind: "kafka"))
    precondition(draft.originalUpstreamAuth == "NONE" && draft.currentMechanism == "NONE")
    draft.currentMechanism = "PLAIN"
    draft.currentMechanism = "NONE"
    precondition(draft.entries.isEmpty)
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [legacyKafkaNoPw])
    var legacyKafkaWithPw = kafkaPlain
    legacyKafkaWithPw.upstreamAuth = nil
    draft = ProxyDraft(EditItem(original: legacyKafkaWithPw, kind: "kafka"))
    precondition(draft.originalUpstreamAuth == "" && draft.currentMechanism == "")
    draft.currentMechanism = "NONE"
    draft.currentMechanism = ""
    precondition(draft.entries.isEmpty)
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [legacyKafkaWithPw])
    // Trino auth switching & plaintext default port 8080.
    let trinoPw = Profile(
      name: name, kind: "trino",
      values: ["host": "t.example.test", "port": "8443", "username": "u",
               "auth": "PASSWORD", "password": "p"],
      port: 18082, access: "session").summary
    draft = ProxyDraft(EditItem(original: trinoPw, kind: "trino"))
    precondition(draft.currentTrinoAuth == "PASSWORD" && !draft.trinoNoAuth)
    draft.currentTrinoAuth = "NONE"
    precondition(draft.trinoNoAuth && draft.hiddenField("password"))
    let trinoToNone = try draft.request(name: name, profiles: [trinoPw])
    precondition(trinoToNone.values == ["auth": "NONE", "password": ""])
    let trinoNone = Profile(
      name: name, kind: "trino",
      values: ["host": "t.example.test", "port": "8080", "username": "u", "auth": "NONE"],
      port: 18082, access: "session").summary
    var legacyTrinoNoPw = trinoNone
    legacyTrinoNoPw.upstreamAuth = nil
    draft = ProxyDraft(EditItem(original: legacyTrinoNoPw, kind: "trino"))
    precondition(draft.originalUpstreamAuth == "NONE" && draft.currentTrinoAuth == "NONE")
    draft.currentTrinoAuth = "PASSWORD"
    draft.currentTrinoAuth = "NONE"
    precondition(draft.entries.isEmpty)
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [legacyTrinoNoPw])
    var legacyTrinoWithPw = trinoPw
    legacyTrinoWithPw.upstreamAuth = nil
    draft = ProxyDraft(EditItem(original: legacyTrinoWithPw, kind: "trino"))
    precondition(draft.originalUpstreamAuth == "" && draft.currentTrinoAuth == "")
    draft.currentTrinoAuth = "NONE"
    draft.currentTrinoAuth = ""
    precondition(draft.entries.isEmpty)
    try checkIssue(language == .chinese ? "没有变化" : "No changes", profiles: [legacyTrinoWithPw])
    draft = ProxyDraft(EditItem(original: nil, kind: "trino"))
    let trinoPort = proxySpecs["trino"]!.fields.first { $0.key == "port" }!
    precondition(draft.preset(for: trinoPort) == "8443")
    draft.plaintextUpstream = true
    precondition(draft.preset(for: trinoPort) == "8080")
    draft.setInput("host", to: "plain-trino.example.test")
    draft.setInput("username", to: "demo")
    draft.setInput("password", to: "fixture")
    let trinoPlainReq = try draft.request(name: name, profiles: [])
    precondition(trinoPlainReq.values?["port"] == "8080")
    // New S3 http:// auto-switches to plaintext, while manual TLS remains allowed.
    draft = ProxyDraft(EditItem(original: nil, kind: "s3"))
    draft.setInput("endpoint", to: "http://127.0.0.1:9000")
    precondition(draft.plaintextUpstream)
    draft.plaintextUpstream = false
    precondition(!draft.plaintextUpstream)
    draft.setInput("endpoint", to: "http://127.0.0.1:9001")
    precondition(!draft.plaintextUpstream)
    draft.setInput("region", to: "us-east-1")
    draft.setInput("bucket", to: "demo-bucket")
    draft.setInput("ak", to: "example-ak")
    draft.setInput("sk", to: "example-sk")
    let s3TLSReq = try draft.request(name: name, profiles: [])
    precondition(s3TLSReq.values?["endpoint"] == "http://127.0.0.1:9001")
    precondition(s3TLSReq.values?["upstream_transport"] == "tls")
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

  private static func checkWorkspace() throws {
    let first = EnvironmentProfile(name: "orders-dev", mappings: [
      EnvironmentMapping(path: "billing-dev/api", field: "token", variable: "BILLING_TOKEN")
    ])
    let second = EnvironmentProfile(name: "orders-prod", mappings: [])
    let secrets = ["orders-dev/database", "orders-dev2/redis", "billing-dev/api", "shared/notify"].map {
      Profile(name: $0, kind: "env", values: ["token": "fixture"]).summary
    }
    let proxy = Profile(name: "orders-dev/only-proxy", kind: "mysql", values: [:]).summary
    let all = secrets + [proxy]
    let workspace = ProfileWorkspace()
    precondition(workspace.entries(in: first, from: all).map(\.name) == [secrets[0].name, secrets[2].name])
    precondition(workspace.entries(in: second, from: all).isEmpty)
    workspace.include("shared/notify", in: first)
    precondition(workspace.entries(in: first, from: all).count == 3)
    workspace[first].mappings[0].variable = "OTHER"
    workspace.reconcile([first, second])
    precondition(workspace[first].mappings[0].variable == "OTHER" && workspace[second] == second)
    precondition(workspace[first].mappings[0].matches("oth"))
    precondition(workspace[first].mappings[0].matches("billing"))
    precondition(!workspace[first].mappings[0].matches("fixture"))
    workspace.reconcile([second])
    precondition(workspace[first] == first && workspace.entries(in: first, from: all).count == 2)
    precondition(EnvironmentMapping.suggestedVariable(path: "proj/9-api", field: "token") == "_9_API_TOKEN")
    var new = NewSecretDraft(prefix: first.name)
    new.name = "redis"
    new.fields[0].value = "fixture"
    let save = try new.request(profiles: all)
    precondition(save.name == "orders-dev/redis" && save.kind == "env" && save.values == ["token": "fixture"])
    new.prefix = "shared/"
    precondition(new.path == "shared/redis")
    new.prefix = ""
    precondition(new.path == "redis")
    new.name = "orders-dev/database"
    precondition((try? new.request(profiles: all)) == nil)
    new.name = "cache"
    new.fields.append(.init(key: "token", value: "duplicate"))
    precondition(!new.complete && (try? new.request(profiles: all)) == nil)
    new.fields[1].key = "other"
    let multi = try new.request(profiles: all)
    precondition(multi.values?.count == 2)
    new.prefix = "invalid//prefix"
    precondition((try? new.request(profiles: [])) == nil)
    let groups = ProxyGroup.groups(all, filtering: false)
    precondition(groups.map(\.id) == protocolList.map(\.id))
    precondition(groups.flatMap(\.rows).map(\.name) == [proxy.name])
    precondition(ProxyGroup.groups(all, filtering: true).map(\.id) == ["mysql"])
    let selected = DashboardSelection.proxy("mysql", proxy.name)
    precondition(selected.resolved(entries: all, profiles: []) == selected)
    precondition(selected.resolved(entries: [], profiles: []) == .group("mysql"))
    precondition(DashboardSelection.profile(first.name).resolved(entries: all, profiles: [second]) == .secrets)

    // A delayed save from a separate window must not redirect a new search
    // or a navigation that went away and came back.
    var navigation = DashboardNavigation(selection: .group("http"))
    let openedAt = navigation.revision
    navigation.select(.group("redis"))
    navigation.createdProxy("http", "web", openedAt: openedAt)
    precondition(navigation.selection == .group("redis"))
    navigation.select(.group("http"))
    navigation.createdProxy("http", "web", openedAt: openedAt)
    precondition(navigation.selection == .group("http"))
    let secondWindow = navigation.revision
    navigation.search = "redis"
    navigation.createdProxy("http", "web", openedAt: secondWindow)
    precondition(navigation.search == "redis" && navigation.selection == .group("http"))
    navigation.createdProxy("http", "web", openedAt: navigation.revision)
    precondition(navigation.search.isEmpty && navigation.selection == .proxy("http", "web"))
    navigation.select(selected)
    navigation.collapsed = ["mysql", "http"]
    let target = navigation.proxyTarget
    navigation.search = "orders"
    navigation.search = ""
    precondition(navigation.collapsed.contains("mysql"))
    navigation.search = "orders"
    navigation.select(selected)
    precondition(navigation.search.isEmpty && navigation.collapsed == ["http"])
    precondition(navigation.proxyTarget != target && navigation.selection == selected)
  }

  private static func checkProfileRefresh() async {
    let original = EnvironmentProfile(name: "orders-dev", mappings: [
      EnvironmentMapping(path: "shared/cache", field: "token", variable: "TOKEN")
    ])
    let entry = Profile(name: "shared/cache", kind: "env", values: ["token": "demo"]).summary
    var version = original
    var pending: CheckedContinuation<Reply, Never>?
    var saves = 0
    var reject = false
    let model = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { q, _ in
      if q.action == "save-environment" {
        saves += 1
        precondition(q.version == version.version && q.environment?.name == version.name)
        if reject { return Reply(error: "rejected") }
        version = q.environment!
        version.version = UUID().uuidString
        return Reply()
      }
      precondition(q.action == "status")
      if saves > 0 { return await withCheckedContinuation { pending = $0 } }
      return Reply(profiles: [entry], locked: false, environments: [version])
    })
    let workspace = ProfileWorkspace()
    await model.refresh()
    workspace[original].mappings[0].variable = "MY_TOKEN"
    let draft = workspace[original]
    await model.refresh()
    workspace.reconcile(model.environments)
    precondition(workspace[original] == draft && workspace.conflict(for: original) == nil)
    version.version = UUID().uuidString
    version.mappings[0].variable = "EXTERNAL"
    await model.refresh()
    workspace.reconcile(model.environments)
    precondition(workspace[version] == version && workspace.conflict(for: version) == draft)
    workspace[version].mappings.removeAll()
    await workspace.save(version, using: model)
    precondition(saves == 0 && workspace.conflict(for: version) == draft)
    workspace.resolve(draft, against: version, useDraft: false)
    precondition(workspace[version] == version && workspace.conflict(for: version) == nil)
    workspace[original] = draft
    workspace.reconcile(model.environments)
    workspace.resolve(draft, against: version, useDraft: true)
    let latest = version
    let next = workspace[latest]
    precondition(next.mappings == draft.mappings && next.version == latest.version && saves == 0)
    reject = true
    await workspace.save(latest, using: model)
    precondition(workspace[latest] == next && !workspace.isSaving(latest))
    reject = false
    let task = Task { await workspace.save(latest, using: model) }
    for _ in 0..<1000 where pending == nil { await Task.yield() }
    precondition(pending != nil)
    precondition(!model.busy && workspace.isSaving(latest))
    workspace[latest].mappings[0].variable = "LATE"
    precondition(workspace[latest] == next)
    pending?.resume(returning: Reply(profiles: [entry], locked: false, environments: [version]))
    pending = nil
    await task.value
    workspace.reconcile(model.environments)
    precondition(!workspace.saveInProgress && workspace[version] == version)
    precondition(workspace.conflict(for: version) == nil && version.mappings == next.mappings)
    let beforeLock = version
    workspace[beforeLock].mappings[0].variable = "BEFORE_LOCK"
    let interrupted = Task { await workspace.save(beforeLock, using: model) }
    for _ in 0..<1000 where pending == nil { await Task.yield() }
    precondition(pending != nil)
    model.screenLocked()
    workspace.reset()
    pending?.resume(returning: Reply(profiles: [entry], locked: false, environments: [version]))
    await interrupted.value
    precondition(model.locked && model.environments.isEmpty && !workspace.saveInProgress)
    precondition(workspace[beforeLock] == beforeLock && workspace.conflict(for: version) == nil)
  }

  private static func check(_ language: AppLanguage) async throws {
    try checkMCP()
    try checkWorkspace()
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
    let manager = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { q, _ in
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
      _ view: V, _ label: String, _ width: CGFloat, _ height: CGFloat, _ dark: Bool,
      model: Manager? = nil
    ) throws {
      let size = NSSize(width: width, height: height)
      let window = NSWindow(
        contentRect: NSRect(origin: .zero, size: size),
        styleMask: [.borderless], backing: .buffered, defer: false)
      window.isReleasedWhenClosed = false
      window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
      let content = NSHostingView(
        rootView: view.environmentObject(model ?? manager)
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
    func exampleUpdate(minimum: String = "13.0") -> UpdateRelease {
      UpdateRelease(
        version: ReleaseVersion("0.1.10-beta")!, tag: "v0.1.10-beta", build: 11, minimumMacOS: minimum,
        package: UpdateRelease.Package(
          url: UpdateFeed.base.appendingPathComponent("releases/v0.1.10-beta/MacKMS-0.1.10-beta-arm64.dmg"),
          size: 30_000_000, sha256: String(repeating: "a", count: 64)))
    }
    func waitUntil(_ condition: () -> Bool) async {
      for _ in 0..<1000 where !condition() { await Task.yield() }
      precondition(condition())
    }
    let update = UpdateWindow(manager: manager, installed: "0.1.9-beta-dev") { exampleUpdate() }
    update.start(.check)
    await waitUntil { update.operation == nil }
    try render(UpdateView(update: update), "update-available", 488, 310, false)
    precondition(update.release?.version.label == "0.1.10-beta" && update.operation == nil)
    let current = UpdateWindow(manager: manager, installed: "0.1.10-beta") { update.release! }
    current.start(.check)
    await waitUntil { current.operation == nil }
    try render(UpdateView(update: current), "update-current", 488, 310, true)
    precondition(current.release?.version == current.local && current.operation == nil)
    let unsupported = UpdateWindow(manager: manager, installed: "0.1.9-beta") { exampleUpdate(minimum: "99.0") }
    unsupported.start(.check)
    await waitUntil { unsupported.operation == nil }
    try render(UpdateView(update: unsupported), "update-unsupported", 488, 310, false)
    precondition(unsupported.release?.supports() == false && unsupported.operation == nil)
    let paused = UpdateWindow(manager: manager, installed: "0.1.9-beta") {
      throw Failure(L("更新已暂停，请稍后重试。", "Updates are paused. Try again later."))
    }
    paused.start(.check)
    await waitUntil { paused.operation == nil }
    try render(UpdateView(update: paused), "update-paused", 488, 310, true)
    precondition(paused.release == nil && paused.errorMessage != nil && paused.operation == nil)
    // Exercise download progress, cancel/reset, verifying stage, failure cleanup and final verified UI.
    var attempt = 0
    var staleProgress: (@Sendable (DownloadProgress) -> Void)?
    var resumeDownload: CheckedContinuation<Void, Never>?
    var resumeVerify: CheckedContinuation<Void, Never>?
    let flow = UpdateWindow(
      manager: manager, installed: "0.1.9-beta-dev", check: { exampleUpdate() },
      download: { package, directory, _, onProgress, onVerifying in
        attempt += 1
        let currentAttempt = attempt
        staleProgress = onProgress
        if currentAttempt == 1 {
          onProgress(DownloadProgress(received: 13_500_000, total: package.size))
          await withCheckedContinuation { resumeDownload = $0 }
          try Task.checkCancellation()
          preconditionFailure("expected cancelled first attempt")
        }
        onProgress(DownloadProgress(received: package.size, total: package.size))
        await onVerifying()
        if currentAttempt == 2 {
          await withCheckedContinuation { resumeVerify = $0 }
          throw Failure(L("下载的 DMG 未通过 SHA-256 校验。", "DMG checksum verification failed."))
        }
        let verified = directory.appendingPathComponent(package.name)
        try Data("verified".utf8).write(to: verified)
        return verified
      })
    flow.start(.check)
    await waitUntil { flow.operation == nil }
    precondition(flow.release?.version.label == "0.1.10-beta")
    flow.start(.download)
    precondition(
      flow.operation == .download
        && flow.downloadStage == .downloading(DownloadProgress(received: 0, total: 30_000_000))
        && flow.image == nil)
    await waitUntil {
      flow.downloadStage == .downloading(DownloadProgress(received: 13_500_000, total: 30_000_000))
        && resumeDownload != nil
    }
    try render(UpdateView(update: flow), "update-downloading", 488, 310, false)
    let cancelledProgress = staleProgress
    flow.cancel()
    resumeDownload?.resume()
    resumeDownload = nil
    precondition(flow.operation == nil && flow.downloadStage == nil && flow.image == nil && flow.errorMessage == nil)
    cancelledProgress?(DownloadProgress(received: 24_000_000, total: 30_000_000))
    for _ in 0..<20 { await Task.yield() }
    precondition(flow.downloadStage == nil)
    // Second attempt: verify progress resets to 0, switches to verifying, ignores late progress, and cleans up on error.
    flow.start(.download)
    precondition(
      flow.operation == .download
        && flow.downloadStage == .downloading(DownloadProgress(received: 0, total: 30_000_000))
        && flow.image == nil)
    await waitUntil { flow.downloadStage == .verifying && resumeVerify != nil }
    staleProgress?(DownloadProgress(received: 15_000_000, total: 30_000_000))
    for _ in 0..<20 { await Task.yield() }
    precondition(flow.downloadStage == .verifying && flow.image == nil)
    try render(UpdateView(update: flow), "update-verifying", 488, 310, true)
    resumeVerify?.resume()
    resumeVerify = nil
    await waitUntil { flow.operation == nil }
    precondition(flow.downloadStage == nil && flow.image == nil && flow.errorMessage != nil)
    try render(UpdateView(update: flow), "update-verify-failed", 488, 310, false)
    // Third attempt: re-downloading clears previous error and only exposes install options after verification succeeds.
    flow.start(.download)
    precondition(
      flow.operation == .download && flow.errorMessage == nil
        && flow.downloadStage == .downloading(DownloadProgress(received: 0, total: 30_000_000)))
    await waitUntil { flow.operation == nil }
    precondition(flow.downloadStage == nil && flow.image != nil && flow.errorMessage == nil)
    try render(UpdateView(update: flow), "update-verified", 488, 310, false)
    flow.windowWillClose(Notification(name: NSWindow.willCloseNotification))
    precondition(flow.image == nil && flow.downloadStage == nil)
    // The HTTP editor polls for status. Isolate it from dashboard fixtures.
    let httpModel = Manager(serviceStatus: { .enabled }, expectedBuild: nil, request: { _, _ in
      Reply(profiles: profiles, locked: false, environments: [env])
    })
    httpModel.connected = true
    httpModel.profiles = profiles
    for width: CGFloat in [760, 940, 1280] {
      for dark in [false, true] {
        try render(
          HTTPSettings(original: nil, back: nil, editor: HTTPWindow("")),
          "access-\(Int(width))-\(dark ? "dark" : "light")", width, 570, dark, model: httpModel)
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
    try render(Dashboard(), "enable-service", 940, 450, false)
    manager.status = .enabled
    try render(Dashboard(selection: .profile(env.name)), "profile", 940, 570, false)
    let conflict = ProfileWorkspace()
    var older = env
    older.version = UUID().uuidString
    conflict[older].mappings[0].variable = "LOCAL_TOKEN"
    try render(ProfileDetail(original: env, workspace: conflict, search: .constant(""), copy: { _ in },
                             allSecrets: {}, edit: { _ in }, rename: {}, remove: {}),
               "mapping-conflict", 510, 450, true)
    try render(Dashboard(selection: .secrets), "secrets", 940, 450, false)
    try render(ProfileNameSheet(edit: ProfileNameEdit(original: nil), saved: { _ in }),
               "new-profile", 420, 180, false)
    try render(MappingSheet(profile: EnvironmentProfile(name: env.name, mappings: []),
                            entries: profiles, source: profiles[0], add: { _ in }),
               "reference", 490, 315, false)
    try render(Editor(EditItem(original: nil, kind: "env", defaultPrefix: env.name)),
               "prefixed-secret", 520, 590, false)
    let cache = Profile(name: "dev-redis", kind: "redis", values: [:], port: 16379,
                        access: "session", localLogin: LocalLogin(username: "orders")).summary
    manager.profiles = profiles + [cache]
    try render(Dashboard(selection: .proxy("redis", cache.name)), "proxies", 940, 450, false)
    let sample = EnvironmentProfile(name: "orders-dev", mappings: [
      EnvironmentMapping(path: "orders-dev/database", field: "username", variable: "DB_USER"),
      EnvironmentMapping(path: "orders-dev/database", field: "password", variable: "DB_PASSWORD"),
      EnvironmentMapping(path: "orders-dev/redis", field: "password", variable: "REDIS_PASSWORD"),
      EnvironmentMapping(path: "billing-dev/api", field: "token", variable: "BILLING_TOKEN"),
    ])
    manager.environments = [sample, EnvironmentProfile(name: "orders-prod", mappings: []),
                            EnvironmentProfile(name: "billing-dev", mappings: [])]
    let entries = [
      Profile(name: "orders-dev/database", kind: "env", values: ["username": "demo", "password": "demo"]),
      Profile(name: "orders-dev/redis", kind: "env", values: ["password": "demo"]),
      Profile(name: "billing-dev/api", kind: "env", values: ["token": "demo"]),
      Profile(name: "shared/unmapped", kind: "env", values: ["token": "demo"]),
    ].map(\.summary)
    let many = (0..<80).map { n in
      Profile(name: "orders-db-\(n)", kind: "mysql", values: [:], port: 13306 + n, access: "session",
              localLogin: LocalLogin(username: "orders")).summary
    }
    manager.profiles = entries + [cache] + many
    manager.running = [cache, many[1], many[73]].map { p in
      RuntimeInfo(id: p.name, name: p.name, kind: p.kind, port: p.port!, access: "session",
                  connections: 1, source: "MacKMS.app", started: 1, expires: 0, sessions: ["demo"],
                  fixedSession: "demo", untilShutdown: true)
    }
    for width: CGFloat in [760, 1000] {
      let dark = width == 760
      let height: CGFloat = dark ? 450 : 620
      try render(Dashboard(selection: .profile(sample.name)), "dashboard-\(Int(width))", width, height, dark)
      try render(Dashboard(selection: .proxy("mysql", many[73].name)), "long-list-\(Int(width))", width, height, dark)
    }
    try render(Dashboard(selection: .group("http")), "empty-http", 760, 450, false)
    precondition(manager.profiles.count == entries.count + 1 + many.count && manager.running.count == 3)
    manager.profiles = profiles + [cache]
    manager.running = Array(manager.running.prefix(1))
    manager.environments = [env]
    try render(Dashboard(), "running", 940, 450, false)
    manager.locked = true
    try render(Dashboard(selection: .profile(sample.name)), "locked-dashboard", 760, 450, false)
    manager.locked = false
    manager.profiles = profiles
    manager.environments = [env]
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
    try render(Editor(EditItem(original: nil, kind: "mysql")), "mysql", 520, 590, false)
    let unencrypted = Profile(name: "dev-cache", kind: "redis", values: ["upstream_transport": "plaintext"],
                              port: 16379, access: "session")
    try render(Editor(EditItem(original: unencrypted.summary, kind: "redis")), "redis-plaintext", 520, 590, false)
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
      precondition(settings.capture.responses == spec.supportsBucketMode)
      if spec.id == "ssh" {
        var recorded = p
        recorded.capture = CaptureSettings(root: "/Users/example/Recordings")
        try render(ConnectionSettings(proxy: recorded.summary, copy: { _ in }),
                   "recording-ssh", 540, 680, false)
      }
      if spec.supportsBucketMode || ["trino", "ssh", "mysql"].contains(spec.id) {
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
