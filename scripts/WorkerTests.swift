import Foundation

// Use only loopback fixtures. Starting a worker should not contact upstream.
@main struct WorkerTests {
  static func main() {
    if CommandLine.arguments.dropFirst() == ["--count"] {
      print(protocolList.count)
      return
    }
    do {
      try check()
      print(
        "Signed workers OK · \(protocolList.count) types, fixed login, sharing, rollback, exit, restart, expiry, capture, audit")
    } catch {
      fputs(
        "Worker smoke test failed: \((error as? Failure)?.message ?? "unexpected failure")\n",
        stderr)
      exit(1)
    }
  }

  static func check() throws {
    let args = CommandLine.arguments
    guard args.count == protocolList.count + 2, args[1].count == 10 else {
      throw Failure("expected team and one free port per protocol")
    }
    let path = URL(fileURLWithPath: "build/MacKMS.app/Contents/Helpers/kms-proxy")
    let scratch = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: false,
                                             attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: scratch) }
    let auditWriter = DispatchQueue(label: "tests.audit")
    let ledger = AuditLedger(folder: scratch.appendingPathComponent("audit"), writer: auditWriter)
    let workers = Proxies(team: args[1], audit: ledger, executable: path)
    defer { workers.closeAll() }
    let app = Process()
    app.executableURL = URL(fileURLWithPath: "/bin/sleep")
    app.arguments = ["30"]
    try app.run()
    defer { if app.isRunning { app.terminate() } }
    let pid = app.processIdentifier
    var profiles = protocolList.enumerated().map { i, spec in
      return Profile(
        name: spec.id, kind: spec.id, values: spec.testValues, port: Int(args[i + 2])!,
        access: "session",
        http: spec.id == "http"
          ? HTTPConfig(hosts: [
            HTTPDomain(input: "orders.test", origin: "https://orders.example.com")
          ]) : nil, sshHostKey: spec.id == "ssh" ? Data(repeating: 42, count: 32) : nil)
    }
    let sqlIndex = profiles.firstIndex { $0.kind == "trino" }!
    profiles[sqlIndex].capture = try CaptureSettings(root: scratch.path, mode: "sync")
      .verified(for: "trino")
    func check(_ ok: Bool, _ reason: String) throws {
      if !ok { throw Failure(reason) }
    }
    func expectFailure(_ action: () throws -> Void) throws {
      do { try action() } catch { return }
      throw Failure("unsafe operation succeeded")
    }
    let invalid = Proxies(
      team: args[1], executable: path.deletingLastPathComponent().appendingPathComponent("mkms"))
    defer { invalid.closeAll() }
    try expectFailure { try invalid.open([profiles[0]], pid: pid, ttl: 30) }
    var duplicate = profiles[1]
    duplicate.port = profiles[0].port
    try expectFailure { try workers.open([profiles[0], duplicate], pid: pid, ttl: 60) }
    try check(workers.snapshot().isEmpty, "partial startup")
    let http = profiles.first { $0.kind == "http" }!
    try checkHTTP(workers, path: path, team: args[1], port: http.port!, pid: pid)
    // Exercise the authorized proxy:// mapping, including a live mode change.
    let store = TestVault()
    var allow = true
    var prompts = [String]()
    let service = Service(vault: store, proxies: workers) { reason in
      prompts.append(reason)
      if !allow { throw Failure("cancel") }
    }
    for p in profiles where ["s3", "aliyun-oss"].contains(p.kind) {
      let save = Request(
        action: "save", name: p.name, kind: p.kind, values: p.values, port: p.port,
        access: p.access)
      _ = try service.handle(save, cli: false, pid: pid)
      let launch = Request(
        action: "run", refs: ["BUCKET": "proxy://\(p.name)/bucket"],
        argv: ["/bin/true"], cwd: "/tmp")
      let original = try service.handle(launch, cli: true, pid: pid)
      try check(original.env == ["BUCKET": "example-bucket"], "incorrect default bucket")
      let reset = Request(
        action: "save", name: p.name, kind: p.kind, version: try store.get(p.name).version,
        bucketMode: .alias)
      _ = try service.handle(reset, cli: false, pid: pid)
      try check(workers.snapshot().isEmpty, "bucket mode change did not revoke the old session")
      let aliased = try service.handle(launch, cli: true, pid: pid)
      try check(aliased.env == ["BUCKET": "files"], "incorrect bucket alias")
      workers.close([p.name])
    }
    let first = try workers.open(profiles, pid: pid, ttl: 60)
    try check(
      first.count == profiles.count && workers.snapshot().count == profiles.count,
      "incomplete startup")
    let liveProxies = workers.snapshot()
    let trino = liveProxies.first { $0.kind == "trino" }!
    func debug(_ command: DebugCommand, id: String? = nil, cli: Bool = false) throws -> DebugSnapshot {
      let request = Request(action: "debug", name: id ?? trino.id, debugMode: command)
      let reply = try service.handle(request, cli: cli, pid: pid)
      guard let log = reply.debug else { throw Failure("debug log missing") }
      return log
    }
    let previousPrompts = prompts.count
    for live in liveProxies {
      try check(try debug(.read, id: live.id).mode == .off, "debug on by default")
      try check(try debug(.basic, id: live.id).lines.isEmpty, "basic log not empty")
      try expectFailure { _ = try debug(.read, id: live.id, cli: true) }
      if live.kind != "trino" { try expectFailure { _ = try debug(.detail, id: live.id) } }
    }
    try expectFailure { _ = try debug(.read, id: trino.name) }
    try expectFailure { _ = try debug(.detail, cli: true) }
    try check(prompts.count == previousPrompts, "invalid debug request reached authentication")
    allow = false
    try expectFailure { _ = try debug(.detail) }
    allow = true
    try check(try debug(.read).mode == .basic, "cancelled detail request took effect")
    try check(try debug(.detail).mode == .detail, "Trino detail log unavailable")
    try check(prompts.count == previousPrompts + 2 && prompts.last!.contains(trino.name), "detail log authorization")
    let secret = "sample-local-debug"
    try check(try probeHTTP(trino.port, app: "test", token: secret) == 42001, "unexpected test response")
    // The request must be recorded before attempting the deliberately offline upstream.
    let credential = first[trino.name]!["session_token"]!
    let query = "SELECT 'fixture-sql', '\(credential)', 'sample-upstream'"
    try check(try probeHTTP(trino.port, app: "", token: credential, sql: query) == 42003,
              "unexpected mock coordinator response")
    let files = FileManager.default.enumerator(atPath: scratch.appendingPathComponent("trino").path)
    guard let eventFile = (files?.allObjects as? [String])?.first(where: { $0.hasSuffix(".jsonl") })
    else { throw Failure("missing Trino recording") }
    let events = try String(contentsOf: scratch.appendingPathComponent("trino/" + eventFile), encoding: .utf8)
    try check(events.contains("fixture-sql") && !events.contains(credential)
              && !events.contains("sample-upstream"), "unmasked recording")
    let lines = try debug(.read).lines
    try check(!lines.isEmpty && !lines.joined().contains(secret), "missing log or leaked credential")
    let listing = try service.handle(Request(action: "status"), cli: true, pid: pid)
    try check(listing.debug == nil, "logs sent in normal status")
    try check(try debug(.clear).lines.isEmpty, "log not cleared")
    try check(try debug(.read).mode == .detail, "clear changed debug mode")
    service.lockForScreen()
    try expectFailure { _ = try debug(.read) }
    _ = try service.handle(Request(action: "unlock"), cli: false, pid: pid)
    for live in liveProxies {
      let log = try debug(.read, id: live.id)
      try check(log.mode == .off && log.lines.isEmpty, "log survived screen lock")
    }
    for p in profiles {
      let fields = first[p.name]!
      if p.kind == "http" {
        try check(fields["app_id"] == "", "dedicated port must omit the app header")
      }
      if ["s3", "aliyun-oss"].contains(p.kind) {
        try check(fields["bucket"] == "files", "legacy profile lost the bucket alias")
      }
      try check(Set(fields.keys) == Set(proxySpecs[p.kind]!.localFields), "incorrect local fields")
      try check(
        !fields.values.contains("sample-upstream") && !fields.values.contains("restricted")
          && !fields.values.contains("example-bucket"),
        "upstream field returned")
      var fixed = p
      fixed.localLogin = LocalLogin(
        username: LocalLogin.usesUsername(p.kind) ? "orders" : "", password: "fixed-connection-test")
      let result = try workers.open([fixed], pid: nil, ttl: 60, fromGUI: true, fixed: true)
      guard let live = workers.snapshot().first(where: { $0.name == p.name }),
        let id = live.fixedSession
      else { throw Failure("fixed grant missing") }
      try check(live.source == "mkms run", "incorrect process-bound source")
      try check(
        result.isEmpty && live.sessions.count == 2 && live.sessions.contains(id) && id != "orders",
        "fixed login did not share listener")
      try expectFailure {
        try workers.open([fixed], pid: nil, ttl: 60, fromGUI: true, fixed: true)
      }
      try workers.revoke(id)
      let survivor = workers.snapshot().first(where: { $0.name == p.name })
      try check(
        survivor?.fixedSession == nil && survivor?.sessions.count == 1, "wrong grant revoked")
    }
    let cache = profiles.first { $0.kind == "redis" }!
    let second = try workers.open([cache], pid: pid, ttl: 30)
    try check(first["redis"]!["password"] != second["redis"]!["password"], "shared password")
    // Exercise the actual service entry points and a live grant while
    // an authenticated clear is waiting for a stalled filesystem.
    let clearRefused = DispatchSemaphore(value: 0)
    auditWriter.suspend()
    do {
      defer { auditWriter.resume() }
      service.work.async {
        let result = service.response(to: Request(action: "clear-audit"), cli: false, pid: getpid())
        if result.error != nil { clearRefused.signal() }
      }
      try check(clearRefused.wait(timeout: .now() + 0.05) == .timedOut, "clear did not wait for writer")
      _ = try service.handle(Request(action: "revoke", name: first["redis"]!["username"]!), cli: true, pid: pid)
      try check(workers.snapshot().first { $0.name == "redis" }?.sessions.count == 1,
                "slow audit blocked revocation")
      service.lockForScreen()
    }
    try check(clearRefused.wait(timeout: .now() + 2) == .success, "stale clear accepted")
    _ = try service.handle(Request(action: "unlock"), cli: false, pid: pid)
    let redis = workers.snapshot().first { $0.name == "redis" }
    try check(redis?.sessions == [second["redis"]!["username"]!], "wrong session revoked")
    app.terminate()
    app.waitUntilExit()
    for _ in 0..<100 {
      if workers.snapshot().isEmpty { break }
      usleep(20000)
    }
    try check(workers.snapshot().isEmpty, "session survived app exit")
    let records = try ledger.read().filter { $0.alias == trino.name }
    for code in [AuditCode.created, .failed, .revoked] {
      try check(records.contains { $0.code == code }, "missing audit event " + code.rawValue)
    }
    var fixed = cache
    fixed.localLogin = LocalLogin(username: "orders", password: "fixed-connection-test")
    try expectFailure { try workers.open([fixed], pid: nil, ttl: 60, fixed: true) }
    try expectFailure { try workers.open([cache], pid: nil, ttl: 60, fromGUI: true, fixed: true) }
    try workers.open([fixed], pid: nil, ttl: 1, fromGUI: true, fixed: true)
    let fixedOnly = workers.snapshot().first
    try check(fixedOnly?.fixedSession != nil && fixedOnly?.source == "MacKMS.app", "fixed-only startup")
    usleep(1_200_000)
    try check(workers.snapshot().isEmpty, "fixed listener survived expiration")
    var standalone = cache
    standalone.access = "loopback"
    try workers.open([standalone], pid: nil, ttl: 60)
    let original = workers.snapshot().first
    try check(original?.source == "mkms proxy", "incorrect standalone source")
    try workers.open([standalone], pid: nil, ttl: 1, restart: true)
    let current = workers.snapshot().first?.id
    try check(original != nil && current != nil && original?.id != current, "restart failed")
    usleep(1_200_000)
    try check(workers.snapshot().isEmpty, "expired listener")
    try expectFailure { try workers.open([cache], pid: getpid(), ttl: nil) }
    store.items[standalone.name] = standalone
    let continuous = Request(
      action: "start", access: "loopback", names: [standalone.name], untilShutdown: true)
    var bad = continuous
    bad.ttl = 1
    try expectFailure { _ = try service.handle(bad, cli: true, pid: pid) }
    bad = continuous
    bad.untilShutdown = nil
    try expectFailure { _ = try service.handle(bad, cli: true, pid: pid) }
    _ = try service.handle(continuous, cli: true, pid: pid)
    let live = workers.snapshot().first
    try check(live?.untilShutdown == true && live?.expires == 0, "continuous loopback grant missing")
    let rename = Request(
      action: "rename-proxy", name: standalone.name, version: standalone.version, newName: "new-redis")
    try expectFailure { _ = try service.handle(rename, cli: false, pid: pid) }
    service.lockForScreen()
    try check(workers.snapshot().first?.id == live?.id, "screen lock ended loopback access")
    _ = try service.handle(Request(action: "unlock"), cli: false, pid: pid)
    let restart = Request(action: "restart", access: "loopback", names: continuous.names, untilShutdown: true)
    _ = try service.handle(restart, cli: true, pid: pid)
    let restarted = workers.snapshot().first
    try check(restarted?.untilShutdown == true && restarted?.id != live?.id, "continuous restart failed")
    try workers.stop(standalone.name, byID: false)
    _ = try service.handle(rename, cli: false, pid: pid)
    try check(store.items["new-redis"]?.port == standalone.port, "rename after stopping")
    let renamed = try store.get("new-redis")
    _ = try service.handle(
      Request(action: "start", access: "loopback", names: [renamed.name], untilShutdown: true),
      cli: false, pid: pid)
    let otherPort = profiles.first { $0.kind == "mysql" }!.port!
    let update = Request(
      action: "update-connection", name: renamed.name, version: renamed.version, port: otherPort,
      access: "session", localLogin: LocalLogin(username: "test", password: "fixed-test"))
    try expectFailure { _ = try service.handle(update, cli: true, pid: pid) }
    try check(workers.isRunning(renamed.name), "rejected update stopped the proxy")
    _ = try service.handle(update, cli: false, pid: pid)
    try check(workers.snapshot().isEmpty, "old access remained after updating connection settings")
    let updated = try store.get(renamed.name)
    try check(updated.values == renamed.values && updated.localLogin == update.localLogin,
              "local update changed upstream or lost credentials")
    _ = try service.handle(
      Request(action: "start-local", name: updated.name, version: updated.version, untilShutdown: true),
      cli: false, pid: pid)
    let moved = workers.snapshot().first
    try check(moved?.port == otherPort && moved?.fixedSession != nil, "new local settings not active on restart")
    try workers.stop(renamed.name, byID: false)
    var temporary = profiles.first { $0.kind == "s3" }!
    temporary.values["token"] = "temporary"
    temporary.localLogin = LocalLogin(password: "sample-fixed")
    let expiry = Date().addingTimeInterval(3)
    temporary.values["expires"] = ISO8601DateFormatter().string(from: expiry)
    try workers.open([temporary], pid: nil, ttl: nil, fromGUI: true, fixed: true)
    let bounded = workers.snapshot().first
    try check(bounded?.untilShutdown == false && bounded?.expires == Int64(expiry.timeIntervalSince1970),
              "continuous login outlived upstream credentials")
    service.lockForScreen()
    usleep(3_100_000)
    workers.expireAfterWake()
    try check(workers.snapshot().isEmpty, "STS listener survived expiration")
    try expectFailure { try workers.open([temporary], pid: nil, ttl: nil, fromGUI: true, fixed: true) }
  }
}
