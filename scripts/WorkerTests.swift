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
        "Signed workers OK · \(protocolList.count) types, fixed login, sharing, rollback, exit, restart, expiry")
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
    let workers = Proxies(team: args[1], executable: path)
    defer { workers.closeAll() }
    let app = Process()
    app.executableURL = URL(fileURLWithPath: "/bin/sleep")
    app.arguments = ["30"]
    try app.run()
    defer { if app.isRunning { app.terminate() } }
    let pid = app.processIdentifier
    let profiles = protocolList.enumerated().map { i, spec in
      return Profile(
        name: spec.id, kind: spec.id, values: spec.testValues, port: Int(args[i + 2])!,
        access: "session",
        http: spec.id == "http"
          ? HTTPConfig(hosts: [
            HTTPDomain(input: "orders.test", origin: "https://orders.example.com")
          ]) : nil)
    }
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
    let service = Service(vault: store, proxies: workers) { _ in }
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
    try workers.revoke(first["redis"]!["username"]!)
    let redis = workers.snapshot().first { $0.name == "redis" }
    try check(redis?.sessions == [second["redis"]!["username"]!], "wrong session revoked")
    app.terminate()
    app.waitUntilExit()
    for _ in 0..<100 {
      if workers.snapshot().isEmpty { break }
      usleep(20000)
    }
    try check(workers.snapshot().isEmpty, "session survived app exit")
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
  }
}
