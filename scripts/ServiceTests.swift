import Foundation
import LocalAuthentication

// Never invoke the system dialog. Its callback stays pending until lock invalidates it.
private final class PendingAuthentication: LAContext {
  let started = DispatchSemaphore(value: 0)
  private var reply: ((Bool, Error?) -> Void)?

  override func evaluatePolicy(
    _ policy: LAPolicy, localizedReason: String, reply: @escaping (Bool, Error?) -> Void
  ) {
    self.reply = reply
    started.signal()
  }

  override func invalidate() {
    let callback = reply
    reply = nil
    callback?(false, nil)
  }
}

@main struct ServiceTests {
  private static func testLockDuringAuthentication() throws {
    let context = PendingAuthentication()
    let store = TestVault()
    let service = Service(
      vault: store, proxies: Proxies(team: "TEST"), makeContext: { context })
    let finished = DispatchSemaphore(value: 0)
    service.work.async {
      let save = Request(action: "save", name: "pending", kind: "env", values: ["token": "demo"])
      precondition((try? service.handle(save, cli: false, pid: getpid())) == nil)
      finished.signal()
    }
    precondition(context.started.wait(timeout: .now() + 2) == .success)
    let polled = DispatchSemaphore(value: 0)
    service.queue(for: "status").async {
      let result = service.response(to: Request(action: "status"), cli: false, pid: getpid())
      precondition(result.locked == false)
      polled.signal()
    }
    precondition(polled.wait(timeout: .now() + 2) == .success, "status blocked by authorization")
    service.lock()
    precondition(finished.wait(timeout: .now() + 2) == .success)
    precondition(store.items.isEmpty)
    let result = try service.handle(Request(action: "status"), cli: false, pid: getpid())
    precondition(result.locked == true)
  }

  private static func testWorkerChannel() throws {
    let input = Pipe()
    let output = Pipe()
    let channel = try WorkerChannel(
      input: input.fileHandleForWriting, output: output.fileHandleForReading)
    let request = Data("status\n".utf8)
    try output.fileHandleForWriting.write(contentsOf: Data([0, 0]))
    DispatchQueue.global().async {
      usleep(20_000)
      try! output.fileHandleForWriting.write(contentsOf: Data([1, 2]))
    }
    let count = try channel.exchange(request)
    precondition(count == 258)
    let frame = Data(#"{"mode":"basic","lines":["test"]}"#.utf8)
    try output.fileHandleForWriting.write(contentsOf: Data([0, 0, 0, UInt8(frame.count)]))
    try output.fileHandleForWriting.write(contentsOf: frame + Data([0, 0, 0, 7]))
    let snapshot = try channel.debug(.read)
    let next = try channel.exchange(request)
    precondition(snapshot.mode == .basic && snapshot.lines == ["test"] && next == 7)
    for invalid: [UInt8] in [[0, 1, 0, 1], [0, 0, 0, 2, 123, 125], [0, 0, 0, 4, 1]] {
      let reader = Pipe()
      let bad = try WorkerChannel(
        input: input.fileHandleForWriting, output: reader.fileHandleForReading)
      try reader.fileHandleForWriting.write(contentsOf: Data(invalid))
      precondition((try? bad.debug(.read, timeout: .milliseconds(60))) == nil)
      try reader.fileHandleForWriting.write(contentsOf: Data([0, 0, 0, 8]))
      precondition((try? bad.exchange(request)) == nil, "resynchronized after invalid debug frame")
    }
    try output.fileHandleForWriting.write(contentsOf: Data([0, 0]))
    precondition((try? channel.exchange(request, timeout: .milliseconds(60))) == nil)
    try output.fileHandleForWriting.write(contentsOf: Data([0, 1, 0, 0, 0, 2]))
    precondition((try? channel.exchange(request)) == nil, "late reply reused")
    let full = Pipe()
    let blocked = try WorkerChannel(
      input: full.fileHandleForWriting, output: output.fileHandleForReading)
    let bytes = Data(repeating: 65, count: 1024 * 1024)
    let start = DispatchTime.now()
    precondition((try? blocked.exchange(bytes, timeout: .milliseconds(60))) == nil)
    precondition(DispatchTime.now() < start + 2, "write deadline not enforced")
  }

  private static func testPortReuse() throws {
    let service = Service(vault: TestVault(), proxies: Proxies(team: "TEST")) { _ in }
    let save: Request
    do {
      let listener = socket(AF_INET, SOCK_STREAM, 0)
      let client = socket(AF_INET, SOCK_STREAM, 0)
      precondition(listener >= 0 && client >= 0)
      defer {
        close(listener)
        close(client)
      }
      var reuse: Int32 = 1
      precondition(setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, 4) == 0)
      var address = sockaddr_in()
      address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
      address.sin_family = sa_family_t(AF_INET)
      address.sin_addr.s_addr = inet_addr("127.0.0.1")
      var length = socklen_t(MemoryLayout.size(ofValue: address))
      withUnsafeMutablePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
          precondition(bind(listener, addr, length) == 0 && listen(listener, 1) == 0)
          precondition(getsockname(listener, addr, &length) == 0)
          precondition(connect(client, addr, length) == 0)
        }
      }
      let peer = accept(listener, nil, nil)
      precondition(peer >= 0)
      defer { close(peer) }
      save = Request(
        action: "save", name: "cache", kind: "redis", values: proxySpecs["redis"]!.testValues,
        port: Int(UInt16(bigEndian: address.sin_port)), access: "session")
      precondition((try? service.handle(save, cli: false, pid: getpid())) == nil)
      // Server initiates a clean close, leaving its TCP connection in TIME_WAIT.
      var byte: UInt8 = 0
      precondition(shutdown(peer, SHUT_WR) == 0 && read(client, &byte, 1) == 0)
      precondition(shutdown(client, SHUT_WR) == 0 && read(peer, &byte, 1) == 0)
    }
    _ = try service.handle(save, cli: false, pid: getpid())
  }

  private static func testFieldRemoval() throws {
    let store = TestVault()
    let secret = Profile(
      name: "dev/api", kind: "env",
      values: ["old": "private-old", "token": "private-token", "key": "private-key"])
    let other = Profile(name: "dev/api2", kind: "env", values: ["old": "unrelated"])
    store.items = [secret.name: secret, other.name: other]
    var reasons = [String]()
    var allowed = true
    let service = Service(vault: store, proxies: Proxies(team: "TEST")) { reason in
      reasons.append(reason)
      if !allowed { throw Failure("cancel") }
    }
    func edit(_ keys: [String]?, _ changes: [String: String] = [:]) -> Request {
      Request(
        action: "save-secret-fields", name: secret.name, kind: "env", version: secret.version,
        values: changes, removedFields: keys)
    }
    func rejected(_ request: Request, cli: Bool = false, mentioning: [String] = []) throws {
      do {
        _ = try service.handle(request, cli: cli, pid: getpid())
        fatalError("field removal should fail")
      } catch let error as Failure {
        precondition(mentioning.allSatisfy { error.message.contains($0) })
      }
    }
    let change = edit(["old"], ["token": "rotated", "new": "added"])
    try rejected(change, cli: true)
    for action in ["save", "remove", "lock", "status"] {
      try rejected(
        Request(
          action: action, name: secret.name, kind: "env", version: secret.version, values: [:],
          removedFields: ["old"]))
    }
    var missingVersion = change
    missingVersion.version = nil
    try rejected(missingVersion)
    var missingValues = change
    missingValues.values = nil
    try rejected(missingValues)
    for keys in [nil, [], ["old", "old"], ["unknown"], ["bad-name"], ["old", "key", "token"]] {
      try rejected(edit(keys))
    }
    try rejected(edit(["old"], ["old": "conflict"]))
    try rejected(edit(["old"], ["new": ""]))

    let env = EnvironmentProfile(
      name: "api-dev",
      mappings: [
        .init(path: other.name, field: "old", variable: "OTHER"),
        .init(path: secret.name, field: "token", variable: "TOKEN"),
      ])
    store.configs[env.name] = env
    try rejected(edit(["old", "token"]), mentioning: [env.name, "token"])
    let host = HTTPDomain(
      input: "api.test", origin: "https://api.example.test",
      variables: [
        .init(name: "OTHER", path: other.name, field: "old"),
        .init(name: "KEY", path: secret.name, field: "key"),
      ])
    let proxy = Profile(
      name: "api-http", kind: "http", values: [:], http: HTTPConfig(hosts: [host]))
    store.items[proxy.name] = proxy
    try rejected(edit(["old", "key"]), mentioning: [proxy.name, host.input, "key"])
    var wrongKind = change
    wrongKind.name = proxy.name
    wrongKind.version = proxy.version
    try rejected(wrongKind)
    wrongKind.kind = "http"
    try rejected(wrongKind)
    precondition(reasons.isEmpty)

    allowed = false
    try rejected(change, mentioning: ["cancel"])
    precondition(reasons.count == 1 && store.items[secret.name]?.version == secret.version)
    precondition(store.items[secret.name]?.values == secret.values)
    allowed = true
    _ = try service.handle(change, cli: false, pid: getpid())
    let updated = try store.get(secret.name)
    precondition(updated.version != secret.version)
    precondition(updated.values == ["token": "rotated", "key": "private-key", "new": "added"])
    precondition(reasons.count == 2 && reasons[1].contains("删除") && reasons[1].contains("old"))
    precondition(!reasons[1].contains("private-") && !reasons[1].contains("rotated"))
    var deletion = edit(["new"])
    try rejected(deletion, mentioning: ["配置已更新"])
    deletion.version = updated.version
    _ = try service.handle(deletion, cli: false, pid: getpid())
    precondition(reasons.count == 3 && store.items[secret.name]?.values.count == 2)
    precondition(store.items[secret.name]?.values["new"] == nil)
    precondition(store.items[other.name]?.values == other.values)
  }

  private static func testLocalLogin(port: Int) throws {
    let store = TestVault()
    let upstream = Profile(
      name: "cache", kind: "redis",
      values: ["host": "cache.example.test", "port": "6379", "password": "upstream-only"],
      port: port, access: "session")
    let env = Profile(name: "env", kind: "env", values: ["token": "fixture"])
    store.items = [upstream.name: upstream, env.name: env]
    let login = LocalLogin(username: "app", password: "fixed-local-only")
    var reasons = [String]()
    var allowed = true
    let service = Service(vault: store, proxies: Proxies(team: "TEST")) { reason in
      reasons.append(reason)
      if !allowed { throw Failure("cancel") }
    }
    @discardableResult func run(_ request: Request, cli: Bool = false) throws -> Reply {
      let reply = try service.handle(request, cli: cli, pid: getpid())
      let json = String(decoding: try JSONEncoder().encode(reply), as: UTF8.self)
      precondition(!json.contains(login.password) && !json.contains("upstream-only"))
      return reply
    }
    func reject(_ request: Request, cli: Bool = false, mentioning text: String = "") throws {
      do {
        try run(request, cli: cli)
        fatalError("unexpected success for \(request.action)")
      } catch let error as Failure {
        precondition(text.isEmpty || error.message.contains(text), error.message)
      }
    }
    func set(_ p: Profile, _ value: LocalLogin?) -> Request {
      Request(action: "set-local-login", name: p.name, version: p.version, localLogin: value)
    }
    func clear(_ p: Profile) -> Request {
      Request(action: "remove-local-login", name: p.name, version: p.version)
    }
    func start(_ p: Profile, _ ttl: Int) -> Request {
      Request(action: "start-local", name: p.name, version: p.version, ttl: ttl)
    }

    try reject(set(upstream, login), cli: true)
    try reject(set(env, login))
    try reject(set(upstream, nil))
    try reject(set(upstream, LocalLogin(username: "invalid user", password: "value")))
    try reject(set(upstream, LocalLogin(username: "app", password: "line\nbreak")))
    try reject(set(upstream, LocalLogin(username: "app")))
    try reject(clear(upstream))
    try reject(start(upstream, 60))
    try reject(Request(action: "set-local-login", name: upstream.name, localLogin: login))
    try reject(Request(action: "status", localLogin: login))
    try reject(
      Request(
        action: "save", name: upstream.name, kind: upstream.kind, version: upstream.version,
        values: [:], port: port, access: "session", localLogin: login))
    precondition(reasons.isEmpty)
    allowed = false
    try reject(set(upstream, login), mentioning: "cancel")
    precondition(store.items[upstream.name]?.version == upstream.version)
    allowed = true
    try run(set(upstream, login))
    let saved = try store.get(upstream.name)
    precondition(saved.version != upstream.version && saved.values == upstream.values)
    precondition(saved.localLogin == login && reasons.count == 2)
    let listing = try run(Request(action: "status"))
    precondition(listing.profiles?.first { $0.name == saved.name }?.localUsername == login.username)
    try run(Request(action: "status"), cli: true)
    try reject(set(upstream, login))
    try reject(clear(upstream))
    try reject(start(upstream, 10))
    try reject(clear(saved), cli: true)
    try reject(start(saved, 60), cli: true)
    try reject(start(saved, 0))
    try reject(start(saved, 28801))
    var continuous = Request(action: "start-local", name: saved.name, version: saved.version)
    try reject(continuous)
    continuous.untilShutdown = true
    try reject(continuous, cli: true)
    var ambiguous = continuous
    ambiguous.ttl = 60
    try reject(ambiguous)
    try reject(Request(action: "run", untilShutdown: true), cli: true)
    precondition(reasons.count == 2)
    allowed = false
    try reject(start(saved, 28800), mentioning: "cancel")
    precondition(reasons.last?.contains("28800") == true)
    try reject(continuous, mentioning: "cancel")
    precondition(reasons.last?.contains("关机") == true)
    try reject(clear(saved), mentioning: "cancel")
    precondition(store.items[saved.name]?.version == saved.version)
    allowed = true
    for uri in ["kms://cache/password", "proxy://cache/localLogin"] {
      try reject(
        Request(action: "run", refs: ["LOGIN": uri], argv: ["/bin/true"], cwd: "/tmp"), cli: true)
    }
    var update = Request(
      action: "save", name: saved.name, kind: saved.kind, version: saved.version,
      values: ["password": "changed"], port: port, access: "session")
    try run(update)
    let changed = try store.get(saved.name)
    precondition(changed.localLogin == login && changed.values["password"] == "changed")
    try run(clear(changed))
    let cleared = try store.get(saved.name)
    precondition(cleared.version != changed.version && cleared.localLogin == nil)
    precondition(cleared.values == changed.values)
    try run(set(cleared, login))
    update.version = try store.get(saved.name).version
    update.access = "loopback"
    try run(update)
    let open = try store.get(saved.name)
    precondition(open.localLogin == nil && reasons.last?.contains("清除") == true)
    try reject(set(open, login))

    // Check group collisions before validation would launch the HTTP helper.
    let token = LocalLogin(password: login.password)
    var web = Profile(
      name: "orders", kind: "http", values: [:], port: port, access: "session",
      http: HTTPConfig(group: "shared"))
    let peer = Profile(
      name: "stock", kind: "http", values: [:], port: port, access: "session",
      http: HTTPConfig(group: "shared"), localLogin: token)
    store.items = [web.name: web, peer.name: peer, env.name: env]
    try reject(set(web, login))
    try reject(set(web, LocalLogin(password: "invalid token")))
    try reject(set(web, token), mentioning: peer.name)
    web.http?.group = "other"
    store.items[web.name] = web
    try run(set(web, token))
    web = try store.get(web.name)
    try run(Request(action: "http-config", name: web.name, version: web.version))
    try reject(
      Request(
        action: "save", name: web.name, kind: "http", version: web.version, port: port,
        access: "session", http: HTTPConfig(group: "shared")), mentioning: peer.name)
    web.http?.hosts[0].variables = [.init(name: "KEY", path: env.name, field: "missing")]
    store.items[web.name] = web
    try reject(start(web, 1), mentioning: "HTTP 变量引用已失效")
    try run(Request(action: "lock"))
    try reject(clear(web), mentioning: "锁定")
    try reject(start(web, 60), mentioning: "锁定")
    precondition(!reasons.contains { $0.contains(login.password) })
  }

  private static func testSuspendedAuditClear() throws {
    let base = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let writer = DispatchQueue(label: "test.suspended.audit")
    let ledger = AuditLedger(folder: base, writer: writer)
    ledger.record(.modified, Profile(name: "test", kind: "env", values: [:]).summary)
    ledger.flush()
    let authenticated = DispatchSemaphore(value: 0)
    let service = Service(vault: TestVault(), proxies: Proxies(team: "TEST", audit: ledger)) { _ in
      authenticated.signal()
    }
    let clear = DispatchSemaphore(value: 0)
    let revoked = DispatchSemaphore(value: 0)
    let locked = DispatchSemaphore(value: 0)
    let rejected = DispatchSemaphore(value: 0)
    writer.suspend()
    service.work.async {
      let reply = service.response(to: Request(action: "clear-audit"), cli: false, pid: getpid())
      if reply.error != nil { rejected.signal() }
      clear.signal()
    }
    precondition(authenticated.wait(timeout: .now() + 2) == .success)
    precondition(clear.wait(timeout: .now() + 0.05) == .timedOut)
    DispatchQueue.global().async {
      _ = service.response(to: Request(action: "revoke", name: "missing"), cli: true, pid: getpid())
      revoked.signal()
    }
    let revokeReady = revoked.wait(timeout: .now() + 0.5) == .success
    DispatchQueue.global().async {
      service.lockForScreen()
      locked.signal()
    }
    let lockReady = locked.wait(timeout: .now() + 0.5) == .success
    writer.resume()
    precondition(clear.wait(timeout: .now() + 2) == .success)
    precondition(revokeReady && lockReady, "Delayed audit clear blocked revoke or lock")
    precondition(rejected.wait(timeout: .now()) == .success)
    let remaining = try ledger.read()
    precondition(remaining.count == 1, "stale clear crossed the lock generation")
  }

  private static func testAuditAndRecording() throws {
    let base = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: base, withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: base) }
    let ledger = AuditLedger(folder: base.appendingPathComponent("audit"), limit: 4096)
    let store = TestVault()
    var allow = true
    let service = Service(vault: store, proxies: Proxies(team: "TEST",audit: ledger)) { _ in
      if !allow { throw Failure("cancel") }
    }
    func run(_ q: Request, cli: Bool = false) -> Reply {
      service.response(to: q,cli: cli,pid: getpid())
    }
    let secret = "never-write-this-value"
    let item = Profile(name: "example",kind: "env",values: ["token":secret])
    store.items[item.name] = item
    let launch = Request(action: "run",refs: ["ITEM":"kms://example/token"],argv:["/bin/true",secret],cwd:"/tmp")
    allow = false
    precondition(run(launch,cli:true).error != nil)
    allow = true
    precondition(run(launch,cli:true).env?["ITEM"] == secret)
    let target = Profile(name: "server",kind: "ssh",
      values:["host":"private-hostname","username":"private-login","password":secret,"port":"22"],port:12222,access:"session")
    let ssh = proxySpecs["ssh"]!
    let hop = #"{"host":"relay.test","username":"user","password":"fixture"}"#
    var fixture = target.values
    fixture["jump_hosts"] = "[\(hop)]"
    try ssh.validate(fixture, previous: nil, changes: fixture)
    for invalid in ["[]", "[{}]", "[" + Array(repeating: hop, count: 5).joined(separator: ",") + "]"] {
      fixture["jump_hosts"] = invalid
      precondition((try? ssh.validate(fixture, previous: nil, changes: fixture)) == nil)
    }
    store.items[target.name] = target
    let settings = CaptureSettings(root: base.path)
    var change = Request(action:"update-connection",name:target.name,version:target.version,capture:settings)
    precondition(run(change,cli:true).error != nil)
    allow = false
    precondition(run(change).error != nil && store.items[target.name]?.capture == nil)
    allow = true
    if let message = run(change).error { fatalError(message) }
    let saved = try store.get(target.name)
    precondition(saved.capture?.inode != nil && saved.capture?.input == false)
    change.version = saved.version
    let link = base.appendingPathComponent("link")
    try FileManager.default.createSymbolicLink(at:link,withDestinationURL:base)
    change.capture?.root = link.path
    precondition(run(change).error != nil)
    let read = Request(action:"audit")
    precondition(run(read,cli:true).error != nil)
    let rows = try ledger.read()
    precondition(rows.map(\.code) == [.capture,.modified,.approved,.denied])
    let text = String(decoding: try JSONEncoder().encode(rows),as:UTF8.self)
    precondition(!text.contains(secret) && !text.contains("private-hostname") && !text.contains("private-login"))
    allow = false
    precondition(run(Request(action: "ssh", name: target.name), cli: true).error != nil)
    allow = true
    let rejected = try ledger.read().first
    precondition(rejected?.code == .sshDenied && rejected?.success == false)
    // Authenticated requests are not successful until the worker accepts the exact ID.
    let operation = UInt32(2) << 24 | 7
    for outcome in [AuditCode.confirmationExpired, .deliveryFailed, .confirmed] {
      service.enqueueApproval(ApprovalRequest(profile: target.summary, id: operation, current: { true }) { accepted in
        precondition(accepted)
        return outcome
      })
      service.work.sync {}
      let entry = try ledger.read().first
      precondition(entry?.code == outcome && entry?.success == (outcome == .confirmed))
    }
    service.work.suspend()
    service.enqueueApproval(ApprovalRequest(profile: target.summary, id: operation, current: { false }) { accepted in
      precondition(!accepted, "invalidated queued request")
      return .confirmationExpired
    })
    service.lockForScreen()
    precondition(run(Request(action: "unlock")).locked == false)
    service.work.resume()
    service.work.sync {}
    let expired = try ledger.read().first
    precondition(expired?.code == .confirmationExpired)
    let pending = PendingAuthentication()
    let blocked = Service(vault: store, proxies: Proxies(team: "TEST", audit: ledger), makeContext: { pending })
    blocked.enqueueApproval(ApprovalRequest(profile: target.summary, id: operation, current: { true }) { accepted in
      precondition(!accepted, "lock during authentication")
      return .declined
    })
    precondition(pending.started.wait(timeout: .now() + 2) == .success)
    blocked.lockForScreen()
    blocked.work.sync {}
    let declined = try ledger.read().first
    precondition(declined?.code == .declined && declined?.success == false)
    for _ in 0..<50 { ledger.record(.failed,target.summary,caller:nil) }
    let rotated = try ledger.read()
    precondition(rotated.count < 50 && !rotated.isEmpty)
    allow = false
    precondition(run(Request(action:"clear-audit")).error != nil)
    allow = true
    precondition(run(Request(action:"clear-audit")).error == nil)
    precondition(run(read).audit?.isEmpty == true)
    service.lock()
    precondition(run(read).error != nil)
  }

  static func main() throws {
    try testSuspendedAuditClear()
    try testAuditAndRecording()
    try AppLanguage.$current.withValue(.chinese) {
      try testService()
      try testEnglishRequests()
      precondition(AppLanguage.current == .chinese)
    }
  }

  private static func testEnglishRequests() throws {
    let store = TestVault()
    var prompt = ""
    let service = Service(vault: store, proxies: Proxies(team: "TEST")) { prompt = $0 }
    func send(_ request: Request) throws -> Reply {
      let data = try JSONEncoder().encode(request)
      let decoded = try JSONDecoder().decode(Request.self, from: data)
      precondition(decoded.language == request.language)
      let response = service.response(to: decoded, cli: true, pid: getpid())
      if let error = response.error { throw Failure(error) }
      return response
    }
    let language = AppLanguage.english.rawValue
    let languages: [String?] = [language, AppLanguage.chinese.rawValue, nil, "unknown"]
    DispatchQueue.concurrentPerform(iterations: 32) { index in
      let code = languages[index % languages.count]
      let expected = AppLanguage(rawValue: code ?? "") ?? AppLanguage.system
      let request = Request(action: "status", language: code, localLogin: LocalLogin())
      let reply = service.response(to: request, cli: index.isMultiple(of: 2), pid: getpid())
      precondition(
        reply.error == (expected == .chinese ? "请单独设置本地登录凭据" : "Set local credentials separately."))
    }
    _ = try send(
      Request(
        action: "save", language: language, name: "shop/key", kind: "env",
        values: ["token": "fixture-value"]))
    precondition(prompt.contains("Save shop/key") && !prompt.contains("fixture-value"))
    let result = try send(
      Request(
        action: "run", language: language, refs: ["TOKEN": "kms://shop/key/token"],
        argv: ["/bin/true"], cwd: "/tmp"))
    precondition(
      prompt.contains("Working directory") && prompt.contains("TOKEN=kms://shop/key/token"))
    precondition(!prompt.contains("fixture-value") && result.env == ["TOKEN": "fixture-value"])
    let profile = EnvironmentProfile(
      name: "shop-dev", mappings: [.init(path: "shop/key", field: "token", variable: "TOKEN")])
    store.configs[profile.name] = profile
    let launch = try send(
      Request(
        action: "run-profile", language: language, name: profile.name, argv: ["/bin/true"],
        cwd: "/tmp"))
    precondition(prompt.contains("Profile shop-dev\nRun") && !prompt.contains("fixture-value"))
    precondition(
      launch.env == result.env && launch.profileRefs == ["TOKEN": "kms://shop/key/token"])
    do {
      _ = try send(Request(action: "revoke", language: language, name: "missing"))
      fatalError("unknown session accepted")
    } catch let error as Failure {
      precondition(error.message == "The session does not exist.")
    }
    do {
      _ = try send(Request(
        action: "save", language: language, name: "cache", kind: "redis", values: [:],
        port: 16379, access: "session"))
      fatalError("missing upstream fields accepted")
    } catch let error as Failure {
      precondition(error.message.hasPrefix("Missing upstream field"))
      precondition(error.message.range(of: #"\p{Han}"#, options: .regularExpression) == nil)
    }
    service.lock()
    _ = try send(Request(action: "unlock", language: language))
    precondition(prompt == "Unlock MacKMS on this Mac")
  }

  private static func testConnectionUpdates(port: () throws -> Int) throws {
    let store = TestVault()
    var prompts = [String]()
    var allowed = true
    let service = Service(vault: store, proxies: Proxies(team: "TEST")) { reason in
      prompts.append(reason)
      if !allowed { throw Failure("cancel") }
    }
    func edit(
      _ p: Profile, port: Int? = nil, access: String? = nil, login: LocalLogin? = nil,
      mode: BucketMode? = nil
    ) -> Request {
      Request(
        action: "update-connection", name: p.name, version: p.version, port: port, access: access,
        localLogin: login, bucketMode: mode)
    }
    func reject(
      _ request: Request, cli: Bool = false, afterApproval: Bool = false, mentioning text: String = ""
    ) throws {
      let count = prompts.count
      let before = try store.list().map(\.version).sorted()
      do {
        _ = try service.handle(request, cli: cli, pid: getpid())
        fatalError("unexpected connection update")
      } catch let failure as Failure {
        precondition(text.isEmpty || failure.message.contains(text), failure.message)
      }
      let after = try store.list().map(\.version).sorted()
      precondition(before == after && prompts.count == count + (afterApproval || !allowed ? 1 : 0))
    }
    func apply(_ request: Request) throws -> Profile {
      let old = try store.get(request.name!)
      let count = prompts.count
      let reply = try service.handle(request, cli: false, pid: getpid())
      let saved = try store.get(old.name)
      precondition(prompts.count == count + 1 && saved.version != old.version)
      precondition(saved.values == old.values && saved.kind == old.kind)
      precondition(reply.http == nil && reply.env == nil && reply.profiles == nil)
      return saved
    }

    // An unrelated process occupying the existing port must not prevent a credential edit.
    let occupied = try port()
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    precondition(listener >= 0)
    defer { close(listener) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    address.sin_port = UInt16(occupied).bigEndian
    withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        precondition(bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0)
      }
    }
    precondition(listen(listener, 1) == 0)
    let secret = Profile(name: "secret", kind: "env", values: ["token": "sample-secret"])
    let cache = Profile(
      name: "cache", kind: "redis", values: proxySpecs["redis"]!.testValues, port: occupied,
      access: "session", localLogin: LocalLogin(username: "client", password: "sample-fixed"))
    let sql = Profile(
      name: "sql", kind: "trino", values: proxySpecs["trino"]!.testValues, port: try port(),
      access: "session")
    store.items = [cache.name: cache, sql.name: sql, secret.name: secret]
    let nextPort = try port()
    try reject(edit(secret, port: nextPort))
    try reject(edit(cache, port: nextPort), cli: true)
    try reject(edit(cache))
    try reject(edit(cache, port: occupied, access: "session", login: LocalLogin(username: "client")))
    let repeated = edit(cache, login: cache.localLogin)
    allowed = false
    try reject(repeated, mentioning: "cancel")
    allowed = true
    try reject(repeated, afterApproval: true, mentioning: "没有变化")
    for invalid in [1023, 65536, sql.port!] { try reject(edit(cache, port: invalid)) }
    try reject(edit(cache, access: "unknown"))
    try reject(edit(cache, access: "loopback", login: cache.localLogin))
    try reject(edit(cache, mode: .alias))
    try reject(edit(cache, login: LocalLogin(username: "bad user")))
    try reject(Request(action: "update-connection", name: cache.name, port: nextPort))
    var mixed = edit(cache, port: nextPort)
    mixed.values = ["password": "sample-injected"]
    try reject(mixed)
    mixed.values = nil
    mixed.http = HTTPConfig()
    try reject(mixed)
    mixed.http = nil
    mixed.newName = "other"
    try reject(mixed)
    try reject(Request(
      action: "set-local-login", name: cache.name, version: cache.version, port: nextPort,
      localLogin: cache.localLogin))
    let username = edit(cache, port: occupied, login: LocalLogin(username: "changed"))
    let account = try apply(username)
    precondition(account.localLogin == LocalLogin(username: "changed", password: "sample-fixed"))
    try reject(username, mentioning: "配置已更新")
    let rotated = try apply(edit(account, login: LocalLogin(username: "changed", password: "sample-new")))
    precondition(rotated.port == occupied && rotated.localLogin?.password == "sample-new")
    let moved = try apply(edit(rotated, port: nextPort))
    precondition(moved.port == nextPort && moved.localLogin == rotated.localLogin)
    try reject(edit(moved, port: occupied), mentioning: "端口不可用")
    let open = edit(moved, port: try port(), access: "loopback")
    allowed = false
    try reject(open, mentioning: "cancel")
    precondition(store.items[cache.name]?.localLogin == rotated.localLogin)
    allowed = true
    let loopback = try apply(open)
    precondition(loopback.localLogin == nil && loopback.port == open.port && loopback.access == "loopback")
    precondition(prompts.last?.contains("清除") == true && prompts.last?.contains("免密") == true)
    try reject(edit(loopback, login: cache.localLogin))
    let session = try apply(edit(loopback, access: "session"))
    precondition(session.localLogin == nil && session.access == "session")
    try reject(edit(session, login: LocalLogin(username: "changed")))
    try reject(edit(sql, access: "loopback"))
    try reject(edit(sql, login: LocalLogin(username: "reports", password: "invalid password")))
    let both = edit(sql, port: try port(), login: LocalLogin(username: "report", password: "sample-sql"))
    let updated = try apply(both)
    precondition(updated.localLogin == both.localLogin && updated.port == both.port)
    let digest = String(repeating: "a", count: 64)
    func script(_ p: Profile, _ name: String?, _ hash: String?) -> Request {
      var q = edit(p)
      q.interceptor = name
      q.interceptorSHA256 = hash
      return q
    }
    for invalid in ["../task.py", "task", "a.py\n", "a.b.py", String(repeating: "x", count: 65) + ".py"] {
      try reject(script(updated, invalid, digest))
    }
    for invalid in [nil, "", String(digest.dropFirst()), digest.uppercased()] {
      try reject(script(updated, "read_only.py", invalid))
    }
    try reject(script(updated, nil, digest))
    try reject(script(updated, "", digest))
    try reject(script(session, "read_only.py", digest))
    let enable = script(updated, "read_only.py", digest)
    try reject(enable, cli: true)
    allowed = false
    try reject(enable, mentioning: "cancel")
    allowed = true
    let policy = try apply(enable)
    precondition(policy.summary.interceptor == enable.interceptor && policy.summary.interceptorSHA256 == digest)
    precondition(prompts.last?.contains("read_only.py") == true)
    try reject(script(policy, "read_only.py", digest))
    let changedHash = String(repeating: "b", count: 64)
    var repin = script(policy, "read_only.py", changedHash)
    repin.localLogin = updated.localLogin
    let pinned = try apply(repin)
    precondition(pinned.interceptorSHA256 == changedHash && pinned.localLogin == updated.localLogin)
    var save = Request(
      action: "save", name: pinned.name, kind: pinned.kind, version: pinned.version, values: [:],
      port: pinned.port, access: pinned.access, interceptor: "")
    try reject(save, cli: true)
    try reject(save)
    save.interceptor = nil
    _ = try service.handle(save, cli: true, pid: getpid())
    let keep = try store.get(pinned.name)
    precondition(keep.interceptor == "read_only.py" && keep.interceptorSHA256 == changedHash)
    let rename = Request(action: "rename-proxy", name: keep.name, version: keep.version, newName: "renamed")
    _ = try service.handle(rename, cli: false, pid: getpid())
    let renamed = try store.get("renamed")
    precondition(renamed.interceptor == keep.interceptor && renamed.interceptorSHA256 == changedHash)
    try reject(script(renamed, "", nil), cli: true)
    let removed = try apply(script(renamed, "", nil))
    precondition(removed.interceptor == nil && removed.interceptorSHA256 == nil)
    let files = Profile(
      name: "files", kind: "s3", values: proxySpecs["s3"]!.testValues, port: try port(),
      access: "loopback")
    store.items[files.name] = files
    try reject(edit(files, mode: .alias))  // Older entries already use the alias.
    try reject(edit(files, access: "session", login: cache.localLogin))
    let token = LocalLogin(password: "sample-token")
    let s3 = try apply(edit(files, access: "session", login: token, mode: .original))
    precondition(s3.localLogin == token && s3.bucketMode == .original && s3.access == "session")
    precondition(prompts.last?.contains("真实桶名") == true)
    try reject(edit(s3, login: LocalLogin()))
    let alias = try apply(edit(s3, mode: .alias))
    precondition(alias.localLogin == token && alias.bucketMode == .alias)

    let first = try port()
    let second = try port()
    let custom = HTTPDomain(input: "orders.test", origin: "https://example.test")
    let local = HTTPDomain(input: "127.0.0.1:\(first)", origin: "https://local.example.test")
    let web = Profile(
      name: "web", kind: "http", values: [:], port: first, access: "session",
      http: HTTPConfig(hosts: [custom, local]), localLogin: token)
    for duplicate in ["127.0.0.1:\(second)", "127.0.0.1:0\(second)", "[::ffff:127.0.0.1]:\(second)"] {
      var conflict = web
      conflict.http?.hosts[0].input = duplicate
      store.items[web.name] = conflict
      try reject(edit(web, port: second), mentioning: "Host")
    }
    store.items[web.name] = web
    var expected = web.http
    expected?.hosts[1].input = "127.0.0.1:\(second)"
    var dedicated = try apply(edit(web, port: second))
    precondition(dedicated.http == expected && dedicated.localLogin == token)
    dedicated.http?.group = "shared"
    let peer = Profile(
      name: "peer", kind: "http", values: [:], port: second, access: "session",
      http: HTTPConfig(group: "shared", hosts: [custom]))
    store.items[dedicated.name] = dedicated
    store.items[peer.name] = peer
    try reject(edit(peer, access: "loopback"))
    try reject(edit(peer, port: first), mentioning: "共享组")
    try reject(edit(peer, login: token), afterApproval: true, mentioning: "共享组")
    let changed = try apply(edit(dedicated, login: LocalLogin(password: "sample-replaced")))
    precondition(changed.http == dedicated.http && changed.localLogin?.password == "sample-replaced")
    precondition(!prompts.contains { $0.contains("sample-") || $0.contains("example-bucket") })
    service.lockForScreen()
    try reject(edit(session, port: nextPort), mentioning: "锁定")
  }

  private static func testProxyRename() throws {
    let store = TestVault()
    let secret = Profile(name: "key", kind: "env", values: ["token": "sample-secret"])
    let host = HTTPDomain(
      input: "orders.test", origin: "https://api.example.test",
      variables: [.init(name: "TOKEN", path: secret.name, field: "token")])
    let web = Profile(
      name: "orders", kind: "http", values: [:], port: 18081, access: "session",
      http: HTTPConfig(group: "apps", hosts: [host]), localLogin: LocalLogin(password: "sample-web"))
    let files = Profile(
      name: "files", kind: "s3", values: proxySpecs["s3"]!.testValues, port: 19001,
      access: "session", localLogin: LocalLogin(password: "sample-fixed"), bucketMode: .original)
    store.items = [secret.name: secret, web.name: web, files.name: files]
    var prompts = [String]()
    var onApproval: (() throws -> Void)?
    let service = Service(vault: store, proxies: Proxies(team: "TEST")) { reason in
      prompts.append(reason)
      try onApproval?()
    }
    func rename(_ p: Profile, _ alias: String) -> Request {
      Request(action: "rename-proxy", name: p.name, version: p.version, newName: alias)
    }
    func reject(_ request: Request) {
      precondition((try? service.handle(request, cli: false, pid: getpid())) == nil)
    }
    let change = rename(files, "dev/files")
    for alias in ["", files.name, secret.name, web.name, "-bad", "bad//path", "bad\n",
                  String(repeating: "a", count: 129)] {
      reject(rename(files, alias))
    }
    reject(rename(secret, "other"))
    reject(rename(web, "dev/orders"))
    reject(Request(action: "rename-proxy", name: files.name, newName: "new"))
    reject(Request(action: "rename-proxy", name: files.name, version: "old", newName: "new"))
    reject(Request(action: "remove", name: files.name, version: files.version, newName: "new"))
    var mixed = change
    mixed.values = ["sk": "replacement"]
    reject(mixed)
    precondition(prompts.isEmpty)

    onApproval = { throw Failure("cancel") }
    reject(change)
    // A conflicting entry created while awaiting authentication must not be overwritten.
    let collision = Profile(name: "dev/files", kind: "env", values: ["token": "existing"])
    onApproval = { store.items[collision.name] = collision }
    reject(change)
    precondition(store.items[collision.name]?.version == collision.version)
    store.items[collision.name] = nil
    precondition(store.items[files.name]?.version == files.version)
    onApproval = nil
    _ = try service.handle(change, cli: false, pid: getpid())
    let renamed = try store.get("dev/files")
    precondition(renamed.version != files.version && store.items[files.name] == nil)
    precondition(renamed.localLogin == files.localLogin && renamed.bucketMode == .original)
    precondition(renamed.values == files.values && renamed.port == files.port && renamed.access == files.access)
    reject(change)
    precondition(prompts.count == 3 && prompts.last?.contains("dev/files") == true)

    var cli = rename(web, "orders-new")
    cli.language = AppLanguage.english.rawValue
    let reply = service.response(to: cli, cli: true, pid: getpid())
    precondition(reply.error == nil && reply.http == nil && prompts.last?.contains("Rename proxy") == true)
    let app = try store.get("orders-new")
    precondition(app.http == web.http && app.localLogin == web.localLogin && app.version != web.version)
    precondition(store.items[web.name] == nil && store.items[secret.name]?.version == secret.version)
    let status = try service.handle(Request(action: "status"), cli: false, pid: getpid())
    let data = String(decoding: try JSONEncoder().encode(status), as: UTF8.self)
    precondition(!data.contains("sample-") && !prompts.contains { $0.contains("sample-") })
    service.lock()
    reject(rename(renamed, "locked"))
    precondition(prompts.count == 4)
  }

  private static func testProxySaveValidation(port: Int) throws {
    let trino = proxySpecs["trino"]!
    for cli in [false, true] {
      let store = TestVault()
      var approvals = 0
      let service = Service(vault: store, proxies: Proxies(team: "TEST")) { _ in approvals += 1 }
      let valid = Request(
        action: "save", name: "test/trino", kind: trino.id, values: trino.testValues,
        port: port, access: defaultAccess)
      func rejected(_ request: Request, _ chinese: String, _ english: String) {
        var q = request
        for (language, expected) in [(AppLanguage.chinese, chinese), (.english, english)] {
          q.language = language.rawValue
          let reply = service.response(to: q, cli: cli, pid: getpid())
          precondition(reply.error == expected)
        }
      }
      var unknown = valid
      unknown.kind = "private-unsupported-type"
      rejected(
        unknown, "后台服务不支持此代理类型。请更新 MacKMS 并重启后台服务。",
        "The background service does not support this proxy type. Update MacKMS and restart the service.")
      for invalid in [nil, 1023, 65536] {
        var q = valid
        q.port = invalid
        rejected(q, "本地端口应为 1024 到 65535。", "Enter a local port from 1024 to 65535.")
      }
      for unsupported in [nil, "loopback", "private-policy"] {
        var q = valid
        q.access = unsupported
        rejected(
          q, "此代理不支持所选访问策略。", "This proxy does not support the selected access policy.")
      }
      precondition(approvals == 0 && store.items.isEmpty)
      let reply = service.response(to: valid, cli: cli, pid: getpid())
      precondition(reply.error == nil && approvals == 1)
      let saved = try store.get("test/trino")
      precondition(saved.kind == "trino" && saved.port == port && saved.access == "session")
    }
  }

  private static func testService() throws {
    try checkProtocolValidation()
    try testWorkerChannel()
    try testLockDuringAuthentication()
    try testPortReuse()
    try testFieldRemoval()
    try testProxyRename()
    // Pick distinct ephemeral ports to avoid conflicts with the developer's listeners.
    var used = Set<Int>()
    func port() throws -> Int {
      for _ in 0..<32 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure("cannot allocate fixture socket") }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &addr) {
          $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, len) == 0 && getsockname(fd, $0, &len) == 0
          }
        }
        let n = Int(UInt16(bigEndian: addr.sin_port))
        if ok, used.insert(n).inserted { return n }
      }
      throw Failure("no free loopback port")
    }
    let cachePort = try port()
    try testConnectionUpdates(port: port)
    try testLocalLogin(port: cachePort)
    try testProxySaveValidation(port: port())
    let invalidPort = try port()
    let ports = try Dictionary(uniqueKeysWithValues: protocolList.map { ($0.id, try port()) })
    let store = TestVault()
    var allowed = true
    var lastReason = ""
    let service = Service(vault: store, proxies: Proxies(team: "TEST")) { reason in
      lastReason = reason
      if !allowed { throw Failure("cancel") }
    }
    @discardableResult func run(_ q: Request, cli: Bool = true) throws -> Reply {
      try service.handle(q, cli: cli, pid: getpid())
    }
    func rejected(_ q: Request, cli: Bool = true) {
      do {
        try run(q, cli: cli)
        fatalError("request should fail: \(q.action)")
      } catch {}
    }
    let add = Request(
      action: "save", name: "dev/billing", kind: "env",
      values: ["token": "sample-only", "other": "retained"])
    var invalidMode = add
    invalidMode.bucketMode = .original
    rejected(invalidMode, cli: false)
    rejected(Request(action: "status", bucketMode: .alias))
    allowed = false
    rejected(add)
    precondition(store.items.isEmpty)
    allowed = true
    try run(add, cli: false)
    lastReason = ""
    rejected(add)
    rejected(Request(action: "stop-all"))
    try run(Request(action: "stop-all"), cli: false)
    precondition(lastReason.isEmpty)
    let v = try store.get("dev/billing").version
    let update = Request(
      action: "save", name: "dev/billing", kind: "env", version: v, values: ["token": "rotated"])
    try run(update)
    rejected(update)
    precondition(store.items["dev/billing"]?.values["other"] == "retained")
    try run(
      Request(
        action: "save", name: "cache", kind: "redis",
        values: ["host": "private-host", "port": "6379", "password": "private-password"],
        port: cachePort, access: "session"))
    rejected(
      Request(
        action: "save", name: "collision", kind: "redis",
        values: ["host": "test.invalid", "port": "6379", "password": "sample"],
        port: cachePort, access: "session"))
    let row = EnvironmentMapping(path: "dev/billing", field: "token", variable: "BILLING_TOKEN")
    // Creating the container first must not make an empty profile executable.
    var starter = Request(action: "save-environment", environment: EnvironmentProfile(name: "new-dev", mappings: []))
    rejected(starter)
    allowed = false
    rejected(starter, cli: false)
    allowed = true
    try run(starter, cli: false)
    rejected(starter, cli: false)
    rejected(Request(action: "run-profile", name: "new-dev", argv: ["/bin/true"], cwd: "/tmp"))
    starter.name = "new-dev"
    starter.version = store.configs["new-dev"]!.version
    starter.environment?.name = "new-test"
    try run(starter, cli: false)
    starter.name = "new-test"
    starter.version = store.configs["new-test"]!.version
    starter.environment?.mappings = [row]
    try run(starter, cli: false)
    starter.version = store.configs["new-test"]!.version
    starter.environment?.mappings = []
    rejected(starter, cli: false)
    rejected(Request(action: "save-environment", environment: EnvironmentProfile(name: "bad/name", mappings: [])), cli: false)
    let env = EnvironmentProfile(name: "orders-dev", mappings: [row])
    var saveEnv = Request(action: "save-environment", environment: env)
    rejected(saveEnv)
    for invalid in [
      [row, row], [.init(path: "cache", field: "password", variable: "PASSWORD")],
      [.init(path: "dev/billing", field: "missing", variable: "TOKEN")],
    ] {
      saveEnv.environment?.mappings = invalid
      rejected(saveEnv, cli: false)
    }
    saveEnv.environment = env
    allowed = false
    rejected(saveEnv, cli: false)
    allowed = true
    try run(saveEnv, cli: false)
    rejected(saveEnv, cli: false)
    let stored = try run(Request(action: "status"), cli: false).environments!.first { $0.name == env.name }!
    try run(Request(action: "remove-environment", name: starter.name, version: starter.version), cli: false)
    precondition(store.items["dev/billing"]?.values["token"] == "rotated")
    precondition(stored.mappings == [row] && stored.version != env.version)
    var launch = Request(action: "run-profile", name: env.name, argv: ["/bin/true"], cwd: "/tmp")
    rejected(launch, cli: false)
    allowed = false
    rejected(launch)
    allowed = true
    launch.refs = ["BILLING_TOKEN": "kms://dev/billing/other"]
    rejected(launch)
    launch.refs = ["OTHER": "kms://dev/billing/other"]
    let injected = try run(launch)
    precondition(injected.env == ["BILLING_TOKEN": "rotated", "OTHER": "retained"])
    precondition(injected.profileRefs == ["BILLING_TOKEN": row.reference])
    saveEnv.name = stored.name
    saveEnv.version = stored.version
    saveEnv.environment?.name = "orders-test"
    try run(saveEnv, cli: false)
    rejected(saveEnv, cli: false)
    rejected(launch)
    launch.name = "orders-test"
    launch.refs = nil
    let next = try run(launch)
    precondition(next.env == ["BILLING_TOKEN": "rotated"])
    let remove = Request(
      action: "remove-environment", name: launch.name,
      version: store.configs["orders-test"]!.version)
    try run(remove, cli: false)
    rejected(launch)
    // Exercise the same generated fields used by SwiftUI for every module.
    func sample(_ kind: String, _ changes: [String: String] = [:]) -> Request {
      let spec = proxySpecs[kind]!
      return Request(
        action: "save", name: "test/" + kind, kind: kind,
        values: spec.testValues.merging(changes) { _, new in new },
        port: ports[spec.id], access: defaultAccess)
    }
    for spec in protocolList where spec.id != "http" {
      rejected(sample(spec.id, ["unexpected": "field"]))
      for field in spec.fields where field.required {
        rejected(sample(spec.id, [field.key: ""]))
      }
      var invalid = sample(spec.id)
      invalid.access = "unsupported"
      rejected(invalid)
      if !["s3", "aliyun-oss"].contains(spec.id) {
        invalid = sample(spec.id)
        invalid.bucketMode = .alias
        rejected(invalid)
      }
      try run(sample(spec.id))
      let created = try store.get("test/" + spec.id)
      if ["s3", "aliyun-oss"].contains(spec.id) {
        precondition(created.bucketMode == .original)
        precondition(lastReason.contains("真实桶名") && !lastReason.contains("example-bucket"))
      } else {
        precondition(created.bucketMode == nil && !lastReason.contains("桶名"))
      }
      let local = spec.localValues(port: 12345, grant: "local-id", secret: "local-secret")
      precondition(Set(local.keys) == Set(spec.localFields))
      var latest = created
      if spec.supportsUpstreamTransport {
        precondition(created.summary.plaintextUpstream == nil)
        let pin = String(repeating: "ab", count: 32)
        // Partial updates to target and TLS fields must succeed and preserve untouched credentials.
        var sni = sample(spec.id)
        sni.version = latest.version
        sni.values = ["tls_server_name": "db.example.test"]
        try run(sni)
        let withSNI = try store.get(created.name)
        precondition(withSNI.values["tls_server_name"] == "db.example.test")
        for key in ["host", "port", "username", "password", "ak", "sk", "brokers"]
        where created.values[key] != nil {
          precondition(withSNI.values[key] == created.values[key])
        }
        precondition(!lastReason.contains("原有凭据将用于更新后的上游"))
        precondition(!lastReason.contains("sample-upstream") && !lastReason.contains("127.0.0.1"))

        var cert = sample(spec.id)
        cert.version = withSNI.version
        cert.values = ["tls_cert_sha256": pin]
        try run(cert)
        let withPin = try store.get(created.name)
        precondition(withPin.values["tls_server_name"] == "db.example.test")
        precondition(withPin.values["tls_cert_sha256"] == pin)
        let pinSummary = String(decoding: try JSONEncoder().encode(withPin.summary), as: UTF8.self)
        precondition(!pinSummary.contains(pin))

        var clear = sample(spec.id)
        clear.version = withPin.version
        clear.values = ["upstream_transport": "plaintext"]
        if spec.id == "mysql" || spec.id == "redis" {
          clear.values?["local_tls"] = "enabled"
        }
        try run(clear)
        let plaintext = try store.get(created.name)
        precondition(plaintext.summary.plaintextUpstream == true && lastReason.contains("明文"))
        precondition(plaintext.values["tls_server_name"] == nil)
        precondition(plaintext.values["tls_cert_sha256"] == nil)
        for key in ["host", "port", "username", "password", "ak", "sk", "brokers"]
        where created.values[key] != nil {
          precondition(plaintext.values[key] == created.values[key])
        }
        if spec.id == "mysql" || spec.id == "redis" {
          precondition(plaintext.summary.localTLS == true)
        }
        precondition(!lastReason.contains("原有凭据将用于更新后的上游"))
        precondition(!lastReason.contains("sample-upstream") && !lastReason.contains("127.0.0.1"))

        // Explicit contradictory fields in the same request must still be rejected.
        var badSNI = sample(spec.id)
        badSNI.version = plaintext.version
        badSNI.values = ["upstream_transport": "plaintext", "tls_server_name": "db.example.test"]
        rejected(badSNI)
        var badPin = sample(spec.id)
        badPin.version = plaintext.version
        badPin.values = ["upstream_transport": "plaintext", "tls_cert_sha256": pin]
        rejected(badPin)

        var tls = sample(spec.id)
        tls.version = plaintext.version
        tls.values = ["upstream_transport": "tls", "tls_cert_sha256": pin]
        if spec.id == "mysql" || spec.id == "redis" {
          tls.values?["local_tls"] = "disabled"
        }
        try run(tls)
        let secured = try store.get(created.name)
        let summary = try JSONEncoder().encode(secured.summary)
        precondition(secured.summary.plaintextUpstream == nil && !lastReason.contains("明文"))
        if spec.id == "mysql" || spec.id == "redis" {
          precondition(secured.summary.localTLS == false)
          var clearLocal = sample(spec.id)
          clearLocal.version = secured.version
          clearLocal.values = ["local_tls": ""]
          try run(clearLocal)
          let clearedLocal = try store.get(created.name)
          precondition(clearedLocal.summary.localTLS == nil && clearedLocal.values["local_tls"] == nil)
          latest = clearedLocal
        } else {
          latest = secured
        }
        let summaryJSON = String(decoding: summary, as: UTF8.self)
        precondition(!summaryJSON.contains(pin))
        for secretKey in ["host", "username", "password", "ak", "sk", "brokers"] {
          if let val = secured.values[secretKey], !val.isEmpty, val != "1" {
            precondition(!summaryJSON.contains(val), "Summary leaked \(spec.id).\(secretKey)")
          }
        }
      }
      if spec.id == "mysql" || spec.id == "redis" || spec.id == "trino" || spec.id == "ssh" {
        var hostEdit = sample(spec.id)
        hostEdit.version = latest.version
        hostEdit.values = ["host": "new.example.test"]
        try run(hostEdit)
        let moved = try store.get(created.name)
        precondition(moved.values["host"] == "new.example.test")
        precondition(moved.values["password"] == latest.values["password"])
        precondition(!lastReason.contains("原有凭据将用于更新后的上游"))
        precondition(!lastReason.contains("new.example.test"))
        latest = moved
      }
      if spec.id == "kafka" {
        precondition(latest.summary.upstreamAuth == "SCRAM-SHA-256")
        var brokerEdit = sample("kafka")
        brokerEdit.version = latest.version
        brokerEdit.values = ["brokers": "node1:9092"]
        try run(brokerEdit)
        let moved = try store.get(created.name)
        precondition(moved.values["brokers"] == "node1:9092")
        precondition(moved.values["username"] == "restricted")
        precondition(moved.values["password"] == "sample-upstream")

        var switchSASL = sample("kafka")
        switchSASL.version = moved.version
        switchSASL.values = ["mechanism": "PLAIN"]
        try run(switchSASL)
        let switched = try store.get(created.name)
        precondition(switched.summary.upstreamAuth == "PLAIN")
        precondition(switched.values["username"] == "restricted" && switched.values["password"] == "sample-upstream")

        var badNone = sample("kafka")
        badNone.version = switched.version
        badNone.values = ["mechanism": "NONE", "password": "sample-password"]
        rejected(badNone)
        var badNoneUser = sample("kafka")
        badNoneUser.version = switched.version
        badNoneUser.values = ["mechanism": "NONE", "username": "restricted"]
        rejected(badNoneUser)

        var none = sample("kafka")
        none.version = switched.version
        none.values = ["mechanism": "NONE"]
        try run(none)
        let anon = try store.get(created.name)
        precondition(anon.values["username"] == nil && anon.values["password"] == nil)
        precondition(anon.summary.upstreamAuth == "NONE")

        var backMissing = sample("kafka")
        backMissing.version = anon.version
        backMissing.values = ["mechanism": "PLAIN"]
        rejected(backMissing)
        backMissing.language = AppLanguage.english.rawValue
        let errReply = service.response(to: backMissing, cli: true, pid: getpid())
        precondition(
          errReply.error != nil
            && errReply.error?.range(of: #"\p{Han}"#, options: .regularExpression) == nil)
        var backNoPass = sample("kafka")
        backNoPass.version = anon.version
        backNoPass.values = ["mechanism": "PLAIN", "username": "u2"]
        rejected(backNoPass)

        var back = sample("kafka")
        back.version = anon.version
        back.values = ["mechanism": "PLAIN", "username": "u2", "password": "p2"]
        try run(back)
        let plain = try store.get(created.name)
        precondition(plain.summary.upstreamAuth == "PLAIN")
        precondition(plain.values["username"] == "u2" && plain.values["password"] == "p2")
        latest = plain
      }
      if spec.id == "ssh" {
        var both = sample("ssh")
        both.version = latest.version
        both.values = ["private_key": "sample-key", "password": "still-password"]
        rejected(both)

        var toKey = sample("ssh")
        toKey.version = latest.version
        toKey.values = ["private_key": "sample-key", "passphrase": "sample-pass", "certificate": "sample-cert"]
        try run(toKey)
        let keySSH = try store.get(created.name)
        precondition(keySSH.values["password"] == nil && keySSH.values["private_key"] == "sample-key")
        precondition(keySSH.values["passphrase"] == "sample-pass" && keySSH.values["certificate"] == "sample-cert")
        let sshSummary = String(decoding: try JSONEncoder().encode(keySSH.summary), as: UTF8.self)
        for leaked in ["new.example.test", "tester", "sample-key", "sample-pass", "sample-cert"] {
          precondition(!sshSummary.contains(leaked), "SSH Summary leaked \(leaked)")
        }

        var partialPassBad = sample("ssh")
        partialPassBad.version = keySSH.version
        partialPassBad.values = ["password": "new-pass", "passphrase": "still"]
        rejected(partialPassBad)

        var toPass = sample("ssh")
        toPass.version = keySSH.version
        toPass.values = ["password": "new-pass"]
        try run(toPass)
        let passSSH = try store.get(created.name)
        precondition(passSSH.values["password"] == "new-pass")
        precondition(passSSH.values["private_key"] == nil)
        precondition(passSSH.values["passphrase"] == nil)
        precondition(passSSH.values["certificate"] == nil)
        latest = passSSH
      }
      if spec.id == "trino" {
        precondition(local == [
          "host": "127.0.0.1", "port": "12345", "username": "local-id",
          "password": "local-secret", "session_token": "local-secret",
        ])
        precondition(latest.summary.upstreamAuth == "PASSWORD")
        var changeAuth = sample("trino")
        changeAuth.version = latest.version
        changeAuth.values = ["auth": "JWT"]
        try run(changeAuth)
        let jwt = try store.get(created.name)
        precondition(jwt.summary.upstreamAuth == "JWT" && jwt.values["password"] == latest.values["password"])

        var badNone = sample("trino")
        badNone.version = jwt.version
        badNone.values = ["auth": "NONE", "password": "sample-password"]
        rejected(badNone)

        var none = sample("trino")
        none.version = jwt.version
        none.values = ["auth": "NONE"]
        try run(none)
        let anon = try store.get(created.name)
        precondition(anon.summary.upstreamAuth == "NONE" && anon.values["password"] == nil)

        var backMissing = sample("trino")
        backMissing.version = anon.version
        backMissing.values = ["auth": "JWT"]
        rejected(backMissing)
        backMissing.language = AppLanguage.english.rawValue
        let errReply = service.response(to: backMissing, cli: true, pid: getpid())
        precondition(
          errReply.error != nil
            && errReply.error?.range(of: #"\p{Han}"#, options: .regularExpression) == nil)

        var back = sample("trino")
        back.version = anon.version
        back.values = ["auth": "JWT", "password": "sample-jwt"]
        try run(back)
        let restored = try store.get(created.name)
        precondition(restored.summary.upstreamAuth == "JWT" && restored.values["password"] == "sample-jwt")

        var passwordless = sample("trino")
        passwordless.version = restored.version
        passwordless.access = "loopback"
        rejected(passwordless)
        latest = restored
      }
      precondition(
        local.values.allSatisfy {
          [
            "127.0.0.1", "12345", "local-id", "local-secret", "http://127.0.0.1:12345", "files",
            "127.0.0.1:12345",
          ].contains($0)
        })
    }
    // Use distinct aliases so a rejection cannot come from an existing record.
    func invalidFields(_ kind: String, _ changes: [String: String]) {
      var q = sample(kind, changes)
      q.name = "invalid/" + kind
      q.port = invalidPort
      rejected(q)
    }
    invalidFields("redis", ["db": "-1"])
    invalidFields("mysql", ["port": "65536"])
    invalidFields("mysql", ["upstream_transport": "plaintext", "tls_server_name": "db.example.test"])
    invalidFields("redis", ["upstream_transport": "plaintext", "tls_cert_sha256": String(repeating: "ab", count: 32)])
    invalidFields("kafka", ["mechanism": "NONE"])
    invalidFields("trino", ["auth": "NONE"])
    invalidFields("kafka", ["brokers": "test:9093,TEST:9093"])
    invalidFields("kafka", ["brokers": "test:65536"])
    invalidFields("kafka", ["brokers": (1...33).map { "node\($0):1" }.joined(separator: ",")])
    invalidFields("aliyun-oss", ["endpoint": "example.com"])
    invalidFields("aliyun-oss", ["endpoint": "http://oss-cn-hangzhou.aliyuncs.com"])
    invalidFields("s3", ["endpoint": "http://localhost:65536"])
    invalidFields("s3", ["endpoint": "localhost:65536"])
    invalidFields("s3", ["token": "temporary"])
    invalidFields("s3", ["token": "temporary", "expires": "2000-01-01T00:00:00Z"])
    var object = sample("s3")
    object.version = try store.get("test/s3").version
    object.values = ["endpoint": "http://localhost:9000"]
    try run(object)
    let httpS3 = try store.get("test/s3")
    precondition(httpS3.values["endpoint"] == "http://localhost:9000")
    precondition(httpS3.values["sk"] == "sample-upstream")
    object.version = httpS3.version
    object.values = ["ak": "new-id"]
    try run(object)
    let newAK = try store.get("test/s3")
    precondition(newAK.values["ak"] == "new-id" && newAK.values["sk"] == "sample-upstream")
    object.version = newAK.version
    object.values = [
      "token": "temporary",
      "expires": ISO8601DateFormatter().string(from: Date().addingTimeInterval(600)),
    ]
    try run(object)
    let saved = try store.get("test/s3")
    precondition(saved.values["sk"] == "sample-upstream")
    object.version = saved.version
    object.values = ["token": ""]
    try run(object)
    let permanent = try store.get("test/s3")
    precondition(permanent.values["expires"] == nil && permanent.values["token"] == nil)
    let conn = proxySpecs["s3"]!.localValues(port: 19001, grant: "local", secret: "only")
    precondition(
      conn == ["endpoint": "http://127.0.0.1:19001", "bucket": "files", "session_token": "only", "access_key_id":"local", "secret_access_key":"only"])

    for kind in ["s3", "aliyun-oss"] {
      var explicit = sample(kind)
      explicit.name = "alias/" + kind
      explicit.port = invalidPort
      explicit.bucketMode = .alias
      try run(explicit, cli: false)
      let alias = try store.get("alias/" + kind)
      precondition(alias.bucketMode == .alias && lastReason.contains("实验性桶别名 files"))
      try run(Request(action: "remove", name: alias.name, version: alias.version))

      // Updating a pre-mode record must not expose its bucket name to existing clients.
      var legacy = try store.get("test/" + kind)
      precondition(legacy.bucketMode == .original)
      legacy.bucketMode = nil
      legacy.localLogin = LocalLogin(password: "fixed-object-token")
      store.items[legacy.name] = legacy
      try run(
        Request(
          action: "save", name: legacy.name, kind: kind, version: legacy.version,
          values: ["sk": "changed"], port: legacy.port, access: legacy.access))
      let initial = try store.get(legacy.name)
      precondition(initial.bucketMode == .alias && initial.localLogin == legacy.localLogin)
      precondition(lastReason.contains("实验性桶别名 files") && !lastReason.contains("真实桶名"))
      var mode = Request(
        action: "save", name: initial.name, kind: kind, version: initial.version,
        bucketMode: .original)
      allowed = false
      rejected(mode, cli: false)
      precondition(store.items[initial.name]?.version == initial.version)
      allowed = true
      try run(mode, cli: false)
      precondition(lastReason.contains("真实桶名") && !lastReason.contains("example-bucket"))
      rejected(mode, cli: false)
      let original = try store.get(initial.name)
      precondition(original.bucketMode == .original && original.values == initial.values)
      precondition(original.localLogin == initial.localLogin)
      precondition(original.access == initial.access && original.port == initial.port)
      try run(
        Request(
          action: "save", name: initial.name, kind: kind, version: original.version,
          values: ["sk": "rotated"], port: initial.port, access: "session"))
      let listing = try run(Request(action: "status"), cli: false)
      precondition(listing.profiles?.first { $0.name == initial.name }?.bucketMode == .original)
      let summary = String(decoding: try JSONEncoder().encode(listing), as: UTF8.self)
      precondition(
        !summary.contains("example-bucket") && !summary.contains("rotated")
          && !summary.contains("fixed-object-token"))
      let launch = Request(
        action: "run", refs: ["BUCKET": "proxy://\(initial.name)/bucket"],
        argv: ["/bin/true"], cwd: "/tmp")
      allowed = false
      rejected(launch)
      precondition(lastReason.contains("真实桶名") && !lastReason.contains("example-bucket"))
      allowed = true
      mode.version = try store.get(initial.name).version
      mode.bucketMode = .alias
      try run(mode, cli: false)
      precondition(store.items[initial.name]?.bucketMode == .alias && lastReason.contains("files"))
      allowed = false
      rejected(launch)
      precondition(!lastReason.contains("真实桶名"))
      allowed = true
    }

    let listing = String(
      decoding: try JSONEncoder().encode(run(Request(action: "status"))), as: UTF8.self)
    precondition(
      !listing.contains("private-") && !listing.contains("rotated")
        && !listing.contains("sample-upstream"))
    var cmd = Request(
      action: "run", refs: ["TEST": "kms://dev/billing/token"], argv: ["/bin/true"], cwd: "/tmp")
    let result = try run(cmd)
    precondition(result.env == ["TEST": "rotated"])
    rejected(cmd, cli: false)
    lastReason = ""
    cmd.refs = ["TEST": "kms://cache/password"]
    rejected(cmd)
    cmd.refs = ["TEST": "proxy://cache/upstream"]
    rejected(cmd)
    rejected(Request(action: "start", access: "loopback", names: ["cache"], ttl: 300))
    precondition(lastReason.isEmpty, "invalid references or policy reached authorization")
    // Legacy Summary JSON without localTLS and upstreamAuth must decode cleanly.
    let legacySummary = try JSONDecoder().decode(
      Summary.self,
      from: Data(
        #"{"name":"legacy","kind":"redis","fields":["host"],"port":16379,"access":"session","version":"v1"}"#
          .utf8))
    precondition(legacySummary.localTLS == nil && legacySummary.upstreamAuth == nil)
    let version = try store.get("cache").version
    try run(
      Request(
        action: "save", name: "cache", kind: "redis", version: version, values: ["host": "changed"],
        port: cachePort, access: "session"))
    let movedCache = try store.get("cache")
    precondition(movedCache.values["host"] == "changed" && movedCache.values["password"] == "private-password")
    precondition(!lastReason.contains("private-password") && !lastReason.contains("private-host"))
    precondition(!lastReason.contains("原有凭据将用于更新后的上游"))
    let nextCacheVersion = movedCache.version
    try run(Request(action: "lock"))
    rejected(add)
    let status = try run(Request(action: "status"))
    precondition(status.locked == true && status.profiles == nil)
    allowed = false
    rejected(Request(action: "unlock"))
    allowed = true
    try run(Request(action: "unlock"))
    try run(Request(action: "remove", name: "cache", version: nextCacheVersion))
    precondition(store.items["cache"] == nil)
    // Simulate a lock arriving while the system authentication dialog is outstanding.
    var interrupted: Service!
    interrupted = Service(vault: store, proxies: Proxies(team: "TEST")) { _ in interrupted.lock() }
    let oldVersion = store.items["dev/billing"]!.version
    let save = Request(
      action: "save", name: "dev/billing", kind: "env", version: oldVersion,
      values: ["token": "discarded"])
    do {
      _ = try interrupted.handle(save, cli: false, pid: getpid())
      fatalError("a lock must cancel pending writes")
    } catch {}
    precondition(store.items["dev/billing"]!.version == oldVersion)
    interrupted = Service(vault: store, proxies: Proxies(team: "TEST")) { _ in interrupted.lockForScreen() }
    precondition((try? interrupted.handle(save, cli: false, pid: getpid())) == nil)
    precondition(store.items["dev/billing"]!.version == oldVersion)
    interrupted = nil
    print("Service authorization OK")
  }
}
