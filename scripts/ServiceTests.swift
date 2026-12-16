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
    precondition(reasons.count == 2)
    allowed = false
    try reject(start(saved, 28800), mentioning: "cancel")
    precondition(reasons.last?.contains("28800") == true)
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

  static func main() throws {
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

  private static func testService() throws {
    try checkProtocolValidation()
    try testWorkerChannel()
    try testLockDuringAuthentication()
    try testPortReuse()
    try testFieldRemoval()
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
    try testLocalLogin(port: cachePort)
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
    let env = EnvironmentProfile(name: "orders-dev", mappings: [row])
    var saveEnv = Request(action: "save-environment", environment: env)
    rejected(saveEnv)
    for invalid in [
      [row, row], [], [.init(path: "cache", field: "password", variable: "PASSWORD")],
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
    let stored = try run(Request(action: "status"), cli: false).environments!.first!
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
      if spec.id == "trino" {
        precondition(local == [
          "host": "127.0.0.1", "port": "12345", "username": "local-id",
          "password": "local-secret", "session_token": "local-secret",
        ])
        var changeAuth = sample("trino")
        changeAuth.version = created.version
        changeAuth.values = ["auth": "JWT"]
        rejected(changeAuth)
        var passwordless = sample("trino")
        passwordless.version = created.version
        passwordless.access = "loopback"
        rejected(passwordless)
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
    invalidFields("kafka", ["mechanism": "NONE"])
    invalidFields("kafka", ["brokers": "test:9093,TEST:9093"])
    invalidFields("kafka", ["brokers": "test:65536"])
    invalidFields("kafka", ["brokers": (1...33).map { "node\($0):1" }.joined(separator: ",")])
    invalidFields("aliyun-oss", ["endpoint": "example.com"])
    invalidFields("s3", ["endpoint": "http://localhost:9000"])
    invalidFields("s3", ["endpoint": "localhost:65536"])
    invalidFields("s3", ["token": "temporary"])
    invalidFields("s3", ["token": "temporary", "expires": "2000-01-01T00:00:00Z"])
    var object = sample("s3")
    object.version = try store.get("test/s3").version
    object.values = ["endpoint": "localhost:9000"]
    rejected(object)
    object.values = ["ak": "new-id"]
    rejected(object)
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
      conn == ["endpoint": "http://127.0.0.1:19001", "bucket": "files", "session_token": "only"])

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
    let version = try store.get("cache").version
    rejected(
      Request(
        action: "save", name: "cache", kind: "redis", version: version, values: ["host": "changed"],
        port: cachePort, access: "session"))
    try run(Request(action: "lock"))
    rejected(add)
    let status = try run(Request(action: "status"))
    precondition(status.locked == true && status.profiles == nil)
    allowed = false
    rejected(Request(action: "unlock"))
    allowed = true
    try run(Request(action: "unlock"))
    try run(Request(action: "remove", name: "cache", version: version))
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
    interrupted = nil
    print("Service authorization OK")
  }
}
