import Foundation

// Run a signed proxy and its embedded Python against a disposable store. No
// business DNS lookup is needed: the runtime probes deliberately use a host
// absent from the route table. The independent Go tests exercise outbound TLS.
extension WorkerTests {
  static func checkHTTP(_ workers: Proxies, path: URL, team: String, port: Int, pid: pid_t) throws {
    let store = TestVault()
    var prompts = 0
    let service = Service(vault: store, proxies: workers) { _ in prompts += 1 }
    defer { service.lock() }
    func check(_ condition: Bool, _ reason: String) throws {
      if !condition { throw Failure(reason) }
    }
    @discardableResult func run(_ q: Request, cli: Bool = false) throws -> Reply {
      try service.handle(q, cli: cli, pid: pid)
    }
    func reject(_ q: Request, cli: Bool = false) throws {
      do { try run(q, cli: cli) } catch { return }
      throw Failure("invalid request accepted: " + q.action)
    }
    let route = HTTPRoute(
      name: "详情", regex: true, path: "^/orders/(?P<id>[0-9]+)$",
      output: "/v2/${id}", uses: [HTTPUse(name: "ID", position: "header:X-Order")],
      pre: HTTPScript(
        name: "prepare",
        source: """
          def pre(ctx):
              ctx.env.set("ID", ctx.env.require("PREFIX") + ctx.request.path_query)
          """, mode: "pooled", read: "PREFIX", requestWrites: "ID"),
      post: HTTPScript(
        name: "store_cursor",
        source: """
          def post(ctx):
              ctx.response.raise_for_status()
              ctx.env.set("CURSOR", ctx.response.json()["cursor"], scope="session", ttl=30)
          """, sessionWrites: "CURSOR", body: true), response: "local_ack")
    let domain = HTTPDomain(
      input: "orders.test", origin: "https://orders.example.test",
      variables: [HTTPVariable(name: "PREFIX", path: "dev/order", field: "prefix")], routes: [route]
    )
    let config = HTTPConfig(group: "group", hosts: [domain])
    var preview = HTTPPreview(
      action: "pre", host: domain.input, path: "/orders/42?k=a&k=b",
      headers: "X-Order: [[kms:ID]]", variables: "PREFIX=simulated", config: config)
    let pre = try inspectHTTP(preview, executable: path, team: team)
    try check(
      pre.Match?.Captures == ["id=42"] && pre.Output.contains("X-Order: simulated/v2/42?k=a&k=b"),
      "unexpected Pre output")
    preview.action = "post"
    preview.body = #"{"cursor":"sample-page"}"#
    let post = try inspectHTTP(preview, executable: path, team: team)
    try check(
      post.Changes?.first?.hasSuffix("→ sample-page") == true
        && !post.Output.contains("sample-page") && post.Output.contains(#""code":0"#),
      "unexpected Post output")
    let save = Request(
      action: "save", name: "orders", kind: "http", port: port,
      access: "session", http: config)
    try reject(save)
    try run(
      Request(action: "save", name: "dev/order", kind: "env", values: ["prefix": "sample-only"]))
    try reject(save, cli: true)
    try run(save)
    var update = save
    update.version = try store.get("orders").version
    update.http?.hosts[0].origin = "https://changed.example.test"
    try reject(update)
    update.rebind = true
    try run(update)
    try reject(update)
    let read = Request(
      action: "http-config", name: "orders", version: try store.get("orders").version)
    try reject(read, cli: true)
    let draft = try run(read).http
    try check(draft == update.http, "HTTP draft changed")
    var other = Request(
      action: "save", name: "stock", kind: "http", port: port, access: "session",
      http: HTTPConfig(hosts: [
        HTTPDomain(input: "stock.test", origin: "http://stock.example.test:8080")
      ]))
    try reject(other)
    other.http?.group = "group"
    try run(other)
    try run(
      Request(
        action: "save-environment",
        environment: EnvironmentProfile(
          name: "orders-dev",
          mappings: [
            EnvironmentMapping(path: "dev/order", field: "prefix", variable: "ORDER_PREFIX")
          ])))
    let savedToken = "fixed-token-for-local-test"
    try run(
      Request(
        action: "set-local-login", name: "orders", version: try store.get("orders").version,
        localLogin: LocalLogin(password: savedToken)))
    let before = prompts
    let job = Request(
      action: "run-profile", name: "orders-dev",
      refs: [
        "URL": "proxy://orders/base_url", "APP": "proxy://orders/app_id",
        "TOKEN": "proxy://orders/session_token", "OTHER": "proxy://stock/session_token",
      ], argv: ["/usr/bin/python3", "./xx.py"], cwd: "/tmp")
    let reply = try run(job, cli: true)
    guard let env = reply.env, let token = env["TOKEN"], let stock = env["OTHER"] else {
      throw Failure("missing local variables")
    }
    try check(
      prompts == before + 1 && env["ORDER_PREFIX"] == "sample-only"
        && env["URL"] == "http://127.0.0.1:\(port)" && env["APP"] == "orders" && stock != token
        && reply.profileRefs?.count == 1, "profile run did not resolve atomically")
    try check(try probeHTTP(port, app: "orders", token: token) == 41002, "worker unreachable")
    try check(try probeHTTP(port, app: "stock", token: token) == 41001, "cross-app token accepted")
    try check(try probeHTTP(port, app: "orders", token: savedToken) == 41001, "implicit fixed login")
    let start = Request(
      action: "start-local", name: "orders", version: try store.get("orders").version, ttl: 60)
    let login = try run(start)
    try check(login.env == nil && prompts == before + 2, "fixed login exported or not authorized")
    try check(try probeHTTP(port, app: "orders", token: savedToken) == 41002, "fixed token rejected")
    try check(try probeHTTP(port, app: "stock", token: savedToken) == 41001, "cross-app fixed token")
    try check(try probeHTTP(port, app: "orders", token: token) == 41002, "temporary token lost")
    guard let fixedID = workers.snapshot().first(where: { $0.name == "orders" })?.fixedSession else {
      throw Failure("fixed login missing")
    }
    try run(Request(action: "revoke", name: fixedID))
    try check(try probeHTTP(port, app: "orders", token: savedToken) == 41001, "revoked fixed token")
    try check(try probeHTTP(port, app: "orders", token: token) == 41002, "temporary token revoked")
    try run(
      Request(
        action: "save", name: "dev/order", kind: "env",
        version: try store.get("dev/order").version, values: ["prefix": "rotated"]))
    try check(workers.snapshot().map(\.name) == ["stock"], "wrong app revoked on rotation")
    try check(try probeHTTP(port, app: "orders", token: token) == 41001, "stale grant accepted")
    try check(try probeHTTP(port, app: "stock", token: stock) == 41002, "peer worker stopped")
    service.lock()
    try check(workers.snapshot().isEmpty, "worker survived lock")
    print("HTTP OK · signed Pre/Post, Profile, shared listener, rotation and lock")
  }

  private static func probeHTTP(_ port: Int, app: String, token: String) throws -> Int {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Failure("socket") }
    defer { close(fd) }
    var timeout = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = UInt16(port).bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let status = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    guard status == 0 else { throw Failure("listener unavailable") }
    let request =
      "GET / HTTP/1.1\r\nHost: missing.test\r\nX-KMS-App: \(app)\r\n"
      + "X-KMS-Session: \(token)\r\nConnection: close\r\n\r\n"
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
    try handle.write(contentsOf: Data(request.utf8))
    let raw = try handle.readToEnd() ?? Data()
    let parts = String(decoding: raw, as: UTF8.self).components(separatedBy: "\r\n\r\n")
    guard parts.count == 2, parts[0].hasPrefix("HTTP/1.1 200 "),
      let body = try JSONSerialization.jsonObject(with: Data(parts[1].utf8)) as? [String: Any],
      let code = body["code"] as? Int, body["data"] is NSNull
    else { throw Failure("invalid response") }
    return code
  }
}
