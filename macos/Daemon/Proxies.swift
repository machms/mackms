import Foundation
import Security

// The supervisor serializes requests. Any incomplete exchange permanently
// invalidates the channel: a late counter has no ID to correlate it with.
final class WorkerChannel {
  private let input: FileHandle
  private let output: FileHandle
  private(set) var valid = true

  init(input: FileHandle, output: FileHandle) throws {
    self.input = input
    self.output = output
    for handle in [input, output] {
      let fd = handle.fileDescriptor
      let flags = fcntl(fd, F_GETFL)
      guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
        throw Failure(L("无法建立代理控制通道", "Could not open the proxy control channel."))
      }
    }
  }

  private func transfer(
    _ fd: Int32, event: Int32, count: Int, deadline: DispatchTime,
    operation: (Int, Int) -> Int
  ) throws {
    var offset = 0
    var descriptor = pollfd(fd: fd, events: Int16(event), revents: 0)
    while offset < count {
      let now = DispatchTime.now().uptimeNanoseconds
      guard now < deadline.uptimeNanoseconds else {
        throw Failure(L("代理响应超时", "The proxy did not respond in time."))
      }
      let ms = Int32(clamping: (deadline.uptimeNanoseconds - now + 999_999) / 1_000_000)
      let ready = poll(&descriptor, 1, ms)
      if ready < 0 && errno == EINTR { continue }
      guard ready > 0, descriptor.revents & descriptor.events != 0 else {
        throw Failure(
          ready == 0
            ? L("代理响应超时", "The proxy did not respond in time.")
            : L("代理控制通道已断开", "The proxy control channel was disconnected."))
      }
      let size = operation(offset, count - offset)
      if size < 0 && (errno == EINTR || errno == EAGAIN) { continue }
      guard size > 0 else {
        throw Failure(L("代理控制通道已断开", "The proxy control channel was disconnected."))
      }
      offset += size
    }
  }

  func exchange(_ request: Data, timeout: DispatchTimeInterval = .seconds(3)) throws -> UInt32 {
    try transaction(request, timeout: timeout) { value, _ in value }
  }

  func debug(_ command: DebugCommand, timeout: DispatchTimeInterval = .seconds(3)) throws -> DebugSnapshot {
    var request = try JSONEncoder().encode(["action": "debug", "mode": command.rawValue])
    request.append(10)
    return try transaction(request, timeout: timeout) { count, deadline in
      let bad = Failure(L("无法读取代理调试日志。", "Could not read the proxy debug log."))
      guard (1...65536).contains(count) else { throw bad }
      let reader = output.fileDescriptor
      var data = Data(count: Int(count))
      try data.withUnsafeMutableBytes { bytes in
        try transfer(reader, event: POLLIN, count: bytes.count, deadline: deadline) {
          read(reader, bytes.baseAddress! + $0, $1)
        }
      }
      guard let snapshot = try? JSONDecoder().decode(DebugSnapshot.self, from: data),
        [.off, .basic, .detail].contains(snapshot.mode),
        command == .read || command == .clear || snapshot.mode == command,
        (snapshot.mode != .off && command != .clear) || snapshot.lines.isEmpty
      else { throw bad }
      return snapshot
    }
  }

  // A debug frame must complete within the same deadline as its length prefix.
  private func transaction<T>(
    _ request: Data, timeout: DispatchTimeInterval,
    receive: (UInt32, DispatchTime) throws -> T
  ) throws -> T {
    guard valid else {
      throw Failure(L("代理控制通道已失效", "The proxy control channel is no longer valid."))
    }
    valid = false
    let deadline = DispatchTime.now() + timeout
    let writer = input.fileDescriptor
    let reader = output.fileDescriptor
    try request.withUnsafeBytes { bytes in
      guard let base = bytes.baseAddress, !bytes.isEmpty else {
        throw Failure(L("代理请求为空", "The proxy request is empty."))
      }
      try transfer(writer, event: POLLOUT, count: bytes.count, deadline: deadline) {
        write(writer, base + $0, $1)
      }
    }
    var value: UInt32 = 0
    try withUnsafeMutableBytes(of: &value) { bytes in
      try transfer(reader, event: POLLIN, count: bytes.count, deadline: deadline) {
        read(reader, bytes.baseAddress! + $0, $1)
      }
    }
    let result = try receive(UInt32(bigEndian: value), deadline)
    valid = true
    return result
  }
}

// Anonymous pipes only. Neither argv nor the worker's environment contains a
// profile. Only explicit debug requests carry a bounded payload after the counter.
private final class Worker {
  let process = Process()
  private let input = Pipe()
  private let output = Pipe()
  private var channel: WorkerChannel?
  private var closed = false
  private var reaped = false
  private var finalCounters = false
  var isRunning: Bool { !closed && process.isRunning }
  private let exited = DispatchSemaphore(value: 0)
  let id = UUID().uuidString
  let profile: Summary
  let started = Int64(Date().timeIntervalSince1970)
  let source: String
  let dependencies: Set<String>
  let socket: String?
  let relay: String?
  struct Grant {
    // An explicit continuous grant lives only in this running service.
    let expires: Date?
    let caller: AuditCaller?
  }
  var hostRejected = false
  var confirming: UInt32?
  var grants = [String: Grant]()
  var watchers = [String: DispatchSourceProcess]()
  var fixedSession: String?
  private(set) var debugMode: DebugCommand = .off

  init(_ p: Profile, team: String, url: URL, source: String) throws {
    profile = p.summary
    self.source = source
    dependencies = p.http?.dependencies ?? []
    socket = p.socket
    relay = p.relay
    if let capture = p.capture, try capture.verified(for: p.kind) != capture {
      throw Failure(L("录制目录已变更，请重新选择。","Capture directory changed. Select it again."))
    }
    let rule = try verifiedHelper(url, team: team, role: "proxy")
    if p.http?.hasScripts == true || p.interceptor != nil {
      _ = try verifiedHelper(
        url.deletingLastPathComponent().appendingPathComponent("kms-python"),
        team: team, role: "python")
    }
    process.executableURL = url
    process.environment = ["MACKMS_LANGUAGE": AppLanguage.current.rawValue]
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    process.terminationHandler = { [exited] _ in exited.signal() }
    try process.run()
    do {
      // Check the running process too, before sending the upstream profile.
      try verifiedProcess(process, rule: rule)
      channel = try WorkerChannel(
        input: input.fileHandleForWriting, output: output.fileHandleForReading)
      // A saved local login is enabled only by an explicit grant.
      var startup = p
      startup.localLogin = nil
      // Records saved before bucketMode used files. Keep that choice explicit
      // at the worker boundary so upgrading cannot reveal an existing bucket.
      if proxySpecs[p.kind]?.supportsBucketMode == true && p.bucketMode == nil {
        startup.bucketMode = .alias
      }
      do {
        _ = try send(startup)
      } catch where p.interceptor != nil {
        throw Failure(
          L(
            "代理启动失败。请检查端口和拦截脚本。修改脚本后，需在「连接参数」中确认更改。",
            "Could not start the proxy. Check the port and interceptor script. Confirm any script changes in Connection Settings."))
      }
    } catch {
      close()
      throw error
    }
  }

  func send<T: Encodable>(_ message: T) throws -> Int {
    guard isRunning, let channel else {
      throw Failure(L("代理进程已退出", "The proxy process has exited."))
    }
    var data = try JSONEncoder().encode(message)
    data.append(10)
    let value: UInt32
    do {
      value = try channel.exchange(data)
    } catch {
      close()
      throw error
    }
    guard value != UInt32.max else {
      throw Failure(
        L(
          "代理启动或更新失败，请检查端口和配置",
          "Could not start or update the proxy. Check the port and configuration."))
    }
    return Int(value)
  }

  func debug(_ command: DebugCommand) throws -> DebugSnapshot {
    guard isRunning, let channel else {
      throw Failure(L("代理进程已退出", "The proxy process has exited."))
    }
    let snapshot = try channel.debug(command)
    guard snapshot.mode == (command == .read || command == .clear ? debugMode : command) else {
      throw Failure(L("代理调试模式已变化。", "The proxy debug mode changed unexpectedly."))
    }
    debugMode = snapshot.mode
    return snapshot
  }

  // Signal stop with one nonblocking pipe write. Closing stdin is the
  // fallback if the control channel has already failed.
  func disconnect() {
    guard !closed else { return }
    closed = true
    watchers.values.forEach { $0.cancel() }
    watchers.removeAll()
    if channel?.valid == true && process.isRunning {
      let data = Data("{\"action\":\"shutdown\"}\n".utf8)
      finalCounters = data.withUnsafeBytes { bytes in
        write(input.fileHandleForWriting.fileDescriptor, bytes.baseAddress!, bytes.count) == bytes.count
      }
    }
    try? input.fileHandleForWriting.close()
  }

  func close(audit: AuditLedger? = nil) {
    disconnect()
    guard !reaped else { return }
    reaped = true
    defer { try? output.fileHandleForReading.close() }
    let drain = profile.capture == nil ? 0.3 : 3.0
    if process.isRunning && exited.wait(timeout: .now() + drain) == .timedOut {
      process.terminate()
      if exited.wait(timeout: .now() + 1) == .timedOut && process.isRunning {
        kill(process.processIdentifier, SIGKILL)
        _ = exited.wait(timeout: .now() + 1)
      }
    }
    if finalCounters, let audit, !process.isRunning {
      var counters = [UInt32](repeating: 0, count: 2)
      let count = counters.withUnsafeMutableBytes { bytes in
        read(output.fileHandleForReading.fileDescriptor, bytes.baseAddress!, bytes.count)
      }
      if count == 8 {
        let auth = Int(UInt32(bigEndian: counters[0]))
        let hosts = Int(UInt32(bigEndian: counters[1]))
        if auth > 0 { audit.record(.failed, profile, caller: nil, count: auth) }
        if hosts > 0 { audit.record(.hostFailed, profile, caller: nil, count: hosts) }
      }
    }
    if let socket {
      unlink(socket)
      rmdir((socket as NSString).deletingLastPathComponent)
    }
  }
}

private struct GrantMessage: Encodable {
  let action = "grant"
  let id: String
  let secret: String
  let expires: Int64
  var username: String?
  var app: String?
  var socket: String?
  var relay: String?
  var workerPID: pid_t?
}

struct ApprovalRequest {
  let profile: Summary
  let id: UInt32
  let current: () -> Bool
  let answer: (Bool) -> AuditCode
}

final class Proxies {
  let audit: AuditLedger?
  private var requestConfirmation: ((ApprovalRequest) -> Void)?

  func onConfirmation(_ handler: @escaping (ApprovalRequest) -> Void) {
    queue.sync { requestConfirmation = handler }
  }

  private struct Answer: Encodable {
    let action = "answer"
    let approval: UInt32
    let allow: Bool
  }

  private func checkConfirmation(_ w: Worker) {
    guard let requestConfirmation, w.profile.interceptor != nil, w.confirming == nil,
          let value = try? w.send(["action":"approval"]), value > 0 else { return }
    let id = UInt32(value)
    w.confirming = id
    requestConfirmation(ApprovalRequest(profile: w.profile, id: id, current: { [weak self, weak w] in
      guard let self, let w else { return false }
      return self.queue.sync {
        self.workers[w.profile.name] === w && w.confirming == id &&
          (try? w.send(["action": "approval"])) == Int(id)
      }
    }, answer: { [weak self, weak w] allow in
      guard let self, let w else { return .deliveryFailed }
      return self.queue.sync {
        guard self.workers[w.profile.name] === w else { return .deliveryFailed }
        guard w.confirming == id else { return .confirmationExpired }
        w.confirming = nil
        guard let accepted = try? w.send(Answer(approval: id, allow: allow)) else {
          return .deliveryFailed
        }
        guard accepted == 1 else { return .confirmationExpired }
        return allow ? .confirmed : .declined
      }
    }))
  }
  private let team: String
  private let executable: URL
  private var workers = [String: Worker]()
  private var routers = [String: Worker]()
  private let queue = DispatchQueue(label: "kms.proxies")
  private let timer: DispatchSourceTimer

  init(
    team: String, audit: AuditLedger? = nil,
    executable: URL = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent(
      "kms-proxy")
  ) {
    self.audit = audit
    self.team = team
    self.executable = executable
    timer = DispatchSource.makeTimerSource(queue: queue)
    timer.setEventHandler { [weak self] in self?.expire(probeRouters: true) }
    timer.schedule(deadline: .now() + 1, repeating: 1)
    timer.resume()
  }
  deinit { timer.cancel() }

  func validateHTTP(_ config: HTTPConfig) throws {
    _ = try inspectHTTP(
      HTTPPreview(action: "validate", config: config), executable: executable, team: team)
  }

  private func start(_ profile: Profile, source: String) throws -> Worker {
    guard let group = profile.http?.group, !group.isEmpty else {
      return try Worker(profile, team: team, url: executable, source: source)
    }
    if let router = routers[group] {
      guard router.profile.port == profile.port else {
        throw Failure(L("共享组端口冲突", "The port conflicts with the shared group."))
      }
    } else {
      let cfg = Profile(
        name: group, kind: "http", values: [:], port: profile.port, access: "session", router: true)
      routers[group] = try Worker(cfg, team: team, url: executable, source: source)
    }
    var p = profile
    let dir = "/private/tmp/kms-" + UUID().uuidString
    guard mkdir(dir, 0o700) == 0 else {
      throw Failure(L("无法建立共享端口的私有通道", "Could not create a private channel for the shared port."))
    }
    p.socket = dir + "/app.sock"
    p.relay = UUID().uuidString + UUID().uuidString
    do { return try Worker(p, team: team, url: executable, source: source) } catch {
      rmdir(dir)
      throw error
    }
  }

  private func cleanupRouters() {
    for (group, router) in routers
    where !workers.values.contains(where: { $0.profile.group == group }) {
      routers.removeValue(forKey: group)
      router.close()
    }
  }

  // If relay state is uncertain, only this shared group must be torn down.
  private func pollEvents(_ w: Worker) {
    guard audit != nil, w.isRunning else { return }
    if let n = try? w.send(["action":"auth-failures"]), n > 0 {
      audit?.record(.failed, w.profile, caller: nil, count: n)
    }
    if w.profile.kind == "ssh", let n = try? w.send(["action":"host-failures"]), n > 0 {
      w.hostRejected = true
      audit?.record(.hostFailed, w.profile, caller: nil, count: n)
    }
  }

  private func closeWorker(_ w: Worker) {
    w.close(audit: audit)
    for grant in w.grants.values {
      audit?.record(.revoked, w.profile, caller: grant.caller, expires: grant.expires)
    }
  }

  private func removeGroup(_ group: String) {
    let router = routers.removeValue(forKey: group)
    router?.disconnect()
    for w in workers.values where w.profile.group == group { w.disconnect() }
    router?.close(audit: audit)
    for (name, w) in workers where w.profile.group == group {
      workers.removeValue(forKey: name)
      closeWorker(w)
    }
  }

  private func revokeRelay(_ group: String, _ grant: String) -> Bool {
    guard let router = routers[group],
      (try? router.send(["action": "revoke", "id": grant])) != nil
    else {
      removeGroup(group)
      return false
    }
    return true
  }

  private func remove(_ name: String) {
    guard let w = workers.removeValue(forKey: name) else { return }
    w.disconnect()
    if let group = w.profile.group, !group.isEmpty {
      for id in w.grants.keys {
        if !revokeRelay(group, id) { break }
      }
    }
    closeWorker(w)
    cleanupRouters()
  }

  @discardableResult
  func open(
    _ profiles: [Profile], pid: pid_t?, ttl: Int?, restart: Bool = false, fromGUI: Bool = false,
    fixed: Bool = false
  ) throws -> [String:
    [String: String]]
  {
    let caller = AuditCaller.current
    return try queue.sync {
      expire()
      guard ttl.map({ (1...28800).contains($0) }) ?? (pid == nil) else {
        throw Failure(L("请指定有效期限", "Specify a valid duration."))
      }
      if fixed {
        guard fromGUI, pid == nil, !restart,
          profiles.count == 1, let p = profiles.first, p.access == "session",
          let login = p.localLogin, login.issue(for: p.kind) == nil
        else {
          throw Failure(
            L(
              "请在应用中配置本地连接参数并选择有效期", "Configure local credentials in the app and choose a duration."
            ))
        }
        guard workers[p.name]?.fixedSession == nil else {
          throw Failure(L("固定口令已启用", "Fixed credentials are already active."))
        }
      }
      if restart {
        guard pid == nil, profiles.count == 1, let p = profiles.first,
          p.access == "loopback", workers[p.name]?.profile.access == "loopback"
        else {
          throw Failure(L("只能重启正在运行的免密代理", "You can only restart a running passwordless proxy."))
        }
        remove(p.name)
      }
      var local = [String: [String: String]]()
      var started = [(String, String)]()
      let deadline = ttl.map { Date().addingTimeInterval(TimeInterval($0)) }
      do {
        for p in profiles {
          guard let spec = proxySpecs[p.kind], let port = p.port, (1024...65535).contains(port)
          else { throw Failure(L("无效代理配置", "Invalid proxy configuration.")) }
          let mode = pid != nil || fixed ? "session" : "loopback"
          guard p.access == mode, spec.accessModes.contains(mode) else {
            throw Failure(L("访问策略不匹配", "The access policies do not match."))
          }
          var until = deadline
          if spec.supportsBucketMode, let token = p.values["token"], !token.isEmpty {
            guard let expiry = InputField.expiryDate(p.values["expires"] ?? ""), expiry > Date() else {
              throw Failure(L("临时凭据已过期或缺少有效期。", "Temporary credentials expired or have no valid expiry."))
            }
            until = min(until ?? expiry, expiry)
          }
          let worker: Worker
          if let existing = workers[p.name] {
            guard mode == "session", existing.profile.version == p.version,
              existing.profile.access == mode
            else {
              throw Failure(
                L("代理已在运行或访问策略冲突", "The proxy is already running or the access policies conflict."))
            }
            worker = existing
          } else {
            worker = try start(
              p,
              source: pid != nil ? "mkms run" : fromGUI ? "MacKMS.app" : "mkms proxy")
            workers[p.name] = worker
          }
          let grant = UUID().uuidString.replacingOccurrences(of: "-", with: "")
          started.append((p.name, grant))
          worker.grants[grant] = Worker.Grant(expires: until, caller: caller)
          guard mode == "session" else { continue }
          let name = p.name
          if let pid {
            let source = DispatchSource.makeProcessSource(
              identifier: pid, eventMask: .exit, queue: queue)
            source.setEventHandler { [weak self] in self?.drop(name, grant) }
            worker.watchers[grant] = source
            source.resume()
            guard kill(pid, 0) == 0 else {
              throw Failure(L("申请会话的进程已退出", "The process that requested the session has exited."))
            }
          } else {
            worker.fixedSession = grant
          }
          let login = fixed ? p.localLogin : nil
          let secret = login?.password ?? (UUID().uuidString + UUID().uuidString)
          var message = GrantMessage(
            id: grant, secret: secret, expires: until.map { Int64($0.timeIntervalSince1970.rounded(.up)) } ?? 0,
            username: fixed && spec.supportsBucketMode ? "mackms" : login?.username)
          _ = try worker.send(message)
          if let group = p.http?.group, !group.isEmpty {
            guard let router = routers[group] else {
              throw Failure(L("共享监听不可用", "The shared listener is unavailable."))
            }
            message.app = name
            message.socket = worker.socket
            message.relay = worker.relay
            message.workerPID = worker.process.processIdentifier
            _ = try router.send(message)
          }
          if !fixed {
            let shared = p.http?.group.isEmpty == false
            let originalBucket =
              spec.supportsBucketMode && p.bucketMode == .original ? p.values["bucket"] : nil
            local[name] = spec.localValues(
              port: port, grant: grant, secret: secret, app: shared ? name : "",
              bucket: originalBucket)
          }
        }
        for (name,id) in started {
          if let w = workers[name], let grant = w.grants[id] {
            audit?.record(.created, w.profile, caller: caller, expires: grant.expires)
          }
        }
        return local
      } catch {
        for (name, grant) in started { drop(name, grant) }
        cleanupRouters()
        throw error
      }
    }
  }

  private func expire(probeRouters: Bool = false) {
    let now = Date()
    for (name, w) in workers {
      if !w.isRunning {
        remove(name)
        continue
      }
      for (id, grant) in w.grants {
        if let expiry = grant.expires, expiry <= now { drop(name, id) }
      }
    }
    if probeRouters {
      for w in workers.values { pollEvents(w); checkConfirmation(w) }
    }
    for (group, router) in routers {
      if probeRouters { pollEvents(router) }
      if !router.isRunning || (probeRouters && (try? router.send(["action": "status"])) == nil) {
        removeGroup(group)
      }
    }
  }
  private func drop(_ name: String, _ grant: String) {
    guard let w = workers[name], let removed = w.grants.removeValue(forKey: grant) else { return }
    let expired = removed.expires.map { $0 <= Date() } ?? false
    defer {
      audit?.record(expired ? .expired : .revoked, w.profile, caller: removed.caller, expires: removed.expires)
    }
    if w.fixedSession == grant { w.fixedSession = nil }
    w.watchers.removeValue(forKey: grant)?.cancel()
    let stop = w.grants.isEmpty || (try? w.send(["action": "revoke", "id": grant])) == nil
    if stop { w.disconnect() }
    if let group = w.profile.group, !group.isEmpty, !revokeRelay(group, grant) { return }
    if stop { remove(name) }
  }
  func snapshot() -> [RuntimeInfo] {
    queue.sync {
      expire(probeRouters: true)
      var result = [RuntimeInfo]()
      for (name, w) in workers {
        guard let n = try? w.send(["action": "status"]), !w.grants.isEmpty else {
          remove(name)
          continue
        }
        let deadlines = w.grants.values.compactMap(\.expires)
        result.append(
          RuntimeInfo(
            id: w.id, name: name, kind: w.profile.kind, port: w.profile.port!,
            access: w.profile.access!, connections: n, source: w.source, started: w.started,
            expires: deadlines.min().map { Int64($0.timeIntervalSince1970) } ?? 0,
            sessions: w.profile.access == "session" ? w.grants.keys.sorted() : [],
            version: w.profile.version, detail: w.profile.detail, fixedSession: w.fixedSession,
            untilShutdown: deadlines.count < w.grants.count, debugMode: w.debugMode, recording: w.profile.capture != nil,
            dropped: w.profile.capture != nil ? (try? w.send(["action":"capture-drops"])) : nil,
            hostRejected: w.hostRejected
          ))
      }
      return result.filter { workers[$0.name] != nil }.sorted { $0.name < $1.name }
    }
  }
  private func debugWorker(_ id: String) throws -> Worker {
    expire()
    guard let worker = workers.values.first(where: { $0.id == id }) else {
      throw Failure(L("代理未运行或实例已变更", "The proxy is no longer running or the instance has changed."))
    }
    return worker
  }

  func debugProfile(_ id: String) throws -> Summary {
    try queue.sync { try debugWorker(id).profile }
  }

  func debug(_ id: String, command: DebugCommand) throws -> DebugSnapshot {
    try queue.sync {
      let worker = try debugWorker(id)
      guard command != .detail || worker.profile.kind == "trino" else {
        throw Failure(L("仅 Trino 支持详细日志。", "Detailed logs are only available for Trino."))
      }
      do { return try worker.debug(command) } catch {
        // A partial reply must never be mistaken for a status or grant result.
        remove(worker.profile.name)
        throw error
      }
    }
  }

  func setScreenLock(_ locked: Bool) {
    queue.sync {
      for (name, worker) in workers where worker.profile.interceptor != nil {
        let queued = worker.confirming != nil
        worker.confirming = nil
        let action = locked ? "lock-approvals" : "unlock-approvals"
        guard let cancelled = try? worker.send(["action": action]) else {
          remove(name)
          continue
        }
        if cancelled == 1 && !queued { audit?.record(.confirmationExpired, worker.profile, caller: nil) }
      }
      guard locked else { return }
      for (name, worker) in workers where worker.debugMode != .off {
        if (try? worker.debug(.off)) == nil { remove(name) }
      }
    }
  }

  func revoke(_ grant: String) throws {
    try queue.sync {
      guard
        let name = workers.first(where: {
          $0.value.profile.access == "session" && $0.value.grants[grant] != nil
        })?.key
      else {
        throw Failure(L("会话不存在", "The session does not exist."))
      }
      drop(name, grant)
    }
  }
  func stop(_ name: String, byID: Bool) throws {
    try queue.sync {
      if !byID && name == "--all" {
        removeAll()
        return
      }
      guard let key = workers.first(where: { byID ? $0.value.id == name : $0.key == name })?.key
      else {
        throw Failure(
          L("代理未运行或实例已变更", "The proxy is no longer running or the instance has changed."))
      }
      remove(key)
    }
  }
  func close(_ names: [String]) {
    queue.sync {
      let targets = workers.filter { names.contains($0.key) || !$0.value.dependencies.isDisjoint(with: names) }
      targets.values.forEach { $0.disconnect() }
      targets.keys.forEach { remove($0) }
    }
  }
  private func removeAll() {
    workers.values.forEach { $0.disconnect() }
    routers.values.forEach { $0.disconnect() }
    workers.values.forEach(closeWorker)
    workers.removeAll()
    routers.values.forEach { $0.close(audit: audit) }
    routers.removeAll()
  }
  func closeAll() { queue.sync { removeAll() } }
  func isRunning(_ name: String) -> Bool { queue.sync { workers[name] != nil } }
  func hasRunningProxies() -> Bool { queue.sync { !workers.isEmpty } }
  func expireAfterWake() { queue.sync { expire() } }
}
