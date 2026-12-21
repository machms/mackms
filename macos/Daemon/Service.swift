import CryptoKit
import Foundation
import LocalAuthentication
import Network

protocol Storage {
  func get(_ name: String) throws -> Profile
  func list() throws -> [Summary]
  func save(_ p: Profile, replacing original: String?) throws
  func delete(_ name: String) throws
  func environments() throws -> [EnvironmentProfile]
  func saveEnvironment(_ env: EnvironmentProfile, replacing original: String?) throws
  func deleteEnvironment(_ name: String) throws
}
extension Vault: Storage {}

private func authenticate(_ reason: String, context: LAContext) throws {
  let wait = DispatchSemaphore(value: 0)
  var granted = false
  context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
    granted = ok
    wait.signal()
  }
  guard wait.wait(timeout: .now() + 75) == .success, granted else {
    throw Failure(L("未获授权或请求已超时", "Authorization was denied or timed out."))
  }
}

func valid(_ s: String, _ pattern: String) -> Bool {
  !s.isEmpty && s.utf8.count <= 128
    && s.range(of: "^(?:\(pattern))\\z", options: .regularExpression) != nil
}

private let alias = "[A-Za-z0-9_][A-Za-z0-9_-]*(?:/[A-Za-z0-9_-]+)*"
private let field = "[A-Za-z_][A-Za-z0-9_]*"

final class Service {
  let vault: Storage
  let proxies: Proxies
  private let authorize: ((String) throws -> Void)?
  private let makeContext: () -> LAContext
  // Serialize configuration changes, but don't block proxy expiration or
  // immediate lock on a pending authentication dialog.
  let work = DispatchQueue(label: "kms.operations")
  private let statusWork = DispatchQueue(label: "kms.status")

  func queue(for action: String) -> DispatchQueue {
    action == "status" ? statusWork : work
  }
  private let state = NSLock()
  private var generation = 0
  private var locked = false
  private var activeAuth: LAContext?

  init(
    vault: Storage, proxies: Proxies, authorize: ((String) throws -> Void)? = nil,
    makeContext: @escaping () -> LAContext = { LAContext() }
  ) {
    self.vault = vault
    self.proxies = proxies
    self.makeContext = makeContext
    self.authorize = authorize
    proxies.onConfirmation { [weak self] request in
      self?.enqueueApproval(request)
    }
  }

  func enqueueApproval(_ request: ApprovalRequest) {
    work.async { [weak self] in
      guard let self else { _ = request.answer(false); return }
      let profile = request.profile
      let (epoch, active) = self.state.withLock { (self.generation, !self.locked) }
      let category: String
      switch request.id >> 24 {
      case 1: category = "SQL"
      case 2: category = "SSH exec"
      case 3: category = "SQL PREPARE"
      case 4: category = "SQL EXECUTE"
      case 5: category = L("SQL 写入", "SQL write")
      default: _ = request.answer(false); return
      }
      let reason = L("拦截脚本要求确认 \(profile.name) 的单次 \(category) 请求。仅批准自己刚发起的操作。",
                     "The interceptor requests approval for one \(category) operation on \(profile.name). Only approve your own request.")
      var result: AuditCode?
      if active, request.current() {
        _ = try? self.approved(epoch, reason) {
          result = request.answer(true)
          return Reply()
        }
      }
      let code = result ?? request.answer(false)
      self.proxies.audit?.record(code, profile, caller: nil)
    }
  }

  func lock() {
    lockManagement(stopProxies: true)
  }

  func lockForScreen() {
    lockManagement(stopProxies: false)
  }

  private func lockManagement(stopProxies: Bool) {
    state.lock()
    defer { state.unlock() }
    generation += 1
    locked = true
    activeAuth?.invalidate()
    activeAuth = nil
    if stopProxies { proxies.closeAll() } else { proxies.setScreenLock(true) }
  }

  // All authorized actions recheck the lock generation before committing.
  private func approved<T>(_ epoch: Int, _ reason: String, _ action: () throws -> T) throws
    -> T
  {
    if let authorize {
      try authorize(reason)
    } else {
      let context = makeContext()
      state.lock()
      guard generation == epoch else {
        state.unlock()
        throw Failure(L("授权期间服务已锁定", "The service was locked during authorization."))
      }
      activeAuth = context
      state.unlock()
      defer {
        state.lock()
        if activeAuth === context { activeAuth = nil }
        state.unlock()
        context.invalidate()
      }
      try authenticate(reason, context: context)
    }
    state.lock()
    defer { state.unlock() }
    guard epoch == generation else {
      throw Failure(L("授权期间服务已锁定", "The service was locked during authorization."))
    }
    return try action()
  }

  // Bind the language on the dispatch queue that handles this request.
  // Concurrent stop/lock requests can come from a different client.
  func response(to q: Request, cli: Bool, pid: pid_t) -> Reply {
    let language = AppLanguage(rawValue: q.language ?? "") ?? AppLanguage.system
    return AppLanguage.$current.withValue(language) {
      let caller = proxies.audit == nil || q.action == "status" ? nil : AuditCaller.process(pid)
      return AuditCaller.$current.withValue(caller) {
        do { return try handle(q, cli: cli, pid: pid) } catch {
          return Reply(
            error: (error as? Failure)?.message
              ?? L("本机服务操作失败", "The local service could not complete the request."))
        }
      }
    }
  }

  func handle(_ q: Request, cli: Bool, pid: pid_t) throws -> Reply {
    guard q.capture == nil || (!cli && q.action == "update-connection") else {
      throw Failure(L("请在连接参数中配置录制。","Configure recording in Connection Settings."))
    }
    guard q.debugMode == nil || q.action == "debug" else {
      throw Failure(L("请单独设置调试日志。", "Manage debug logs separately."))
    }
    if q.interceptor != nil || q.interceptorSHA256 != nil {
      guard !cli, q.action == "update-connection", let script = q.interceptor,
        script.isEmpty ? q.interceptorSHA256 == nil :
          valid(script, #"[A-Za-z0-9_-]{1,64}\.py"#) && valid(q.interceptorSHA256 ?? "", "[a-f0-9]{64}")
      else {
        throw Failure(L("请在连接参数中选择有效的拦截脚本。", "Select a valid interceptor in Connection Settings."))
      }
    }
    guard q.untilShutdown == nil || ["start", "restart", "start-local"].contains(q.action) else {
      throw Failure(L("仅启动代理时可选择持续运行。", "Continuous access is only available when starting a proxy."))
    }
    guard q.newName == nil || q.action == "rename-proxy" else {
      throw Failure(L("请单独重命名代理。", "Rename the proxy separately."))
    }
    guard q.localLogin == nil || q.action == "set-local-login" || q.action == "update-connection" else {
      throw Failure(L("请单独设置本地登录凭据", "Set local credentials separately."))
    }
    if q.bucketMode != nil && q.action != "update-connection" {
      guard q.action == "save", let kind = q.kind, proxySpecs[kind]?.supportsBucketMode == true
      else { throw invalidBucketMode }
    }
    // A dedicated action makes older services reject a deletion instead of silently merging values.
    if q.action == "save-secret-fields" {
      guard !cli, q.kind == "env", q.version != nil, q.removedFields?.isEmpty == false else {
        throw Failure(
          L(
            "请在应用中编辑已有密钥并选择要删除的字段",
            "Edit an existing secret in the app and select the fields to delete."))
      }
    } else if q.removedFields != nil {
      throw Failure(L("此操作不支持删除字段", "This action cannot delete fields."))
    }
    if q.action == "lock" {
      lock()
      return Reply(locked: true)
    }
    state.lock()
    let epoch = generation
    let isLocked = locked
    state.unlock()
    if q.action == "unlock" {
      return try approved(epoch, L("解锁本机 MacKMS", "Unlock MacKMS on this Mac")) {
        if locked { proxies.setScreenLock(false) }
        locked = false
        return Reply(locked: false)
      }
    }
    if q.action == "status" {
      if isLocked { return Reply(locked: true, hasRunningProxies: proxies.hasRunningProxies()) }
      let result = Reply(
        profiles: try vault.list(), running: proxies.snapshot(), locked: false,
        environments: cli ? nil : try vault.environments(), serviceBuild: MacKMSVersion.serviceBuild)
      state.lock()
      defer { state.unlock() }
      return epoch == generation ? result : Reply(locked: true)
    }
    guard !isLocked else { throw Failure(L("MacKMS 已锁定，请先解锁", "Unlock MacKMS to continue.")) }
    switch q.action {
    case "ssh":
      guard cli, let name = q.name, valid(name, alias), let item = try vault.list().first(where: { $0.name == name }),
        item.kind == "ssh", item.access == "session" else {
        throw Failure(L("请选择口令认证的 SSH 代理。","Select a session SSH proxy."))
      }
      var authorized = false
      defer { if !authorized { proxies.audit?.record(.sshDenied, item) } }
      return try approved(epoch,L("连接 SSH 代理 \(name)，授权随客户端退出或 8 小时后失效。",
                                  "Connect to SSH proxy \(name) until the client exits or 8 hours pass.")) {
        authorized = true
        let profile = try vault.get(name)
        guard profile.kind == "ssh", profile.version == item.version, let seed = profile.sshHostKey
        else { throw Failure(L("SSH 配置已变更。","SSH profile changed.")) }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let local = try proxies.open([profile],pid:pid,ttl:28800)
        return Reply(env:local[name],sshPublicKey:key.publicKey.rawRepresentation)
      }
    case "audit", "clear-audit":
      guard !cli, let ledger = proxies.audit else {
        throw Failure(L("请在应用中查看审计记录。","View audit records in the app."))
      }
      if q.action == "clear-audit" {
        let validate = { [self] in
          try state.withLock {
            guard generation == epoch, !locked else {
              throw Failure(L("服务已锁定","Service locked."))
            }
          }
        }
        let wait = try approved(epoch,L("清空本机授权审计记录","Clear the local authorization history")) {
          ledger.enqueueClear(validate: validate)
        }
        try wait()
        try validate()
        return Reply(audit: [])
      }
      let rows = try ledger.read()
      state.lock()
      defer { state.unlock() }
      guard epoch == generation else { throw Failure(L("服务已锁定","Service locked.")) }
      return Reply(audit: rows)
    case "debug":
      guard !cli, let id = q.name, let mode = q.debugMode else {
        throw Failure(L("请在应用中查看调试日志。", "View debug logs in the app."))
      }
      if mode == .detail {
        let target = try proxies.debugProfile(id)
        guard target.kind == "trino" else {
          throw Failure(L("仅 Trino 支持详细日志。", "Detailed logs are only available for Trino."))
        }
        return try approved(
          epoch, L("在 \(target.name) 的调试日志中显示 SQL 和结果片段，可能包含敏感数据。",
                   "Show SQL and result snippets in debug logs for \(target.name). They may contain sensitive data.")
        ) {
          Reply(debug: try proxies.debug(id, command: mode))
        }
      }
      state.lock()
      defer { state.unlock() }
      guard generation == epoch else { throw Failure(L("服务已锁定", "The service is locked.")) }
      return Reply(debug: try proxies.debug(id, command: mode))
    case "rename-proxy":
      guard let name = q.name, valid(name, alias), let version = q.version,
        let newName = q.newName, q.kind == nil, q.values == nil, q.port == nil, q.access == nil,
        q.refs == nil, q.argv == nil, q.cwd == nil, q.names == nil, q.ttl == nil,
        q.environment == nil, q.http == nil, q.rebind == nil
      else {
        throw Failure(L("无效的代理重命名请求。", "Invalid proxy rename request."))
      }
      let entries = try vault.list()
      let stale = Failure(
        L("配置已更新，请刷新后重试", "The configuration has changed. Refresh and try again."))
      guard let current = entries.first(where: { $0.name == name }), current.version == version
      else { throw stale }
      guard proxySpecs[current.kind] != nil else {
        throw Failure(L("只能重命名代理配置。", "Only proxy configurations can be renamed."))
      }
      guard valid(newName, alias), current.kind != "http" || EnvironmentProfile.validName(newName)
      else { throw Failure(L("别名无效", "Invalid alias.")) }
      guard newName != name else {
        throw Failure(L("请输入不同的新别名。", "Enter a different alias."))
      }
      guard !entries.contains(where: { $0.name == newName }) else {
        throw Failure(L("别名已被使用", "This alias is already in use."))
      }
      guard !proxies.isRunning(name) else {
        throw Failure(L("请先停止代理再重命名。", "Stop the proxy before renaming it."))
      }
      return try approved(
        epoch, L("将代理「\(name)」重命名为「\(newName)」。", "Rename proxy “\(name)” to “\(newName)”.")
      ) {
        var entry = try vault.get(name)
        guard entry.version == version, entry.kind == current.kind else { throw stale }
        entry.name = newName
        entry.version = UUID().uuidString
        try vault.save(entry, replacing: name)
        proxies.audit?.record(.modified, entry.summary)
        return Reply()
      }
    case "update-connection", "set-local-login", "remove-local-login", "start-local":
      guard !cli else {
        throw Failure(L("请在应用中管理本地连接参数。", "Manage connection settings in the app."))
      }
      return try connectionAction(q, epoch: epoch)
    case "http-config":
      guard !cli, let name = q.name, valid(name, alias) else {
        throw Failure(L("无效的配置请求", "Invalid configuration request."))
      }
      let entry = try vault.get(name)
      guard entry.kind == "http", let config = entry.http, entry.version == q.version else {
        throw Failure(
          L("HTTP 配置已更新，请刷新后重试", "The HTTP configuration has changed. Refresh and try again."))
      }
      state.lock()
      defer { state.unlock() }
      guard epoch == generation else { throw Failure(L("服务已锁定", "The service is locked.")) }
      return Reply(http: config)
    case "save-environment", "remove-environment":
      guard !cli else { throw Failure(L("请在密钥页面管理环境配置", "Manage profiles in Secrets.")) }
      let all = try vault.environments()
      let old = all.first { $0.name == q.name }
      guard old?.version == q.version, (q.name == nil) == (old == nil) else {
        throw Failure(L("环境配置已更新，请刷新后重试", "The profile has changed. Refresh and try again."))
      }
      if q.action == "remove-environment" {
        guard let old else { throw Failure(L("环境配置不存在", "The profile does not exist.")) }
        return try approved(
          epoch,
          L("删除环境配置 \(old.name)，保留密钥条目", "Delete profile \(old.name) and keep its secret entries.")
        ) {
          try vault.deleteEnvironment(old.name)
          return Reply()
        }
      }
      guard var env = q.environment else { throw Failure(L("缺少环境配置", "A profile is required.")) }
      guard !all.contains(where: { $0.name == env.name && $0.name != q.name }) else {
        throw Failure(L("配置名已存在", "This profile name is already in use."))
      }
      // A new profile can be named before its first secret exists. Running
      // still requires mappings, as does replacing an already populated set.
      _ = try env.references(entries: vault.list(), allowEmpty: old?.mappings.isEmpty ?? true)
      env.version = UUID().uuidString
      return try approved(
        epoch,
        L(
          "保存环境配置 \(env.name) 的 \(env.mappings.count) 条映射",
          "Save profile \(env.name) with \(env.mappings.count) \(env.mappings.count == 1 ? "mapping" : "mappings")."
        )
      ) {
        try vault.saveEnvironment(env, replacing: old?.name)
        return Reply()
      }
    case "save", "save-secret-fields", "remove":
      guard let name = q.name, valid(name, alias) else {
        throw Failure(L("别名无效", "Invalid alias."))
      }
      if q.version == nil && q.action == "save",
        try vault.list().contains(where: { $0.name == name })
      {
        throw Failure(L("别名已被使用", "This alias is already in use."))
      }
      let old = q.version != nil ? try vault.get(name) : nil
      guard q.version == old?.version else {
        throw Failure(L("配置已更新，请刷新后重试", "The configuration has changed. Refresh and try again."))
      }
      if q.action == "remove" {
        guard old != nil else { throw Failure(L("需要指定配置版本", "Specify the configuration version.")) }
        return try approved(
          epoch, L("删除 \(name)，并中断关联连接", "Delete \(name) and close its active connections.")
        ) {
          try vault.delete(name)
          proxies.close([name])
          if let old { proxies.audit?.record(.deleted, old.summary) }
          return Reply()
        }
      }
      var entry: Profile
      if q.kind == "http" {
        guard !cli, let config = q.http, q.access == "session",
          EnvironmentProfile.validName(name), let port = q.port, (1024...65535).contains(port),
          old == nil || old?.kind == "http",
          (q.values ?? [:]).isEmpty
        else { throw Failure(L("请在应用中设置 HTTP 代理", "Configure HTTP proxies in the app.")) }
        if config.requiresRebind(from: old?.http) && q.rebind != true {
          throw Failure(
            L(
              "输出 Host 或辅助接口已更改，请重新确认变量绑定",
              "The output host or a helper endpoint has changed. Confirm the variable bindings again."
            ))
        }
        let list = try vault.list()
        for host in config.hosts {
          for v in host.variables {
            guard
              list.contains(where: {
                $0.kind == "env" && $0.name == v.path && $0.fields.contains(v.field)
              })
            else {
              throw Failure(
                L(
                  "域名变量需要已存在的可注入字段",
                  "Domain variables must reference existing fields available for injection."))
            }
          }
        }
        entry = Profile(
          name: name, kind: "http", values: [:], port: port, access: "session", http: config)
      } else {
        entry = try self.entry(q, name, old)
      }
      entry.capture = old?.capture
      if entry.kind == "ssh" {
        entry.sshHostKey = old?.sshHostKey ?? Curve25519.Signing.PrivateKey().rawRepresentation
      }
      if entry.access == "session", let login = old?.localLogin {
        entry.localLogin = login
        try checkLocalLogin(entry)
      }
      if let config = entry.http { try proxies.validateHTTP(config) }
      try checkPort(entry)
      var reason: String
      if let removed = q.removedFields {
        let names = removed.joined(separator: L("、", ", "))
        let detail = names.utf8.count <= 128 ? L("（\(names)）", " (\(names))") : ""
        reason = L(
          "保存密钥 \(name) 并删除 \(removed.count) 个字段\(detail)。已有授权将撤销。",
          "Save secret \(name) and delete \(removed.count) \(removed.count == 1 ? "field" : "fields")\(detail). Existing grants will be revoked."
        )
      } else if entry.access == "loopback" && old?.localLogin != nil {
        reason = L(
          "将代理 \(name) 切换为免密并清除本地登录凭据。已有授权将撤销。",
          "Switch \(name) to passwordless access and clear its local credentials. Existing grants will be revoked."
        )
      } else {
        let purpose: String
        switch entry.access {
        case "session": purpose = L("口令认证", "password authentication")
        case "loopback": purpose = L("免密", "passwordless access")
        default: purpose = L("环境变量注入", "environment variable injection")
        }
        let kind = proxySpecs[entry.kind]?.name ?? L("密钥", "Secret")
        reason = L(
          "保存 \(name)（\(kind)），用于\(purpose)。已有授权将撤销。",
          "Save \(name) (\(kind)) for \(purpose). Existing grants will be revoked.")
      }
      if entry.plaintextUpstream {
        reason += L(
          "上游将使用明文连接，凭据和数据可能泄露。",
          " The upstream connection will be unencrypted. Credentials and data could be exposed.")
      }
      if entry.bucketMode == .original {
        reason += L("本地客户端将使用真实桶名。", " Local clients will use the actual bucket name.")
      } else if entry.bucketMode == .alias {
        reason += L(
          "本地客户端将使用实验性桶别名 files。", " Local clients will use the experimental bucket alias files.")
      }
      return try save(entry, replacing: old?.name, epoch: epoch, reason: reason)
    case "start", "restart":
      guard let names = q.names, !names.isEmpty, Set(names).count == names.count,
        names.allSatisfy({ valid($0, alias) }), q.access == "loopback"
      else { throw Failure(L("请指定代理和有效期限", "Specify a proxy and a valid duration.")) }
      let duration = try durationNotice(q)
      let restart = q.action == "restart"
      let metadata = try vault.list()
      guard
        names.allSatisfy({ name in
          metadata.contains { $0.name == name && $0.access == "loopback" }
        })
      else {
        throw Failure(L("仅允许显式配置为免密的代理", "Select only proxies configured for passwordless access."))
      }
      let targets = Set(names)
      let notice = bucketNotice(metadata) { targets.contains($0) }
      let action = restart ? L("重启", "Restart") : L("开启", "Start")
      let list = names.joined(separator: ", ")
      let reason = L(
        "\(action)免密代理 \(list)，\(duration)。锁屏期间其他本机程序也能使用这些权限。\(notice)",
        "\(action) \(list) without a password \(duration). Other apps on this Mac can use this access even while the screen is locked.\(notice)"
      )
      return try approved(epoch, reason) {
        let profiles = try names.map { try vault.get($0) }
        guard profiles.allSatisfy({ $0.access == "loopback" }) else {
          throw Failure(
            L("仅允许显式配置为免密的代理", "Select only proxies configured for passwordless access."))
        }
        try proxies.open(profiles, pid: nil, ttl: q.ttl, restart: restart, fromGUI: !cli)
        return Reply()
      }
    case "stop-all":
      guard !cli else { throw Failure(L("请使用 mkms proxy stop --all", "Use mkms proxy stop --all")) }
      proxies.closeAll()
      return Reply()
    case "stop", "revoke":
      guard let name = q.name, !name.isEmpty else {
        throw Failure(L("需要提供实例或会话", "Specify a proxy instance or session."))
      }
      if q.action == "revoke" {
        try proxies.revoke(name)
      } else {
        try proxies.stop(name, byID: !cli)
      }
      return Reply()
    case "run", "run-profile":
      guard cli, let argv = q.argv, let path = argv.first, path.hasPrefix("/"),
        let cwd = q.cwd, cwd.hasPrefix("/")
      else { throw Failure(L("无效的执行请求", "Invalid run request.")) }
      var refs = q.refs ?? [:]
      let metadata = try vault.list()
      var extra: [String: String]?
      var label = ""
      if q.action == "run-profile" {
        guard let name = q.name, EnvironmentProfile.validName(name),
          let env = try vault.environments().first(where: { $0.name == name })
        else { throw Failure(L("环境配置不存在", "The profile does not exist.")) }
        let profile = try env.references(entries: metadata)
        try refs.merge(profile) { _, _ in
          throw Failure(
            L(
              "环境变量重复声明，请检查环境配置和其他引用",
              "An environment variable is defined twice. Check the profile and other references."))
        }
        extra = profile
        label = L("环境配置 \(name)\n", "Profile \(name)\n")
      }
      guard !refs.isEmpty else { throw Failure(L("无效的执行请求", "Invalid run request.")) }
      var parsed = [String: Reference]()
      for (key, uri) in refs {
        let ref = try Reference(key, uri)
        guard let summary = metadata.first(where: { $0.name == ref.name }),
          ref.permits(summary)
        else {
          throw Failure(
            L("引用不存在或禁止导出该字段", "The reference does not exist or the field cannot be exported."))
        }
        parsed[key] = ref
      }
      let mappings = refs.keys.sorted().map { "\($0)=\(refs[$0]!)" }.joined(separator: "\n")
      var reason =
        L(
          "\(label)执行 \(argv.debugDescription)\n工作目录 \(cwd.debugDescription)\n授权变量\n\(mappings)",
          "\(label)Run \(argv.debugDescription)\nWorking directory \(cwd.debugDescription)\nAuthorized variables\n\(mappings)"
        )
      let buckets = Set(refs.values.filter { $0.hasPrefix("proxy://") && $0.hasSuffix("/bucket") })
      if !buckets.isEmpty {
        reason += bucketNotice(metadata) { buckets.contains("proxy://\($0)/bucket") }
      }
      guard reason.utf8.count < 4096 else {
        throw Failure(
          L(
            "授权请求过长，请减少参数和引用",
            "The authorization request is too long. Use fewer arguments or references."))
      }
      let secrets = Set(parsed.values.filter { !$0.proxy }.map(\.name))
      var allowed = false
      defer {
        for item in metadata where secrets.contains(item.name) {
          proxies.audit?.record(allowed ? .approved : .denied, item)
        }
      }
      return try approved(epoch, reason) {
        var result = try resolve(parsed, pid: pid)
        allowed = true
        result.profileRefs = extra
        return result
      }
    default: throw Failure(L("不支持的操作", "Unsupported action."))
    }
  }

  // Inspect only public metadata before authorization. Never include the bucket itself in a prompt.
  private func bucketNotice(_ metadata: [Summary], _ selected: (String) -> Bool) -> String {
    let names = metadata.filter { $0.bucketMode == .original && selected($0.name) }.map(\.name)
    guard !names.isEmpty else { return "" }
    let list = names.joined(separator: L("、", ", "))
    return L(
      "\n\(list) 将向本地客户端提供真实桶名。",
      "\nLocal clients using \(list) will receive the actual bucket name.")
  }

  private func save(
    _ entry: Profile, replacing original: String?, epoch: Int, reason: String,
    captureChanged: Bool = false, validate: () throws -> Void = {}
  ) throws -> Reply {
    try approved(epoch, reason) {
      try validate()
      try vault.save(entry, replacing: original)
      proxies.close([entry.name])
      proxies.audit?.record(.modified, entry.summary)
      if captureChanged { proxies.audit?.record(.capture, entry.summary) }
      return Reply()
    }
  }

  // A missing or zero TTL alone must never grant continuous access.
  private func durationNotice(_ q: Request) throws -> String {
    if q.untilShutdown == true, q.ttl == nil {
      return L("持续运行至注销或关机", "until logout or shutdown")
    }
    guard q.untilShutdown != true, let ttl = q.ttl, (1...28800).contains(ttl) else {
      throw Failure(L("请指定有效期限", "Specify a valid duration."))
    }
    return L("有效期 \(ttl) 秒", "for \(ttl) \(ttl == 1 ? "second" : "seconds")")
  }

  private func connectionAction(_ q: Request, epoch: Int) throws -> Reply {
    guard let name = q.name, valid(name, alias), let version = q.version,
      q.kind == nil, q.values == nil, q.http == nil,
      q.action == "update-connection" || (q.port == nil && q.access == nil),
      q.environment == nil, q.rebind == nil, q.refs == nil, q.argv == nil, q.cwd == nil,
      q.names == nil, q.action == "start-local" || q.ttl == nil
    else { throw Failure(L("无效的本地连接请求", "Invalid connection settings request.")) }
    var entry = try vault.get(name)
    guard entry.version == version else {
      throw Failure(L("配置已更新，请刷新后重试", "The configuration has changed. Refresh and try again."))
    }
    if q.action == "update-connection" {
      return try updateConnection(q, saved: entry, epoch: epoch)
    }
    guard entry.access == "session", proxySpecs[entry.kind]?.accessModes.contains("session") == true
    else {
      throw Failure(L("仅支持会话口令代理", "Only proxies with password authentication are supported."))
    }
    if q.action == "start-local" {
      let duration = try durationNotice(q)
      try checkLocalLogin(entry)
      let notice =
        entry.bucketMode == .original
        ? L("本地客户端将使用真实桶名。", " Local clients will use the actual bucket name.") : ""
      let reason = L(
        "使用本地登录凭据启动代理 \(name)，\(duration)。锁屏后继续运行。\(notice)",
        "Start proxy \(name) with local credentials \(duration), even while the screen is locked.\(notice)"
      )
      return try approved(epoch, reason) {
        let worker = try workerProfile(entry, fixed: true)
        try proxies.open([worker], pid: nil, ttl: q.ttl, fromGUI: true, fixed: true)
        return Reply()
      }
    }
    if q.action == "set-local-login" {
      entry.localLogin = q.localLogin
      try checkLocalLogin(entry)
    } else {
      guard entry.localLogin != nil else {
        throw Failure(L("尚未设置本地登录凭据", "No local credentials are configured."))
      }
      entry.localLogin = nil
    }
    entry.version = UUID().uuidString
    let action = entry.localLogin == nil ? L("清除", "Clear") : L("设置", "Set")
    let reason = L(
      "\(action)代理 \(name) 的本地登录凭据。已有授权将撤销。",
      "\(action) local credentials for proxy \(name). Existing grants will be revoked.")
    return try save(entry, replacing: name, epoch: epoch, reason: reason)
  }

  private var invalidBucketMode: Failure {
    Failure(
      L(
        "仅 S3 和阿里云 OSS 代理可设置桶名模式",
        "Bucket naming is available only for S3 and Alibaba Cloud OSS proxies."))
  }

  // Edit a copy of the saved proxy. No upstream fields are accepted or sent back to the GUI.
  private func updateConnection(_ q: Request, saved: Profile, epoch: Int) throws -> Reply {
    guard let spec = proxySpecs[saved.kind] else {
      throw Failure(L("仅代理可设置本地连接参数。", "Only proxies have local connection settings."))
    }
    var entry = saved
    var changes = [String]()
    if let port = q.port, port != saved.port {
      guard (1024...65535).contains(port) else {
        throw Failure(L("本地端口应为 1024 到 65535。", "Enter a local port from 1024 to 65535."))
      }
      if let oldPort = saved.port, var http = saved.http, http.group.isEmpty,
        let index = http.hosts.firstIndex(where: { $0.input == "127.0.0.1:\(oldPort)" })
      {
        guard !http.hosts.contains(where: { matchesLoopbackHost($0.input, port: port) }) else {
          throw Failure(
            L("新端口对应的输入 Host 已存在。", "The input host for the new port already exists."))
        }
        http.hosts[index].input = "127.0.0.1:\(port)"
        entry.http = http
      }
      entry.port = port
      changes.append(L("端口 \(port)", "port \(port)"))
    }
    if let access = q.access, access != saved.access {
      guard spec.accessModes.contains(access) else {
        throw Failure(L("此代理不支持所选访问策略。", "This proxy does not support the selected access policy."))
      }
      entry.access = access
      changes.append(
        access == "loopback" ? L("切换为免密", "switch to passwordless access")
          : L("切换为口令认证", "require password authentication"))
    }
    if let mode = q.bucketMode {
      guard spec.supportsBucketMode else { throw invalidBucketMode }
      if mode != (saved.bucketMode ?? .alias) {
        entry.bucketMode = mode
        changes.append(
          mode == .original ? L("使用真实桶名", "use the original bucket name")
            : L("使用实验性桶别名 files", "use the experimental files alias"))
      }
    }
    if let script = q.interceptor {
      guard ["mysql","trino","ssh"].contains(saved.kind) else {
        throw Failure(L("此协议不支持拦截脚本。", "This protocol does not support interceptors."))
      }
      entry.interceptor = script.isEmpty ? nil : script
      entry.interceptorSHA256 = q.interceptorSHA256
      if entry.interceptor != saved.interceptor || entry.interceptorSHA256 != saved.interceptorSHA256 {
        changes.append(
          script.isEmpty ? L("关闭拦截", "disable interception")
            : L("使用拦截脚本 \(script)", "use interceptor \(script)"))
      }
    }
    if let capture = q.capture {
      entry.capture = capture.root.isEmpty ? nil : try capture.verified(for: saved.kind)
      if let settings = entry.capture {
        let scope = [settings.responses ? L("响应","responses") : "", settings.objects ? L("对象内容","objects") : "",
                     settings.input ? L("含终端输入和盲打密码","including terminal input and hidden passwords") : ""]
          .filter { !$0.isEmpty }.joined(separator: ", ")
        changes.append(L("录制业务数据至 \(settings.root) \(settings.mode) \(scope)",
                         "record payloads to \(settings.root) \(settings.mode) \(scope)"))
      } else { changes.append(L("关闭录制", "disable recording")) }
    }
    if entry.access == "loopback" {
      guard q.localLogin == nil else {
        throw Failure(L("免密代理不能设置本地凭据。", "Passwordless proxies cannot use local credentials."))
      }
      if saved.localLogin != nil {
        entry.localLogin = nil
        changes.append(L("清除本地登录凭据", "clear local credentials"))
      }
    } else if var login = q.localLogin {
      let suppliedSecret = !login.password.isEmpty
      if login.password.isEmpty, let prior = saved.localLogin { login.password = prior.password }
      if let issue = login.issue(for: entry.kind) { throw Failure(issue) }
      entry.localLogin = login
      if suppliedSecret || login.username != saved.localLogin?.username {
        changes.append(L("更新本地登录凭据", "update local credentials"))
      }
    }
    let unchanged = Failure(L("连接参数没有变化。", "No connection settings changed."))
    guard !changes.isEmpty else { throw unchanged }
    if entry.port != saved.port { try checkPort(entry) }
    entry.version = UUID().uuidString
    let detail = changes.joined(separator: L("、", ", "))
    let reason = L(
      "更新代理 \(entry.name) 的连接参数（\(detail)）。已有授权将撤销。",
      "Update connection settings for \(entry.name) (\(detail)). Existing grants will be revoked.")
    return try save(entry, replacing: saved.name, epoch: epoch, reason: reason, captureChanged: entry.capture != saved.capture) {
      // Only compare submitted secrets to stored credentials after local authentication.
      guard let login = q.localLogin, !login.password.isEmpty else { return }
      try checkLocalLogin(entry)
      if entry.capture == saved.capture, entry.port == saved.port, entry.access == saved.access, entry.bucketMode == saved.bucketMode,
        entry.interceptor == saved.interceptor, entry.interceptorSHA256 == saved.interceptorSHA256,
        let prior = saved.localLogin, prior.username == login.username,
        prior.password.utf8.elementsEqual(login.password.utf8)
      {
        throw unchanged
      }
    }
  }

  // The HTTP router normalizes zero-padded ports and IPv4-mapped IPv6 literals.
  private func matchesLoopbackHost(_ input: String, port: Int) -> Bool {
    guard let colon = input.lastIndex(of: ":"),
      Int(input[input.index(after: colon)...]) == port else { return false }
    let host = String(input[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    if host == "127.0.0.1" { return true }
    guard let address = IPv6Address(host), address.isIPv4Mapped else { return false }
    return address.asIPv4 == .loopback
  }

  private func checkLocalLogin(_ entry: Profile) throws {
    guard let login = entry.localLogin else {
      throw Failure(L("请先设置本地登录凭据", "Set local credentials first."))
    }
    if let issue = login.issue(for: entry.kind) { throw Failure(issue) }
    guard let group = entry.http?.group, !group.isEmpty else { return }
    for other in try vault.list()
    where other.kind == "http" && other.name != entry.name && other.group == group {
      if try vault.get(other.name).localLogin?.password == login.password {
        throw Failure(
          L(
            "同一共享组的 HTTP 代理不能使用相同的本地令牌，请检查「\(other.name)」。",
            "HTTP proxies in a shared group must use different local tokens. Check \(other.name)."))
      }
    }
  }

  private func checkPort(_ entry: Profile) throws {
    guard let port = entry.port else { return }
    let group = entry.http?.group ?? ""
    for other in try vault.list() where other.name != entry.name && other.port != nil {
      let shared = !group.isEmpty && group == other.group
      if shared != (port == other.port) {
        throw Failure(
          shared
            ? L("同一共享组须使用同一端口", "All proxies in a shared group must use the same port.")
            : L("本地端口已被其他配置使用", "Another configuration uses this local port."))
      }
    }
    let live = proxies.snapshot()
    if live.contains(where: {
      $0.port == port && ($0.name == entry.name || (!group.isEmpty && $0.kind == "http"))
    }) {
      return
    }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Failure(L("无法检查本地端口", "Could not check the local port.")) }
    defer { close(fd) }
    // Match net.Listen's Darwin TCP listener even while old connections are in TIME_WAIT.
    var reuse: Int32 = 1
    guard
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout.size(ofValue: reuse)))
        == 0
    else { throw Failure(L("无法检查本地端口", "Could not check the local port.")) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    addr.sin_port = UInt16(port).bigEndian
    let status = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    guard status == 0 else {
      throw Failure(L("本地端口不可用，请更换端口", "The local port is unavailable. Choose another port."))
    }
  }

  private func checkReferences(_ name: String, removing keys: Set<String>) throws {
    for env in try vault.environments() {
      if let row = env.mappings.first(where: { $0.path == name && keys.contains($0.field) }) {
        throw Failure(
          L(
            "环境配置「\(env.name)」正在引用字段「\(row.field)」，请先修改映射。",
            "Profile \(env.name) uses the field \(row.field). Update its mapping first."))
      }
    }
    for proxy in try vault.list() where proxy.kind == "http" {
      guard let config = try vault.get(proxy.name).http else {
        throw Failure(
          L(
            "无法核对 HTTP 代理「\(proxy.name)」的变量引用",
            "Could not verify variable references for HTTP proxy \(proxy.name)."))
      }
      for host in config.hosts {
        if let v = host.variables.first(where: { $0.path == name && keys.contains($0.field) }) {
          throw Failure(
            L(
              "HTTP 代理「\(proxy.name)」的 \(host.input) 正在引用字段「\(v.field)」，请先修改变量绑定。",
              "Domain \(host.input) in HTTP proxy \(proxy.name) uses the field \(v.field). Update its variable binding first."
            ))
        }
      }
    }
  }

  private func entry(_ request: Request, _ name: String, _ old: Profile?) throws -> Profile {
    var q = request
    if q.bucketMode != nil, let old {
      // A mode-only edit never needs a copy of the upstream credentials.
      q.values = q.values ?? [:]
      q.port = q.port ?? old.port
      q.access = q.access ?? old.access
    }
    guard let kind = q.kind, old == nil || old?.kind == kind, let fields = q.values,
      fields.allSatisfy({
        valid($0.key, field) && !$0.value.utf8.contains(0) && $0.value.utf8.count <= (kind == "ssh" && ["jump_hosts","private_key","certificate"].contains($0.key) ? 65536 : 4096)
      })
    else { throw Failure(L("配置类型或字段无效", "Invalid configuration type or fields.")) }
    var values = (old?.values ?? [:]).merging(fields) { _, new in new }
    if kind == "env" {
      if let removed = q.removedFields {
        for key in removed {
          guard valid(key, field), fields[key] == nil, values.removeValue(forKey: key) != nil else {
            throw Failure(
              L(
                "删除的字段必须存在、不能重复，也不能同时替换",
                "Select each existing field only once. You cannot delete and replace the same field."
              ))
          }
        }
        guard !values.isEmpty else {
          throw Failure(L("密钥至少要保留一个字段", "Keep at least one field in the secret."))
        }
        try checkReferences(name, removing: Set(removed))
      }
      guard !values.isEmpty, !values.values.contains("") else {
        throw Failure(L("密钥字段不能为空", "Secret fields cannot be empty."))
      }
      return Profile(name: name, kind: kind, values: values)
    }
    guard let spec = proxySpecs[kind] else {
      throw Failure(
        L(
          "后台服务不支持此代理类型。请更新 MacKMS 并重启后台服务。",
          "The background service does not support this proxy type. Update MacKMS and restart the service."))
    }
    guard let port = q.port, (1024...65535).contains(port) else {
      throw Failure(L("本地端口应为 1024 到 65535。", "Enter a local port from 1024 to 65535."))
    }
    guard let access = q.access, spec.accessModes.contains(access) else {
      throw Failure(
        L("此代理不支持所选访问策略。", "This proxy does not support the selected access policy."))
    }
    if spec.supportsBucketMode, fields["token"] == "" { values["expires"] = nil }
    if old != nil {
      func dropStale(_ keys: [String]) {
        for key in keys where (fields[key] ?? "").isEmpty { values[key] = nil }
      }
      if spec.supportsUpstreamTransport, values["upstream_transport"] == "plaintext" {
        dropStale(["tls_server_name", "tls_cert_sha256"])
      }
      if kind == "kafka", values["mechanism"] == "NONE" {
        dropStale(["username", "password"])
      }
      if kind == "trino", values["auth"] == "NONE" {
        dropStale(["password"])
      }
      if kind == "ssh" {
        let suppliedKey = !(fields["private_key"] ?? "").isEmpty
        let suppliedPass = !(fields["password"] ?? "").isEmpty
        if suppliedKey && !suppliedPass {
          dropStale(["password"])
        } else if suppliedPass && !suppliedKey {
          dropStale(["private_key", "passphrase", "certificate"])
        }
      }
    }
    try spec.validate(values, previous: old, changes: fields)
    var bucketMode: BucketMode?
    if spec.supportsBucketMode {
      // A legacy record without a mode has always exposed only the alias.
      let fallback: BucketMode = old == nil ? .original : (old?.bucketMode ?? .alias)
      bucketMode = q.bucketMode ?? fallback
    }
    return Profile(
      name: name, kind: kind, values: values.filter { !$0.value.isEmpty }, port: port,
      access: access, bucketMode: bucketMode, interceptor: old?.interceptor,
      interceptorSHA256: old?.interceptorSHA256)
  }

  private func workerProfile(_ entry: Profile, fixed: Bool = false) throws -> Profile {
    var worker = entry
    // A CLI launch only receives a fresh, process-bound grant.
    if !fixed { worker.localLogin = nil }
    guard let config = entry.http else { return worker }
    var values = [String: String]()
    for variable in config.hosts.flatMap(\.variables) {
      let source = try vault.get(variable.path)
      guard source.kind == "env", let value = source.values[variable.field] else {
        throw Failure(L("HTTP 变量引用已失效", "An HTTP variable reference is no longer valid."))
      }
      values["kms://\(source.name)/\(variable.field)"] = value
    }
    worker.bindings = values
    return worker
  }

  private struct Reference {
    let name: String
    let item: String
    let proxy: Bool

    init(_ key: String, _ uri: String) throws {
      guard valid(key, field), let scheme = uri.range(of: "://"),
        let slash = uri[scheme.upperBound...].lastIndex(of: "/")
      else { throw Failure(L("变量引用格式错误", "Invalid variable reference format.")) }
      name = String(uri[scheme.upperBound..<slash])
      item = String(uri[uri.index(after: slash)...])
      guard valid(name, alias), valid(item, field) else {
        throw Failure(L("条目或字段无效", "Invalid entry or field."))
      }
      switch uri[..<scheme.lowerBound] {
      case "kms": proxy = false
      case "proxy": proxy = true
      default: throw Failure(L("不支持的引用类型", "Unsupported reference type."))
      }
    }

    func permits(_ p: Summary) -> Bool {
      guard p.name == name else { return false }
      if !proxy { return p.kind == "env" && p.fields.contains(item) }
      return p.kind != "env" && p.access == "session"
        && proxySpecs[p.kind]?.localFields.contains(item) == true
    }
  }

  private func resolve(_ refs: [String: Reference], pid: pid_t) throws -> Reply {
    var env = [String: String]()
    var pending = [String: (Profile, String)]()
    var records = [String: Profile]()
    for (key, ref) in refs {
      let p = try records[ref.name] ?? vault.get(ref.name)
      records[ref.name] = p
      guard ref.permits(p.summary) else {
        throw Failure(
          L("引用不存在或禁止导出该字段", "The reference does not exist or the field cannot be exported."))
      }
      if ref.proxy {
        pending[key] = (p, ref.item)
      } else {
        env[key] = p.values[ref.item]
      }
    }
    if !pending.isEmpty {
      let all = try records.values.filter { $0.kind != "env" }.map { try workerProfile($0) }
      let local = try proxies.open(all, pid: pid, ttl: 28800)
      for (key, (p, item)) in pending { env[key] = local[p.name]?[item] }
    }
    return Reply(env: env)
  }
}
