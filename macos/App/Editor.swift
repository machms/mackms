import SwiftUI

struct EditItem: Identifiable {
  let id = UUID()
  let original: Summary?
  let kind: String
  var defaultPrefix = ""

  func aliasIssue(_ name: String, profiles: [Summary]) -> String? {
    if name.isEmpty { return L("请输入别名。", "Enter an alias.") }
    if kind == "http" && !EnvironmentProfile.validName(name) {
      return L(
        "HTTP 应用别名可用字母、数字、下划线和连字符，最多 128 个字符。",
        "Use up to 128 letters, digits, underscores or hyphens for the HTTP app alias.")
    }
    if name.utf8.count > 128 || name.range(
      of: #"^[A-Za-z0-9_][A-Za-z0-9_-]*(?:/[A-Za-z0-9_-]+)*\z"#, options: .regularExpression
    ) == nil {
      return L(
        "别名可用字母、数字、下划线、连字符和分层路径，最多 128 个字符。",
        "Use up to 128 letters, digits, underscores or hyphens. Separate path segments with /.")
    }
    if name != original?.name && profiles.contains(where: { $0.name == name }) {
      return L("别名已存在。", "This alias is already in use.")
    }
    return nil
  }
}

struct ConfigurationSheet: View {
  let item: EditItem
  var backToChooser: (() -> Void)?
  var saved: ((String, String) -> Void)?
  @State private var selected: String?
  @Environment(\.dismiss) private var dismiss
  @EnvironmentObject private var model: Manager

  var body: some View {
    let kind = selected ?? item.kind
    if kind.isEmpty {
      VStack(alignment: .leading, spacing: 10) {
        Text(L("新增代理", "New Proxy")).font(.title2.bold())
        ForEach(protocolList) { spec in
          Button {
            if spec.id == "http" {
              dismiss()
              HTTPWindow.open(nil, model: model, back: backToChooser, saved: saved)
            } else {
              selected = spec.id
            }
          } label: {
            HStack(spacing: 14) {
              Image(systemName: spec.icon).font(.title2).foregroundStyle(.tint).frame(width: 34)
              VStack(alignment: .leading, spacing: 4) {
                Text(spec.name).font(.headline)
                Text(spec.categoryLabel)
                  .foregroundStyle(.secondary).font(.callout)
              }
              Spacer()
              Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }.padding(10).background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
          }.buttonStyle(.plain)
        }
        HStack {
          Spacer()
          Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        }
      }.padding(20).frame(width: 490)
    } else {
      Editor(
        EditItem(original: item.original, kind: kind, defaultPrefix: item.defaultPrefix),
        back: item.kind.isEmpty ? { selected = nil } : nil, saved: saved
      ).id(kind)
    }
  }
}

extension ProtocolSpec {
  var categoryLabel: String {
    switch id {
    case "redis":
      return L("主机、端口、ACL 用户名、密码和数据库编号", "Host, port, ACL username, password, and database number")
    case "ssh": return L("终端、远程命令、文件传输和跳板机", "Shell, commands, file transfer and jump hosts")
    case "mysql": return L("主机、端口、用户名、密码和默认数据库", "Host, port, username, password, and default database")
    case "trino": return L("Coordinator、密码或 JWT、Catalog 和 Schema", "Coordinator, password or JWT, catalog, and schema")
    case "s3", "aliyun-oss":
      return L("Endpoint、区域、桶、访问密钥和临时凭据", "Endpoint, region, bucket, access keys, and temporary credentials")
    case "kafka": return L("Broker 列表、认证方式、用户名和密码", "Brokers, authentication, username, and password")
    default: return L("域名 · Path 改写 · 变量 · 脚本", "Domains · Path rewriting · Variables · Scripts")
    }
  }
}

// The editor only receives existing field names. Untouched values stay in kmsd.
struct SecretDraft {
  let original: Summary?
  private(set) var fields: [String]
  private(set) var removed = Set<String>()
  private(set) var values = [String: String]()

  init(_ original: Summary?) {
    self.original = original
    fields = original?.fields ?? []
  }

  mutating func add(_ key: String) {
    guard !fields.contains(key) else { return }
    fields.append(key)
    values[key] = ""
  }

  mutating func set(_ key: String, to value: String) {
    // A focused SecureField can commit once more when its row disappears.
    guard fields.contains(key), !removed.contains(key) else { return }
    values[key] = value
  }

  mutating func remove(_ key: String) {
    if original?.fields.contains(key) == true {
      removed.insert(key)
    } else {
      fields.removeAll { $0 == key }
      values[key] = nil
    }
  }

  mutating func undoRemoval(_ key: String) { removed.remove(key) }

  var complete: Bool {
    fields.count > removed.count && (!removed.isEmpty || !values.isEmpty)
      && values.allSatisfy { removed.contains($0.key) || !$0.value.isEmpty }
  }

  func request(name: String) -> Request {
    // Older services must reject deletions instead of silently ignoring them.
    Request(
      action: removed.isEmpty ? "save" : "save-secret-fields", name: name, kind: "env",
      version: original?.version, values: values.filter { !removed.contains($0.key) },
      removedFields: removed.isEmpty ? nil : removed.sorted())
  }
}

struct ProxyDraft {
  let item: EditItem
  var port: String
  var access: String
  var bucketMode: BucketMode
  var temporary: Bool
  var entries = [String: String]()
  var cleared = Set<String>()
  var touchedTransport = false

  init(_ item: EditItem) {
    self.item = item
    let old = item.original
    port = (old?.port ?? proxySpecs[item.kind]?.defaultPort).map(String.init) ?? ""
    access = old?.access ?? defaultAccess
    bucketMode = old.map { $0.bucketMode ?? .alias } ?? .original
    temporary = old?.fields.contains("token") == true && item.kind != "env"
    if old == nil && item.kind == "ssh" { entries = ["shell":"enabled", "exec":"enabled", "sftp":"enabled"] }
    if old == nil && item.kind == "trino" { entries["auth"] = "PASSWORD" }
  }

  func portIssue(_ profiles: [Summary]) -> String? {
    guard let number = Int(port), (1024...65535).contains(number) else {
      return L("本地端口应为 1024 到 65535。", "Enter a local port from 1024 to 65535.")
    }
    if profiles.contains(where: { $0.port == number && $0.name != item.original?.name }) {
      return L("本地端口已被其他配置使用。", "Another proxy already uses this local port.")
    }
    return nil
  }

  var supportsUpstreamTransport: Bool { proxySpecs[item.kind]?.supportsUpstreamTransport == true }

  func retained(_ key: String) -> Bool {
    entries[key] == nil && !cleared.contains(key) && item.original?.fields.contains(key) == true
  }

  var plaintextUpstream: Bool {
    get {
      if let mode = entries["upstream_transport"] { return mode == "plaintext" }
      return item.original?.plaintextUpstream == true
    }
    set {
      touchedTransport = true
      if let old = item.original, old.plaintextUpstream == newValue {
        entries["upstream_transport"] = nil
      } else {
        entries["upstream_transport"] = newValue ? "plaintext" : "tls"
      }
    }
  }

  var legacyLocalTLS: Bool {
    item.original?.localTLS == nil && item.original?.fields.contains("local_tls") == true
  }

  var originalLocalTLS: String {
    if legacyLocalTLS { return "keep" }
    return item.original?.localTLS == true ? "enabled" : ""
  }

  var currentLocalTLS: String {
    get {
      if let value = entries["local_tls"] { return value == "enabled" ? "enabled" : "" }
      return originalLocalTLS
    }
    set {
      if item.original != nil && newValue == originalLocalTLS {
        entries.removeValue(forKey: "local_tls")
      } else {
        entries["local_tls"] = newValue == "enabled" ? "enabled" : ""
      }
    }
  }

  var originalUpstreamAuth: String {
    guard let old = item.original else { return "" }
    if let auth = old.upstreamAuth { return auth }
    return old.fields.contains("password") ? "" : "NONE"
  }

  var currentMechanism: String {
    get { entries["mechanism"] ?? originalUpstreamAuth }
    set {
      if item.original != nil && newValue == originalUpstreamAuth {
        entries.removeValue(forKey: "mechanism")
      } else {
        entries["mechanism"] = newValue
      }
    }
  }

  var currentTrinoAuth: String {
    get { entries["auth"] ?? originalUpstreamAuth }
    set {
      if item.original != nil && newValue == originalUpstreamAuth {
        entries.removeValue(forKey: "auth")
      } else {
        entries["auth"] = newValue
      }
    }
  }

  var kafkaNoAuth: Bool { item.kind == "kafka" && currentMechanism == "NONE" }
  var trinoNoAuth: Bool { item.kind == "trino" && currentTrinoAuth == "NONE" }

  func hiddenTLSField(_ key: String) -> Bool {
    plaintextUpstream && (key == "tls_server_name" || key == "tls_cert_sha256")
  }

  func hiddenField(_ key: String) -> Bool {
    hiddenTLSField(key)
      || (kafkaNoAuth && (key == "username" || key == "password"))
      || (trinoNoAuth && key == "password")
  }

  mutating func setInput(_ key: String, to value: String) {
    cleared.remove(key)
    if value.isEmpty {
      entries.removeValue(forKey: key)
    } else {
      entries[key] = value
    }
    if item.original == nil && item.kind == "s3" && key == "endpoint" && !touchedTransport
      && value.hasPrefix("http://")
    {
      entries["upstream_transport"] = "plaintext"
    }
  }

  mutating func clear(_ key: String) {
    entries.removeValue(forKey: key)
    if item.original?.fields.contains(key) == true {
      cleared.insert(key)
    }
  }

  mutating func undoClear(_ key: String) {
    cleared.remove(key)
  }

  func preset(for field: InputField) -> String {
    if item.original == nil && item.kind == "trino" && field.key == "port" && plaintextUpstream {
      return "8080"
    }
    return field.preset
  }

  func required(_ field: InputField) -> Bool {
    if item.kind == "kafka" && !kafkaNoAuth && (field.key == "username" || field.key == "password") {
      return true
    }
    if item.kind == "trino" && !trinoNoAuth && field.key == "password" {
      return true
    }
    return field.required
      || (temporary && ["token", "expires"].contains(field.key))
      || (!field.requiredWith.isEmpty
        && (retained(field.requiredWith) || !(entries[field.requiredWith] ?? "").isEmpty))
  }

  func request(name: String, profiles: [Summary]) throws -> Request {
    if let issue = item.aliasIssue(name, profiles: profiles) ?? portIssue(profiles) {
      throw Failure(issue)
    }
    guard let spec = proxySpecs[item.kind], !spec.fields.isEmpty else {
      throw Failure(L("请选择代理类型。", "Select a proxy type."))
    }
    guard spec.accessModes.contains(access) else {
      throw Failure(L("此代理不支持所选访问策略。", "This proxy does not support the selected access policy."))
    }
    if let old = item.original, entries.isEmpty, cleared.isEmpty, old.access == access,
      old.port == Int(port),
      !spec.supportsBucketMode || (old.bucketMode ?? .alias) == bucketMode
    {
      throw Failure(L("配置没有变化。", "No changes to save."))
    }
    var changed = [String: String]()
    for field in spec.fields {
      if hiddenField(field.key) {
        if item.original == nil || item.original?.fields.contains(field.key) == true
          || entries[field.key] != nil
        {
          changed[field.key] = ""
        }
        continue
      }
      if field.key == "upstream_transport" {
        if let mode = entries[field.key] {
          changed[field.key] = mode
        }
        continue
      }
      if cleared.contains(field.key) {
        changed[field.key] = ""
        continue
      }
      if retained(field.key) { continue }
      if item.original != nil && entries[field.key] == nil {
        if required(field) {
          throw Failure(L("请填写「\(field.label)」。", "Enter a value for “\(field.label)”."))
        }
        continue
      }
      var typed = entries[field.key] ?? ""
      if field.key == "tls_server_name" || field.key == "tls_cert_sha256" {
        typed = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        if typed.isEmpty && item.original != nil {
          continue
        }
      }
      let value = item.original == nil && typed.isEmpty ? preset(for: field) : typed
      if value.isEmpty {
        if required(field) {
          throw Failure(L("请填写「\(field.label)」。", "Enter a value for “\(field.label)”."))
        }
      } else {
        try field.validate(value)
      }
      changed[field.key] = value
    }
    if let old = item.original, changed.isEmpty, old.access == access, old.port == Int(port),
      !spec.supportsBucketMode || (old.bucketMode ?? .alias) == bucketMode
    {
      throw Failure(L("配置没有变化。", "No changes to save."))
    }
    return Request(
      action: "save", name: name, kind: item.kind, version: item.original?.version, values: changed,
      port: Int(port), access: access, bucketMode: spec.supportsBucketMode ? bucketMode : nil)
  }
}

struct Editor: View {
  let back: (() -> Void)?
  let item: EditItem
  let saved: ((String, String) -> Void)?
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var name: String
  @State private var proxy: ProxyDraft
  @State private var secret: SecretDraft
  @State private var newSecret: NewSecretDraft
  @State private var addingField = false
  @State private var pendingField: String?
  @FocusState private var focusedField: String?
  @State private var problem: String?
  @State private var saving = false

  init(_ item: EditItem, back: (() -> Void)? = nil, saved: ((String, String) -> Void)? = nil) {
    self.back = back
    self.item = item
    self.saved = saved
    let old = item.original
    _name = State(initialValue: old?.name ?? "")
    _proxy = State(initialValue: ProxyDraft(item))
    _secret = State(initialValue: SecretDraft(item.kind == "env" ? old : nil))
    _newSecret = State(initialValue: NewSecretDraft(prefix: item.defaultPrefix))
  }
  private var kind: String { item.kind }
  private var spec: ProtocolSpec? { proxySpecs[kind] }
  private var objectStorage: Bool { spec?.supportsBucketMode == true }
  private var title: String {
    if let spec {
      return item.original == nil
        ? L("新增 \(spec.name) 代理", "New \(spec.name) Proxy")
        : L("编辑 \(spec.name) 代理", "Edit \(spec.name) Proxy")
    }
    return item.original == nil ? L("新增密钥", "New Secret") : L("编辑密钥", "Edit Secret")
  }
  private var fieldsTitle: String {
    if kind == "env" { return L("可注入字段", "Fields for Injection") }
    return objectStorage ? L("上游信息", "Upstream") : L("上游信息 · 仅代理", "Upstream · Proxy Only")
  }
  private var isNewSecret: Bool { kind == "env" && item.original == nil }
  private var aliasIssue: String? {
    item.aliasIssue(isNewSecret ? newSecret.path : name, profiles: model.profiles)
  }

  private func secretRow(_ key: String) -> some View {
    LabeledContent(key) {
      if secret.removed.contains(key) {
        Text(L("待删除", "Pending deletion")).foregroundStyle(.red)
        Button(L("撤销", "Undo")) {
          secret.undoRemoval(key)
          problem = nil
        }
      } else {
        if secret.values[key] == nil {
          Text(L("已配置", "Configured")).foregroundStyle(.secondary)
          Button(L("替换", "Replace")) {
            secret.set(key, to: "")
            focusedField = key
          }
        } else {
          SecureField(
            key, text: Binding(get: { secret.values[key] ?? "" }, set: { secret.set(key, to: $0) }),
            prompt: Text(L("必填", "Required"))
          ).labelsHidden().focused($focusedField, equals: key)
        }
        Button(L("删除", "Delete"), role: .destructive) {
          secret.remove(key)
          problem = nil
        }.help(L("删除字段 \(key)", "Delete field \(key)"))
      }
    }.accessibilityElement(children: .contain)
  }

  @ViewBuilder private func input(_ field: InputField) -> some View {
    let key = field.key
    let label = field.label
    let configured = item.original?.fields.contains(key) == true
    let binding = Binding(get: { proxy.entries[key] ?? "" }, set: { proxy.setInput(key, to: $0) })
    if key == "upstream_transport" {
      Picker(L("上游传输", "Upstream Transport"), selection: $proxy.plaintextUpstream) {
        Text(L("TLS（校验证书）", "TLS (verified)")).tag(false)
        Text(L("明文", "Plaintext")).tag(true)
      }.pickerStyle(.segmented)
      if proxy.plaintextUpstream {
        Text(L(
          "上游连接不加密，凭据和数据可能泄露。仅在可信网络或加密隧道内使用。保存时将清除上游证书域名和指纹。",
          "Credentials and data may be exposed. Use only on a trusted network or encrypted tunnel. Saving clears the upstream TLS name and fingerprint."
        )).foregroundStyle(.orange)
      } else {
        Text(L(
          "默认校验上游主机名。通过 IP 或隧道连接时可填写证书域名。自签证书可填写经核对的服务器证书指纹。",
          "The host is verified by default. For an IP or tunnel, enter the certificate name. For a self-signed certificate, pin its verified fingerprint."
        )).foregroundStyle(.secondary)
      }
    } else if key == "local_tls" {
      Picker(label, selection: $proxy.currentLocalTLS) {
        if proxy.legacyLocalTLS {
          Text(L("已配置，保持不变", "Configured — keep")).tag("keep")
        }
        Text(L("仅明文（默认）", "Plaintext only (default)")).tag("")
        Text(L("允许 TLS 和明文", "Allow TLS and plaintext")).tag("enabled")
      }
    } else if kind == "kafka" && key == "mechanism" {
      Picker(label, selection: $proxy.currentMechanism) {
        if item.original == nil || proxy.originalUpstreamAuth.isEmpty {
          Text(
            configured
              ? L("已配置，保持不变", "Configured — keep")
              : L("请选择", "Select")
          ).tag("")
        }
        ForEach(field.options, id: \.self) { Text($0).tag($0) }
      }
      if proxy.kafkaNoAuth,
        let oldFields = item.original?.fields,
        oldFields.contains("username") || oldFields.contains("password")
      {
        Text(
          L(
            "保存时将清除已保存的用户名和密码。",
            "Saving clears the saved username and password."
          )
        ).foregroundStyle(.orange)
      }
    } else if kind == "trino" && key == "auth" {
      Picker(label, selection: $proxy.currentTrinoAuth) {
        if item.original == nil || proxy.originalUpstreamAuth.isEmpty {
          Text(
            configured
              ? L("已配置，保持不变", "Configured — keep")
              : L("请选择", "Select")
          ).tag("")
        }
        ForEach(field.options, id: \.self) { Text($0).tag($0) }
      }
      if proxy.trinoNoAuth, item.original?.fields.contains("password") == true {
        Text(
          L(
            "保存时将清除已保存的密码或 JWT。",
            "Saving clears the saved password or JWT."
          )
        ).foregroundStyle(.orange)
      }
    } else if proxy.cleared.contains(key) {
      LabeledContent(label) {
        Text(L("待清空", "Will be cleared")).foregroundStyle(.orange)
        Button(L("撤销", "Undo")) {
          proxy.undoClear(key)
          problem = nil
        }
      }
    } else if field.type == .select && !field.sensitive {
      if configured && !proxy.required(field) {
        LabeledContent(label) {
          Picker(label, selection: binding) {
            Text(L("已配置，保持不变", "Configured — keep")).tag("")
            ForEach(field.options, id: \.self) { Text($0).tag($0) }
          }.labelsHidden()
          Button(L("清空", "Clear")) {
            proxy.clear(key)
            problem = nil
          }.controlSize(.small)
        }
      } else {
        Picker(label, selection: binding) {
          Text(
            configured
              ? L("已配置，保持不变", "Configured — keep")
              : (proxy.required(field) ? L("请选择", "Select") : L("可选", "Optional"))
          ).tag("")
          ForEach(field.options, id: \.self) { Text($0).tag($0) }
        }
      }
    } else {
      let preset = proxy.preset(for: field)
      let prompt =
        configured && proxy.entries[key] == nil
        ? L("已配置，留空保留", "Configured — leave blank to keep")
        : (item.original == nil && !preset.isEmpty
          ? L("留空使用 \(preset)", "Leave blank for \(preset)")
          : (kind == "redis" && key == "username"
            ? L("留空使用默认用户", "Leave blank for the default user")
            : (proxy.required(field) ? L("必填", "Required") : L("可选", "Optional"))))
      if configured && !proxy.required(field) {
        LabeledContent(label) {
          if field.sensitive {
            SecureField(label, text: binding, prompt: Text(prompt)).labelsHidden()
          } else {
            TextField(label, text: binding, prompt: Text(prompt)).labelsHidden()
          }
          Button(L("清空", "Clear")) {
            proxy.clear(key)
            problem = nil
          }.controlSize(.small)
        }
      } else if field.sensitive {
        SecureField(label, text: binding, prompt: Text(prompt))
      } else {
        TextField(label, text: binding, prompt: Text(prompt))
      }
    }
  }
  private func finishAddingField() {
    guard let key = pendingField else { return }
    pendingField = nil
    secret.add(key)
    focusedField = key
    problem = nil
  }
  private func clearValues() {
    proxy.entries.removeAll()
    proxy.cleared.removeAll()
    proxy.touchedTransport = false
    secret = SecretDraft(nil)
    newSecret = NewSecretDraft()
  }
  private func save() {
    guard !saving else { return }
    let q: Request
    do {
      if isNewSecret {
        q = try newSecret.request(profiles: model.profiles)
      } else {
        q = kind == "env" ? secret.request(name: name) : try proxy.request(name: name, profiles: model.profiles)
      }
    } catch {
      problem = (error as? Failure)?.message ?? L("请检查代理配置。", "Check the proxy configuration.")
      return
    }
    problem = nil
    saving = true
    Task {
      defer { saving = false }
      if await model.perform(q) {
        clearValues()
        if item.original == nil, let alias = q.name { saved?(kind, alias) }
        dismiss()
      } else {
        problem = model.failure ?? L("服务正在更新，请重试", "The service is busy. Try again.")
        model.failure = nil
      }
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack {
        Text(title).font(.title2.bold())
        Spacer()
        if let back {
          Button(L("更换协议", "Change Protocol")) {
            proxy.entries.removeAll()
            proxy.cleared.removeAll()
            proxy.touchedTransport = false
            back()
          }.disabled(saving)
        }
      }
      Form {
        Section(L("基本信息", "General")) {
          if isNewSecret {
            NewSecretPath(draft: $newSecret)
          } else {
            TextField(
              L("别名", "Alias"), text: $name, prompt: Text(kind == "env" ? "dev/billing" : "dev-" + kind)
            ).disabled(item.original != nil)
          }
          if !(isNewSecret ? newSecret.name : name).isEmpty, let aliasIssue {
            Text(aliasIssue).foregroundStyle(.red)
          }
          if kind != "env" {
            TextField(L("本地端口", "Local Port"), text: $proxy.port)
            if let issue = proxy.portIssue(model.profiles) {
              Text(issue).foregroundStyle(.red)
            }
            if let localTLS = spec?.fields.first(where: { $0.key == "local_tls" }) {
              input(localTLS)
            }
            if let spec, spec.accessModes.count > 1 {
              Picker(L("访问策略", "Access Policy"), selection: $proxy.access) {
                ForEach(spec.accessModes, id: \.self) { mode in
                  Text(mode == "session" ? L("口令认证", "Password") : L("免密", "Passwordless")).tag(mode)
                }
              }.pickerStyle(.segmented)
            }
            if proxy.access == "loopback" {
              Text(
                L(
                  "启动后，能访问该端口的所有本机程序均可借用上游权限。",
                  "Any local app that can reach this port can use the upstream account.")
              ).foregroundStyle(.orange)
              if item.original?.localUsername != nil {
                Text(
                  L(
                    "改为免密会清除固定的本地凭据。", "Switching to passwordless access clears your saved local credentials."
                  )
                ).foregroundStyle(.orange)
              }
            } else if kind != "trino" {
              Text(
                L(
                  "在代理列表的「连接参数」中设置固定口令，也可使用 mkms run。",
                  "Set a local password in Connection Settings or use mkms run.")
              ).foregroundStyle(.secondary)
            }
            if objectStorage {
              Picker(L("客户端桶名", "Client Bucket"), selection: $proxy.bucketMode) {
                Text(L("使用原桶名", "Original name")).tag(BucketMode.original)
                Text(L("别名 files（实验性）", "files alias (experimental)")).tag(BucketMode.alias)
              }.pickerStyle(.segmented)
              Text(proxy.bucketMode == .original
                  ? L(
                    "客户端可见真实桶名，列表响应原样返回。",
                    "Clients see the original bucket name. List responses pass through unchanged.")
                  : L(
                    "客户端使用 files。代理会替换列表中的桶名，可能影响兼容性。",
                    "Clients use files. Replacing the bucket name in list responses may affect compatibility."
                  )
              )
                .foregroundStyle(.secondary)
            }
            if item.original != nil {
              Text(
                L(
                  "只需修改变更项，未改动的配置和凭据将自动保留。保存会断开现有连接。",
                  "Only enter fields you want to change. Unmodified settings and credentials are kept. Saving disconnects clients."
                )
              ).foregroundStyle(.secondary)
            }
            if let hint = spec?.hint, !hint.isEmpty, kind != "trino" || item.original == nil {
              Text(hint).foregroundStyle(.secondary)
            }
          }
        }
        Section(fieldsTitle) {
          if isNewSecret {
            NewSecretFields(draft: $newSecret)
          } else if kind == "env" {
            ForEach(secret.fields, id: \.self) { key in secretRow(key) }
            Button { addingField = true } label: {
              Label(L("添加字段", "Add Field"), systemImage: "plus")
            }
          } else {
            if let transport = spec?.fields.first(where: { $0.key == "upstream_transport" }) {
              input(transport)
            }
            ForEach(spec?.fields ?? [], id: \.key) { field in
              if field.key == "token" {
                Toggle(L("临时凭据", "Temporary Credentials"), isOn: $proxy.temporary).onChange(of: proxy.temporary) { on in
                  for key in ["token", "expires"] {
                    proxy.cleared.remove(key)
                    proxy.entries[key] = on ? nil : ""
                  }
                }
              }
              if field.key != "local_tls" && field.key != "upstream_transport" && !proxy.hiddenField(field.key)
                && (proxy.temporary || !["expires", "token"].contains(field.key)) {
                input(field)
              }
            }
          }
        }
      }.formStyle(.grouped).disabled(saving)
      if let problem { Text(problem).foregroundStyle(.red) }
      HStack {
        if secret.removed.isEmpty {
          Text(L("由 kmsd 保存至本机 Keychain", "Stored by kmsd in the local Keychain")).foregroundStyle(.secondary)
        } else if secret.removed.count == secret.fields.count {
          Text(L("请至少保留一个字段，或添加新字段。", "Keep at least one field or add a new one.")).foregroundStyle(.red)
        } else {
          let count = secret.removed.count
          Text(
            L(
              "保存后将删除 \(count) 个字段",
              count == 1 ? "Saving deletes 1 field." : "Saving deletes \(count) fields.")
          )
            .foregroundStyle(.red)
        }
        Spacer()
        Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(saving)
        Button(L("保存", "Save")) { save() }.buttonStyle(.borderedProminent).disabled(
          saving || (kind == "env" && (aliasIssue != nil || model.busy ||
            (isNewSecret ? !newSecret.complete : !secret.complete))))
      }
    }.padding(20).frame(width: 520, height: kind == "trino" ? 640 : 590)
      .sheet(isPresented: $addingField, onDismiss: finishAddingField) {
        AddFieldSheet(existing: secret.fields) { pendingField = $0 }
      }
      .onAppear {
        if item.original == nil, let spec {
          var candidate = spec.defaultPort
          while model.profiles.contains(where: { $0.port == candidate }) && candidate < 65535 {
            candidate += 1
          }
          proxy.port = String(candidate)
        }
      }
      .onDisappear { clearValues() }
      .onChange(of: model.locked) {
        if $0 {
          clearValues()
          dismiss()
        }
      }
      .onReceive(
        DistributedNotificationCenter.default().publisher(
          for: Notification.Name("com.apple.screenIsLocked"))
      ) { _ in
        clearValues()
        dismiss()
      }
  }
}

struct AddFieldSheet: View {
  let existing: [String]
  let add: (String) -> Void
  @Environment(\.dismiss) private var dismiss
  @State private var name = ""
  @FocusState private var focused: Bool

  static func issue(for name: String, existing: [String]) -> String? {
    if name.isEmpty { return L("请输入字段名", "Enter a field name.") }
    if name.utf8.count > 128 { return L("字段名最多 128 个字符", "Field names can have up to 128 characters.") }
    if name.range(of: #"^[A-Za-z_][A-Za-z0-9_]*\z"#, options: .regularExpression) == nil {
      return L(
        "只能用英文字母、数字和下划线，不能以数字开头",
        "Use letters A–Z or a–z, digits, and underscores. The first character cannot be a digit.")
    }
    return existing.contains(name) ? L("字段名已存在", "This field name is already in use.") : nil
  }

  var body: some View {
    let issue = Self.issue(for: name, existing: existing)
    VStack(alignment: .leading, spacing: 12) {
      Text(L("添加字段", "Add Field")).font(.headline)
      LabeledContent(L("字段名", "Field Name")) {
        TextField(L("字段名", "Field Name"), text: $name, prompt: Text(L("例如 token", "e.g. token")))
          .labelsHidden().textFieldStyle(.roundedBorder).disableAutocorrection(true)
          .focused($focused)
      }
      if let issue, !name.isEmpty {
        Text(issue).font(.callout).foregroundStyle(.red)
      }
      HStack {
        Spacer()
        Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(L("确定", "OK")) {
          add(name)
          dismiss()
        }.keyboardShortcut(.defaultAction).disabled(issue != nil)
      }
    }.padding(20).frame(width: 360)
      .onAppear { focused = true }
  }
}
