import SwiftUI

// Only the summary is visible to the app. A blank secret leaves stored credentials in kmsd.
struct ConnectionDraft {
  let proxy: Summary
  var port: String
  var access: String
  var login: LocalLogin
  var bucketMode: BucketMode
  var interceptor: SQLInterceptor?
  var recording: Bool
  var capture: CaptureSettings

  init(_ proxy: Summary) {
    self.proxy = proxy
    recording = proxy.capture != nil
    capture = proxy.capture ?? CaptureSettings(responses: proxySpecs[proxy.kind]?.supportsBucketMode == true)
    port = proxy.port.map(String.init) ?? ""
    access = proxy.access ?? defaultAccess
    login = LocalLogin(username: proxy.localUsername ?? "")
    bucketMode = proxy.bucketMode ?? .alias
    if let name = proxy.interceptor {
      interceptor = SQLInterceptor(file: name, digest: proxy.interceptorSHA256 ?? "")
    }
  }

  private var editsLogin: Bool {
    access == "session" && (login.username != (proxy.localUsername ?? "") || !login.password.isEmpty)
  }

  func request(profiles: [Summary], scripts: URL = SQLInterceptor.directory) throws -> Request {
    guard let spec = proxySpecs[proxy.kind], spec.accessModes.contains(access) else {
      throw Failure(L("此代理不支持所选访问策略。", "This proxy does not support the selected access policy."))
    }
    guard let number = Int(port), (1024...65535).contains(number) else {
      throw Failure(L("本地端口应为 1024 到 65535。", "Enter a local port from 1024 to 65535."))
    }
    var q = Request(action: "update-connection", name: proxy.name, version: proxy.version)
    if number != proxy.port {
      for peer in profiles where peer.name != proxy.name && peer.port != nil {
        if proxy.group?.isEmpty == false && peer.group == proxy.group {
          throw Failure(L("同组应用共用端口。请先在「编辑」中调整共享组。",
                          "Apps in this group share a port. Change the group in Edit first."))
        }
        if peer.port == number {
          throw Failure(L("本地端口已被其他配置使用。", "Another proxy already uses this local port."))
        }
      }
      q.port = number
    }
    if access != proxy.access { q.access = access }
    if spec.supportsBucketMode && bucketMode != (proxy.bucketMode ?? .alias) {
      q.bucketMode = bucketMode
    }
    if recording && capture.root.isEmpty { throw Failure(L("请选择录制目录。","Select a recording folder.")) }
    if recording != (proxy.capture != nil) || (recording && capture != proxy.capture) {
      q.capture = recording ? capture : CaptureSettings()
    }
    if ["trino","ssh","mysql"].contains(proxy.kind),
       interceptor?.file != proxy.interceptor || interceptor?.digest != proxy.interceptorSHA256 {
      if let interceptor {
        guard try SQLInterceptor.read(interceptor.file, in: proxy.kind == "trino" ? scripts : SQLInterceptor.folder(proxy.kind)) == interceptor else {
          throw Failure(L("脚本已修改，请刷新并重新载入。", "Script changed. Refresh and reload it."))
        }
        q.interceptorSHA256 = interceptor.digest
      }
      q.interceptor = interceptor?.file ?? ""
    }
    if editsLogin {
      if let issue = login.issue(for: proxy.kind, keepingPassword: proxy.localUsername != nil) {
        throw Failure(issue)
      }
      q.localLogin = login
    }
    guard q.port != nil || q.access != nil || q.localLogin != nil || q.bucketMode != nil || q.interceptor != nil || q.capture != nil else {
      throw Failure(L("配置没有变化。", "No changes to save."))
    }
    return q
  }
}

struct ConnectionSettings: View {
  let proxy: Summary
  let copy: (String) -> Void
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var draft: ConnectionDraft
  @State private var clearing = false
  @State private var working = false
  @State private var copied = false
  @State private var copiedCommand: String?
  @State private var problem: String?

  init(proxy: Summary, copy: @escaping (String) -> Void) {
    self.proxy = proxy
    self.copy = copy
    _draft = State(initialValue: ConnectionDraft(proxy))
  }

  private var userPass: Bool { LocalLogin.usesUsername(proxy.kind) }
  private var secretLabel: String { userPass ? L("本地口令", "Local Password") : L("本地令牌", "Local Token") }
  private var configured: Bool { proxy.localUsername != nil }
  private var shared: Bool { proxy.group?.isEmpty == false }
  private var spec: ProtocolSpec? { proxySpecs[proxy.kind] }

  private func apply(clear: Bool) {
    guard !working else { return }
    let request: Request
    do {
      request = clear
        ? Request(action: "remove-local-login", name: proxy.name, version: proxy.version)
        : try draft.request(profiles: model.profiles)
    } catch {
      problem = (error as? Failure)?.message ?? L("请检查连接参数。", "Check the connection settings.")
      return
    }
    working = true
    problem = nil
    Task {
      defer { working = false }
      if await model.perform(request) {
        close()
      } else {
        problem = model.failure ?? L("服务正在刷新，请重试。", "The service is refreshing. Try again.")
        model.failure = nil
      }
    }
  }

  private func copyReferences() {
    guard let spec else { return }
    let fields = spec.localFields.filter { $0 != "app_id" || shared }
    copy(fields.map { "\(spec.envPrefix)_\($0.uppercased())=proxy://\(proxy.name)/\($0)" }
      .joined(separator: "\n"))
    copied = true
  }

  @ViewBuilder private var commandRow: some View {
    let result = Result {
      try ConnectionCommand.make(
        kind: proxy.kind, name: proxy.name, port: draft.port, access: draft.access,
        username: draft.login.username, database: proxy.clientDatabase)
    }
    switch result {
    case .success(let command?):
      LabeledContent(command.title) {
        HStack {
          Text(command.text).monospaced().textSelection(.enabled).lineLimit(1).truncationMode(.middle)
          Button(copiedCommand == command.text ? L("已复制", "Copied") : L("复制", "Copy")) {
            copy(command.text)
            copiedCommand = command.text
          }
        }
      }
    case .success(nil):
      EmptyView()
    case .failure(let error):
      LabeledContent(L("连接命令", "Connection Command")) {
        Text((error as? Failure)?.message ?? "").foregroundStyle(.orange)
      }
    }
  }

  @ViewBuilder private var clientSettings: some View {
    let endpoint = "127.0.0.1:" + draft.port
    let http = ["http", "trino", "s3", "aliyun-oss"].contains(proxy.kind)
    TextField(L("本地端口", "Local Port"), text: $draft.port)
    LabeledContent(proxy.kind == "kafka" ? "Bootstrap Servers" : L("本地地址", "Local Address"),
                   value: (http ? "http://" : "") + endpoint).textSelection(.enabled)
    commandRow
    if let spec, spec.accessModes.count > 1 {
      Picker(L("访问策略", "Access Policy"), selection: $draft.access) {
        ForEach(spec.accessModes, id: \.self) { mode in
          Text(mode == "session" ? L("口令认证", "Password") : L("免密", "Passwordless")).tag(mode)
        }
      }.pickerStyle(.segmented)
    }
    switch proxy.kind {
    case "trino":
      LabeledContent(L("固定账号", "Fixed Account"), value: "HTTP Basic")
      LabeledContent("mkms run", value: "X-KMS-Session")
      Text(L("Python 使用固定口令时，需 trino 0.340.0 或更高版本，并设置 allow_insecure_auth=True。",
             "For fixed passwords in Python, use trino 0.340.0 or later with allow_insecure_auth=True."))
        .foregroundStyle(.secondary)
    case "ssh" where draft.access == "session":
      LabeledContent(L("临时登录", "Temporary login"), value: "mkms ssh " + proxy.name)
        .textSelection(.enabled)
    case "kafka":
      LabeledContent(L("安全协议", "Security Protocol"), value: "SASL_PLAINTEXT")
      LabeledContent(L("SASL 机制", "SASL Mechanism"), value: "SCRAM-SHA-256")
    case "http", "s3", "aliyun-oss":
      if proxy.kind == "http" {
        LabeledContent("Host", value: L("填写已配置的输入 Host", "Use the configured input host"))
        if shared { LabeledContent("X-KMS-App", value: proxy.name).textSelection(.enabled) }
      } else {
        Picker(L("客户端桶名", "Client Bucket"), selection: $draft.bucketMode) {
          Text(L("使用原桶名", "Original name")).tag(BucketMode.original)
          Text(L("别名 files（实验性）", "files alias (experimental)")).tag(BucketMode.alias)
        }.pickerStyle(.segmented)
        LabeledContent("SigV4 / OSS V4", value: L("固定 AK 为 mackms，SK 为本地令牌", "Fixed AK is mackms, SK is the local token"))
        LabeledContent(L("寻址方式", "Addressing"), value: "Path-style")
      }
      if draft.access == "session" {
        LabeledContent(L("令牌请求头", "Token Header"), value: "X-KMS-Session")
      }
    default:
      EmptyView()
    }
  }

  @ViewBuilder private var credentials: some View {
    if draft.access == "session" {
      Section(userPass ? L("固定账号", "Fixed Account") : L("固定令牌", "Fixed Token")) {
        if userPass {
          TextField(L("本地用户名", "Local Username"), text: $draft.login.username,
                    prompt: Text(L("例如 orders", "e.g. orders")))
            .disableAutocorrection(true)
        }
        SecureField(secretLabel, text: $draft.login.password,
                    prompt: Text(configured ? L("留空保持不变", "Leave blank to keep current value")
                                            : L("与客户端填写相同的值", "Use the same value in your client")))
        if configured {
          Button(userPass ? L("清除固定账号和口令", "Clear Fixed Login") : L("清除固定令牌", "Clear Fixed Token"),
                 role: .destructive) { clearing = true }
            .confirmationDialog(
              L("清除固定登录凭据？", "Clear saved local credentials?"), isPresented: $clearing
            ) {
              Button(L("清除", "Clear"), role: .destructive) { apply(clear: true) }
            } message: {
              Text(L("会断开此代理的连接。本次其他修改不会保存，上游配置保留。",
                     "Clients will disconnect. Other edits will be discarded. Upstream settings will be kept."))
            }
        } else {
          Text(L("固定凭据仅用于本机直连。只使用 mkms run 时可留空。",
                 "Set local credentials for direct access. Leave them blank if you only use mkms run."))
            .foregroundStyle(.secondary)
        }
      }
    } else {
      Section {
        Text(L("能连接此端口的本机程序都可使用代理，锁屏期间也能访问。",
               "Any local app that can reach this port can use the proxy, even while the screen is locked."))
        if configured {
          Text(L("改为免密会清除固定的本地凭据。",
                 "Switching to passwordless access clears the saved local credentials."))
        }
      }.foregroundStyle(.orange)
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack {
        Text(L("连接参数", "Connection Settings")).font(.title2.bold())
        Spacer()
        Text(proxy.name).foregroundStyle(.secondary).lineLimit(1)
      }
      Form {
        Section(L("客户端设置", "Client Settings")) { clientSettings }
        if CaptureSettings.supports(proxy.kind) {
          RecordingOptions(kind: proxy.kind, enabled: $draft.recording, settings: $draft.capture)
        }
        if ["mysql","ssh","trino"].contains(proxy.kind) {
          if model.needsServiceUpdate {
            Text(L("请先更新后台服务再配置拦截。", "Update the service to configure interception."))
              .foregroundStyle(.orange)
          } else {
            SQLInterceptorPicker(selected: $draft.interceptor, kind: proxy.kind)
          }
        }
        credentials
      }.formStyle(.grouped)
      if !model.connected {
        Text(L("本机服务未连接。", "Service disconnected.")).foregroundStyle(.red)
      } else if model.running.contains(where: { $0.name == proxy.name }) {
        Text(L("保存后此代理会停止，需重新启动。", "Saving stops this proxy. Start it again to reconnect."))
          .foregroundStyle(.orange)
      }
      if let problem { Text(problem).foregroundStyle(.red) }
      HStack {
        if proxy.access == "session" && draft.access == "session" {
          Button(copied ? L("已复制引用", "References Copied") : L("复制 mkms run 引用", "Copy mkms run References"),
                 action: copyReferences)
        }
        Spacer()
        Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(L("保存", "Save")) { apply(clear: false) }.keyboardShortcut(.defaultAction)
          .disabled(!model.connected)
      }
    }.padding(20).frame(width: 540, height: 565)
      .disabled(working)
      .interactiveDismissDisabled(working)
      .onDisappear { draft.login = LocalLogin() }
      .onChange(of: model.locked) { if $0 { close() } }
      .onReceive(
        DistributedNotificationCenter.default().publisher(
          for: Notification.Name("com.apple.screenIsLocked"))
      ) { _ in close() }
  }

  private func close() {
    draft.login = LocalLogin()
    dismiss()
  }
}
