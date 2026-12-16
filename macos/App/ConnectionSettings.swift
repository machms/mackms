import SwiftUI

struct ConnectionSettings: View {
  let proxy: Summary
  let copy: (String) -> Void
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var login: LocalLogin
  @State private var editing: Bool
  @State private var clearing = false
  @State private var working = false
  @State private var copied = false
  @State private var problem: String?

  init(proxy: Summary, copy: @escaping (String) -> Void) {
    self.proxy = proxy
    self.copy = copy
    _login = State(initialValue: LocalLogin(username: proxy.localUsername ?? ""))
    _editing = State(initialValue: proxy.localUsername == nil)
  }

  private var userPass: Bool { LocalLogin.usesUsername(proxy.kind) }
  private var secretLabel: String { userPass ? L("本地口令", "Local Password") : L("本地令牌", "Local Token") }
  private var shared: Bool { proxy.group?.isEmpty == false }
  private var issue: String? { login.issue(for: proxy.kind) }

  private func apply(clear: Bool) {
    working = true
    let request = Request(
      action: clear ? "remove-local-login" : "set-local-login", name: proxy.name,
      version: proxy.version, localLogin: clear ? nil : login)
    Task {
      defer { working = false }
      if await model.perform(request) {
        login = LocalLogin()
        dismiss()
      } else {
        problem = model.failure ?? L("服务正在刷新，请重试。", "The service is refreshing. Try again.")
        model.failure = nil
      }
    }
  }

  private func copyReferences() {
    guard let spec = proxySpecs[proxy.kind] else { return }
    let fields = spec.localFields.filter { $0 != "app_id" || shared }
    copy(fields.map { "\(spec.envPrefix)_\($0.uppercased())=proxy://\(proxy.name)/\($0)" }
      .joined(separator: "\n"))
    copied = true
  }

  @ViewBuilder private var address: some View {
    let endpoint = "127.0.0.1:\(proxy.port ?? 0)"
    switch proxy.kind {
    case "trino":
      LabeledContent(L("本地地址", "Local Address"), value: "http://" + endpoint)
      LabeledContent(L("固定账号", "Fixed Account"), value: "HTTP Basic")
      LabeledContent("mkms run", value: "X-KMS-Session")
      Text(L(
        "Python 使用固定口令时，需 trino 0.340.0 或更高版本，并设置 allow_insecure_auth=True。",
        "For fixed passwords in Python, use trino 0.340.0 or later with allow_insecure_auth=True."
      )).foregroundStyle(.secondary)
    case "kafka":
      LabeledContent("Bootstrap Servers", value: endpoint)
      LabeledContent(L("安全协议", "Security Protocol"), value: "SASL_PLAINTEXT")
      LabeledContent(L("SASL 机制", "SASL Mechanism"), value: "SCRAM-SHA-256")
    case "http", "s3", "aliyun-oss":
      LabeledContent(L("本地地址", "Local Address"), value: "http://" + endpoint)
      if proxy.kind == "http" {
        LabeledContent("Host", value: L("填写已配置的输入 Host", "Use the configured input host"))
        if shared { LabeledContent("X-KMS-App", value: proxy.name) }
      } else {
        if proxy.bucketMode == .original {
          LabeledContent(L("桶名", "Bucket"), value: L("使用上游桶名", "Use the upstream bucket name"))
        } else {
          LabeledContent(L("桶名（实验性别名）", "Bucket (experimental alias)"), value: "files")
        }
        LabeledContent(L("寻址方式", "Addressing"), value: "Path-style")
      }
      LabeledContent(L("令牌请求头", "Token Header"), value: "X-KMS-Session")
    default:
      LabeledContent(L("主机", "Host"), value: "127.0.0.1")
      LabeledContent(L("端口", "Port"), value: String(proxy.port ?? 0))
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
        Section(L("客户端设置", "Client Settings")) { address.textSelection(.enabled) }
        Section(userPass ? L("固定账号", "Fixed Account") : L("固定令牌", "Fixed Token")) {
          if editing {
            if userPass {
              TextField(
                L("本地用户名", "Local Username"), text: $login.username,
                prompt: Text(L("例如 orders", "e.g. orders"))
              )
                .disableAutocorrection(true)
            }
            SecureField(
              secretLabel, text: $login.password,
              prompt: Text(L("与客户端填写相同的值", "Use the same value in your client")))
            if let issue, !login.password.isEmpty || !login.username.isEmpty {
              Text(issue).foregroundStyle(.red)
            }
            Text(
              L(
                "请使用独立的本地凭据。保存后在代理列表点击「启动代理」。",
                "Use separate local credentials. After saving, click Start Proxy in Proxies.")
            )
              .foregroundStyle(.secondary)
          } else {
            if userPass {
              LabeledContent(L("本地用户名", "Local Username"), value: login.username).textSelection(.enabled)
            }
            LabeledContent(secretLabel) {
              Text(L("已配置", "Configured")).foregroundStyle(.secondary)
              Button(L("替换", "Replace")) { editing = true }
            }
          }
          if !model.connected {
            Text(L("本机服务未连接，无法确认运行状态。", "Service disconnected. Proxy status is unknown.")).foregroundStyle(
              .red)
          } else if model.running.contains(where: { $0.name == proxy.name }) {
            Text(L("更改连接参数会断开此代理的现有连接。", "Changing these settings will disconnect current clients."))
              .foregroundStyle(.orange)
          }
        }
      }.formStyle(.grouped)
      if let problem { Text(problem).foregroundStyle(.red) }
      HStack {
        Button(
          copied ? L("已复制引用", "References Copied") : L("复制 mkms run 引用", "Copy mkms run References"),
          action: copyReferences)
        if !editing {
          Button(L("清除\(secretLabel)", userPass ? "Clear Password" : "Clear Token"), role: .destructive) {
            clearing = true
          }
            .disabled(!model.connected || model.busy)
            .confirmationDialog(
              L("清除固定\(secretLabel)？", userPass ? "Clear the local password?" : "Clear the local token?"),
              isPresented: $clearing
            ) {
              Button(L("清除", "Clear"), role: .destructive) { apply(clear: true) }
            } message: {
              Text(L("将断开该代理的连接，保留上游配置。", "Clients will disconnect. The upstream settings will be kept."))
            }
        }
        Spacer()
        Button(editing ? L("取消", "Cancel") : L("完成", "Done")) { dismiss() }.keyboardShortcut(.cancelAction)
        if editing {
          Button(L("保存", "Save")) { apply(clear: false) }.keyboardShortcut(.defaultAction)
            .disabled(issue != nil || model.busy || !model.connected)
        }
      }
    }.padding(20).frame(width: 510, height: 505)
      .disabled(working)
      .onDisappear { login = LocalLogin() }
      .onChange(of: model.locked) { if $0 { close() } }
      .onReceive(
        DistributedNotificationCenter.default().publisher(
          for: Notification.Name("com.apple.screenIsLocked"))
      ) { _ in close() }
  }

  private func close() {
    login = LocalLogin()
    dismiss()
  }
}
