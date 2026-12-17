import SwiftUI

extension Manager {
  func preview(_ q: HTTPPreview) async throws -> HTTPReport {
    try Task.checkCancellation()
    guard !locked else { throw Failure(L("MacKMS 已锁定", "MacKMS is locked")) }
    let url = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/kms-proxy")
    let id = team
    let language = AppLanguage.current
    let result = try await Task.detached {
      try AppLanguage.$current.withValue(language) {
        try inspectHTTP(q, executable: url, team: id)
      }
    }.value
    try Task.checkCancellation()
    guard !locked else { throw Failure(L("MacKMS 已锁定", "MacKMS is locked")) }
    return result
  }
}

struct HTTPSettings: View {
  let original: Summary?
  let back: (() -> Void)?
  @EnvironmentObject private var model: Manager
  @ObservedObject var editor: HTTPWindow
  var saved: ((String, String) -> Void)?
  @State private var shared = false
  @State private var filter = ""
  @State private var lastRule = [UUID: UUID]()
  @State private var navigation = [UUID: DomainNavigation]()
  @State private var initialPort = ""
  @State private var config = HTTPConfig()
  @State private var baseline: HTTPConfig?
  @State private var name = ""
  @State private var port = "18081"
  @State private var selected: UUID?
  @State private var focused: UUID?
  @State private var loaded = false
  @State private var working = false
  @State private var reviewing = false
  @State private var confirmed = false
  @State private var confirmClose = false
  @State private var returning = false
  @State private var problem = ""
  @State private var trial: HTTPTrial?
  @State private var showMatch = false
  @State private var trialHost = ""
  @State private var validation: Task<Void, Never>?

  private var dirty: Bool {
    guard loaded else { return false }
    if original == nil {
      return baseline != config || initialPort != port || !name.isEmpty || shared
    }
    return baseline != config || original?.port != Int(port) || original?.name != name
      || shared != (baseline?.group.isEmpty == false)
  }
  private var conflict: String? {
    if !model.connected || model.locked {
      return L("本机服务不可用。", "The local service is unavailable.")
    }
    guard EnvironmentProfile.validName(name) else {
      return L(
        "请填写应用别名，可用字母、数字、下划线和连字符。",
        "Enter an app alias using letters, numbers, underscores, or hyphens.")
    }
    if shared && !EnvironmentProfile.validName(config.group) {
      return L("请填写有效的共享组名称。", "Enter a valid group name.")
    }
    guard let n = Int(port), (1024...65535).contains(n) else {
      return L("本地端口应为 1024 到 65535。", "Enter a local port from 1024 to 65535.")
    }
    for entry in model.profiles where entry.name != original?.name {
      if entry.name == name { return L("应用别名已存在。", "This app alias is already in use.") }
      if entry.port != nil
        && (entry.port == n) != (!config.group.isEmpty && config.group == entry.group)
      {
        return L(
          "本地端口与已有配置冲突，请检查端口和共享组。",
          "This port conflicts with another configuration. Check the port and group.")
      }
    }
    if let original, model.profiles.first(where: { $0.name == name })?.version != original.version {
      return L("配置已更新，请关闭后重新打开。", "This configuration has changed. Close and reopen it.")
    }
    return nil
  }
  private func addHost() {
    let host = HTTPDomain()
    config.hosts.append(host)
    filter = ""
    selected = host.id
  }
  private func finish() {
    editor.close()
    if returning { back?() }
  }
  private func discard() {
    validation?.cancel()
    loaded = false
    trial = nil
    trialHost = ""
    showMatch = false
    reviewing = false
    confirmed = false
    confirmClose = false
    selected = nil
    navigation.removeAll()
    lastRule.removeAll()
    config = HTTPConfig()
    baseline = nil
    editor.close()
  }
  private func check() {
    working = true
    problem = ""
    let snapshot = config
    validation = Task {
      defer { working = false }
      do {
        _ = try await model.preview(HTTPPreview(action: "validate", config: snapshot))
        guard snapshot == config, model.connected, !model.locked else { return }
        confirmed = false
        reviewing = true
      } catch {
        if !Task.isCancelled {
          problem = (error as? Failure)?.message ?? L("离线校验失败", "Offline validation failed")
        }
      }
    }
  }
  private func save() {
    working = true
    let request = Request(
      action: "save", name: name, kind: "http", version: original?.version,
      port: Int(port), access: "session", http: config, rebind: confirmed)
    Task {
      defer { working = false }
      if await model.perform(request) {
        saved?("http", name)
        editor.close()
      } else {
        problem = model.failure ?? L("服务正在刷新，请重试。", "The service is refreshing. Try again.")
        reviewing = false
        model.failure = nil
      }
    }
  }
  var body: some View {
    VStack(spacing: 0) {
      HStack {
        if back != nil {
          Button(L("更换协议", "Change Protocol")) {
            returning = true
            if dirty { confirmClose = true } else { finish() }
          }
        }
        Text(name.isEmpty ? L("新增 HTTP / HTTPS 代理", "New HTTP/HTTPS Proxy") : name).font(.headline)
          .lineLimit(1)
        if loaded {
          let mode = shared ? L("共享", "Shared") : L("独立", "Dedicated")
          ViewThatFits(in: .horizontal) {
            Text(mode + " · 127.0.0.1:" + port)
            Text(mode + " · " + port)
            Text(port)
          }.font(.callout).lineLimit(1).foregroundStyle(.secondary)
        }
        Spacer()
        if dirty {
          Label(L("未保存", "Unsaved"), systemImage: "circle.fill").font(.caption).foregroundStyle(
            .orange)
        }
        Button(L("试匹配", "Test Route")) {
          trialHost =
            config.hosts.first(where: { $0.id == selected })?.input ?? config.hosts.first?.input
            ?? ""
          showMatch.toggle()
        }
        Button(L("核对并保存", "Review & Save")) { check() }.buttonStyle(.borderedProminent)
          .keyboardShortcut("s", modifiers: .command)
          .disabled(!dirty || conflict != nil)
      }.padding(12).disabled(!loaded || working)
      Divider()
      if loaded {
        GeometryReader { area in
          HStack(spacing: 0) {
            if area.size.width >= 850 {
              VStack(alignment: .leading, spacing: 10) {
                Button {
                  selected = nil
                } label: {
                  Label(L("接入设置", "Access Settings"), systemImage: "slider.horizontal.3")
                    .frame(maxWidth: .infinity, alignment: .leading).padding(7).contentShape(
                      Rectangle()
                    )
                    .background(
                      selected == nil ? Color.accentColor.opacity(0.18) : Color.clear,
                      in: RoundedRectangle(cornerRadius: 6))
                }.buttonStyle(.plain)
                TextField(L("搜索域名", "Search domains"), text: $filter).textFieldStyle(.roundedBorder)
                HStack {
                  Text(L("输入域名", "Input Domains")).font(.caption).foregroundStyle(.secondary)
                  Spacer()
                  Button {
                    addHost()
                  } label: {
                    Label(L("新增域名", "Add Domain"), systemImage: "plus").labelStyle(.iconOnly)
                  }
                }
                List(
                  config.hosts.filter {
                    filter.isEmpty || $0.input.localizedCaseInsensitiveContains(filter)
                  }, selection: $selected
                ) { host in
                  Label(
                    host.input.isEmpty ? L("新域名", "New Domain") : host.input, systemImage: "globe"
                  )
                  .tag(host.id).badge(host.routes.count)
                }.listStyle(.sidebar)
              }.padding(10).frame(width: 190)
              Divider()
            }
            VStack(spacing: 0) {
              if area.size.width < 850 {
                HStack {
                  Picker(L("配置", "Configuration"), selection: $selected) {
                    Text(L("接入设置", "Access Settings")).tag(nil as UUID?)
                    ForEach(config.hosts) {
                      Text($0.input.isEmpty ? L("新域名", "New Domain") : $0.input).tag(
                        Optional($0.id))
                    }
                  }
                  Button(L("新增域名", "Add Domain")) { addHost() }
                }.padding(10)
              }
              if selected == nil { access }
              ForEach($config.hosts) { $host in
                if selected == host.id {
                  HTTPDomainEditor(
                    host: $host, wide: area.size.width >= 1120,
                    navigation: Binding(
                      get: { navigation[host.id] ?? DomainNavigation() },
                      set: { navigation[host.id] = $0 }),
                    selection: Binding(get: { lastRule[host.id] }, set: { lastRule[host.id] = $0 }),
                    focused: $focused,
                    test: { route, mode in
                      var domain = host
                      if mode == "test" {
                        // A regex test should not depend on unrelated draft errors or credentials.
                        let isolated = HTTPRoute(
                          id: route.id, name: route.name.isEmpty ? L("正则", "Regex") : route.name,
                          method: route.method, regex: true, path: route.path)
                        domain = HTTPDomain(
                          input: "matcher.test", origin: "https://matcher.test", routes: [isolated])
                      }
                      trial = HTTPTrial(domain: domain, route: route, mode: mode)
                    },
                    remove: {
                      let id = host.id
                      selected = nil
                      navigation[id] = nil
                      lastRule[id] = nil
                      config.hosts.removeAll { $0.id == id }
                    })
                }
              }
              if showMatch {
                Divider()
                let current = config.hosts.first { $0.id == selected }
                let route = current.flatMap { h in h.routes.first { $0.id == lastRule[h.id] } }
                HTTPMatcher(config: config, host: $trialHost, current: route) { domain, route in
                  filter = ""
                  selected = domain
                  lastRule[domain] = route
                  focused = route
                }.frame(maxHeight: 180)
              }
            }
          }
        }
      } else {
        Spacer()
        if problem.isEmpty { ProgressView() }
        Spacer()
      }
      Divider()
      HStack {
        if working { ProgressView().controlSize(.small) }
        Text(
          problem.isEmpty ? (loaded && (dirty || original != nil) ? conflict ?? "" : "") : problem
        )
        .foregroundStyle(.red).font(.callout).lineLimit(3)
        Spacer()
        Button(showMatch ? L("收起试匹配", "Hide Route Test") : L("关闭", "Close")) {
          if showMatch {
            showMatch = false
            return
          }
          returning = false
          if dirty { confirmClose = true } else { editor.close() }
        }
        .keyboardShortcut(.cancelAction).disabled(working)
      }.padding(12)
    }
    .frame(minWidth: 730, minHeight: 500)
    .onChange(of: editor.closeRequest) { _ in
      guard !working else { return }
      returning = false
      if dirty { confirmClose = true } else { finish() }
    }
    .onChange(of: config) { _ in problem = "" }
    .onChange(of: selected) { _ in focused = nil }
    .onDisappear { validation?.cancel() }
    .onChange(of: model.locked) { if $0 { discard() } }
    .onReceive(
      DistributedNotificationCenter.default().publisher(
        for: Notification.Name("com.apple.screenIsLocked"))
    ) { _ in discard() }
    .confirmationDialog(L("有未保存的修改", "You have unsaved changes"), isPresented: $confirmClose) {
      Button(L("核对并保存", "Review & Save")) { check() }.disabled(conflict != nil)
      Button(L("放弃修改", "Discard Changes"), role: .destructive) { finish() }
      Button(L("继续编辑", "Keep Editing"), role: .cancel) {}
    }
    .sheet(item: $trial) { HTTPTrialView(trial: $0) }
    .sheet(isPresented: $reviewing) { review }
    .task {
      // An editor can outlive the main window.
      while !Task.isCancelled {
        try? await Task.sleep(nanoseconds: 3_000_000_000)
        if !Task.isCancelled { await model.refresh() }
      }
    }
    .task {
      guard !loaded else { return }
      do {
        if let original {
          name = original.name
          port = String(original.port ?? 18081)
          let loadedConfig = try await model.httpConfig(for: original)
          try Task.checkCancellation()
          config = loadedConfig
          shared = !config.group.isEmpty
        } else {
          var n = 18081
          while n < 65535 && model.profiles.contains(where: { $0.port == n }) { n += 1 }
          port = String(n)
          config.hosts[0].input = "127.0.0.1:" + port
        }
        initialPort = port
        baseline = config
        loaded = true
      } catch {
        problem = (error as? Failure)?.message ?? L("无法读取配置", "Could not load configuration")
      }
    }
  }

  private var access: some View {
    Form {
      Section(L("接入设置", "Access Settings")) {
        TextField(L("应用别名", "App Alias"), text: $name, prompt: Text("orders-dev")).disabled(
          original != nil)
        TextField(L("本地端口", "Local Port"), text: $port)
          .onChange(of: port) { n in
            if original == nil, config.hosts.count == 1,
              config.hosts[0].input.hasPrefix("127.0.0.1:")
            {
              config.hosts[0].input = "127.0.0.1:" + n
            }
          }
        Picker(
          L("监听方式", "Port Mode"),
          selection: Binding(
            get: { shared },
            set: { on in
              shared = on
              config.group = on ? "local-apis" : ""
            })
        ) {
          Text(L("独立端口", "Dedicated Port")).tag(false)
          Text(L("共享端口", "Shared Port")).tag(true)
        }.pickerStyle(.segmented)
        if shared {
          TextField(L("共享组", "Shared Group"), text: $config.group)
          LabeledContent("X-KMS-App", value: name)
        }
        LabeledContent(L("本地地址", "Local URL"), value: "http://127.0.0.1:\(port)")
        LabeledContent(L("令牌请求头", "Token Header"), value: "X-KMS-Session")
        Text(
          L(
            "可在代理列表的「连接参数」中设置固定令牌。",
            "Set a fixed token under Connection Settings in the proxy list.")
        ).foregroundStyle(.secondary)
        if EnvironmentProfile.validName(name) {
          DisclosureGroup(L("接入引用", "Connection References")) {
            Text("HTTP_BASE_URL=proxy://\(name)/base_url").monospaced()
            if shared { Text("HTTP_APP_ID=proxy://\(name)/app_id").monospaced() }
            Text("HTTP_SESSION_TOKEN=proxy://\(name)/session_token").monospaced()
          }.textSelection(.enabled)
        }
      }
      Section(L("输入 Host → 输出 Host", "Input Host → Output Host")) {
        ForEach($config.hosts) { $host in
          VStack(alignment: .leading) {
            TextField(L("输入 Host", "Input Host"), text: $host.input, prompt: Text("orders.test"))
            TextField(
              L("输出 Host", "Output Host"), text: $host.origin,
              prompt: Text(verbatim: "https://orders.example.com"))
            HStack {
              if host.origin.lowercased().hasPrefix("http:") {
                Text(L("HTTP 明文传输", "Unencrypted HTTP")).foregroundStyle(.orange)
              }
              Spacer()
              Button(L("配置路径规则与脚本", "Edit Routes & Scripts")) { selected = host.id }
            }
          }
        }
      }
    }.formStyle(.grouped)
  }

  private var review: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(L("核对并保存 · \(name)", "Review & Save · \(name)")).font(.title2.bold())
      Text(HTTPConfig.localizedSummary(config.summary) ?? config.summary)
      ScrollView {
        VStack(alignment: .leading, spacing: 10) {
          ForEach(
            Array(
              config.differences(
                from: original == nil ? nil : baseline, oldPort: original?.port, port: port
              ).enumerated()), id: \.offset
          ) { _, line in
            Text(line).frame(maxWidth: .infinity, alignment: .leading)
          }
          if !model.connected {
            Text(L("服务已断开，暂时无法确认运行状态。", "Service disconnected. Runtime status is unavailable."))
              .foregroundStyle(.red)
          } else if let live = model.running.first(where: { $0.name == name }) {
            Text(
              L(
                "将断开 \(live.connections) 条连接，撤销 \(live.sessions.count) 个会话。",
                "Connections to close · \(live.connections)   Sessions to revoke · \(live.sessions.count)"
              )
            ).foregroundStyle(
              .orange)
            if let old = baseline, !old.sessionKeys.isEmpty {
              Text(
                L("清除会话变量 ", "Clear session variables · ")
                  + old.sessionKeys.joined(separator: L("、", ", ")))
            }
          }
          Text(
            L(
              "保存后可在代理列表重新启动，或使用 mkms run。",
              "After saving, restart from the proxy list or use mkms run.")
          ).foregroundStyle(.secondary)
        }.textSelection(.enabled)
      }
      if config.requiresRebind(from: original == nil ? nil : baseline) {
        Toggle(
          L("确认将所列字段重新绑定到修改后的地址", "Rebind the listed fields to the updated addresses"),
          isOn: $confirmed)
      }
      HStack {
        Button(L("返回编辑", "Back to Editor")) { reviewing = false }.keyboardShortcut(.cancelAction)
        Spacer()
        Button(L("授权并保存", "Authorize & Save")) { save() }.buttonStyle(.borderedProminent)
          .disabled(
            (config.requiresRebind(from: original == nil ? nil : baseline) && !confirmed)
              || model.busy || conflict != nil)
      }.disabled(working)
    }.padding(22).frame(width: 535, height: 460).interactiveDismissDisabled(working)
  }
}

extension HTTPConfig {
  var sessionKeys: [String] {
    let scripts =
      hosts.flatMap { [$0.pre, $0.post] } + hosts.flatMap(\.routes).flatMap { [$0.pre, $0.post] }
    return Set(
      scripts.flatMap {
        $0.sessionWrites.split { $0.isWhitespace || $0 == "," || $0 == "，" }.map(String.init)
      }
    ).sorted()
  }

  func differences(from old: Self?, oldPort: Int?, port: String) -> [String] {
    var rows = [String]()
    if oldPort != Int(port) || old?.group != group {
      rows.append(
        L("本地端口 ", "Local port ") + "\(oldPort.map(String.init) ?? L("新增", "New")) → \(port) · "
          + (group.isEmpty
            ? L("独立端口", "Dedicated Port") : L("共享组 \(group)", "Shared group \(group)")))
    }
    func describe(_ value: String) -> String { value.isEmpty ? L("无", "None") : value }
    func change(_ title: String, _ from: String, _ to: String) {
      if from != to { rows.append("\(title) · \(describe(from)) → \(describe(to))") }
    }
    func script(_ scope: String, _ a: HTTPScript?, _ b: HTTPScript) {
      guard a != b, !b.source.isEmpty || !(a?.source ?? "").isEmpty else { return }
      if b.source.isEmpty {
        rows.append("\(scope) · " + L("移除 ", "Remove ") + (a?.name ?? L("脚本", "Script")))
        return
      }
      let before = a ?? HTTPScript()
      let from = before.source.isEmpty ? "" : before.modeTitle
      let transition =
        from.isEmpty || from == b.modeTitle ? b.modeTitle : "\(from) → \(b.modeTitle)"
      let code = before.source != b.source ? L(" · 代码变更", " · Code changed") : ""
      rows.append("\(scope) · \(b.name) v\(b.version) · \(transition)\(code)")
      change(L("读取变量", "Read Variables"), before.read, b.read)
      change(L("更新 request 变量", "Update Request Variables"), before.requestWrites, b.requestWrites)
      change(L("更新 session 变量", "Update Session Variables"), before.sessionWrites, b.sessionWrites)
      change(L("读取 Header", "Read Headers"), before.headers, b.headers)
      change(L("辅助接口", "Helpers"), before.helpers, b.helpers)
      if before.body != b.body {
        rows.append(b.body ? L("允许读取正文", "Grant body access") : L("移除正文读取权限", "Revoke body access"))
      }
      if b.mode == "pooled" { rows.append(b.poolNotice) }
    }
    for h in old?.hosts ?? [] where !hosts.contains(where: { $0.id == h.id }) {
      rows.append(L("删除域名 \(h.input)", "Delete domain \(h.input)"))
    }
    for h in hosts {
      let before = old?.hosts.first { $0.id == h.id }
      if h == before { continue }
      let changedInput =
        before.map { $0.input == h.input ? h.input : "\($0.input) → \(h.input)" } ?? h.input
      let destination =
        before.map { $0.origin == h.origin ? h.origin : "\($0.origin) → \(h.origin)" }
        ?? L("新增 \(h.origin)", "Add \(h.origin)")
      rows.append("\(changedInput) · \(destination)")
      if h.origin.lowercased().hasPrefix("http:") {
        rows.append(
          L(
            "HTTP 明文传输，请确认请求不含敏感数据。",
            "HTTP is unencrypted. Make sure requests contain no sensitive data."))
      }
      let oldVars = before?.variables ?? []
      for v in oldVars where !h.variables.contains(v) {
        rows.append(
          L("解除绑定 \(v.name) ← \(v.path)/\(v.field)", "Unbind \(v.name) ← \(v.path)/\(v.field)"))
      }
      for v in h.variables
      where !oldVars.contains(v) || h.origin != before?.origin || h.input != before?.input
        || h.helpers != before?.helpers
      {
        rows.append("\(v.name) ← \(v.path)/\(v.field)")
      }
      for helper in before?.helpers ?? [] where !h.helpers.contains(helper) {
        rows.append(L("移除辅助接口 \(helper.name)", "Remove helper \(helper.name)"))
      }
      for helper in h.helpers where before?.helpers.contains(helper) != true {
        rows.append("\(helper.name) · \(helper.method) \(helper.url)")
      }
      script(L("公共 Pre", "Shared Pre"), before?.pre, h.pre)
      script(L("公共 Post", "Shared Post"), before?.post, h.post)
      for r in before?.routes ?? [] where !h.routes.contains(where: { $0.id == r.id }) {
        rows.append(L("删除规则 \(r.name)", "Delete route \(r.name)"))
      }
      if let before, before.routes.map(\.id) != h.routes.map(\.id) {
        rows.append(L("规则顺序 ", "Route order · ") + h.routes.map(\.name).joined(separator: " → "))
      }
      for r in h.routes {
        let previous = before?.routes.first { $0.id == r.id }
        guard r != previous else { continue }
        let mapping =
          "\(r.method) \(r.path) → \(r.output.isEmpty ? L("原路径", "Original path") : r.output)"
        if let previous,
          previous.method != r.method || previous.path != r.path || previous.output != r.output
        {
          rows.append(
            L("原规则 · ", "Previous route · ")
              + "\(previous.method) \(previous.path) → \(previous.output.isEmpty ? L("原路径", "Original path") : previous.output)"
          )
        }
        rows.append("\(r.name) · \(mapping)")
        if let previous, previous.regex != r.regex {
          rows.append(
            r.regex
              ? L("改为正则匹配", "Switch to regex matching") : L("改为精确匹配", "Switch to exact matching"))
        }
        if previous?.response != r.response {
          rows.append(L("响应 · ", "Response · ") + r.responseTitle)
        }
        for u in previous?.uses ?? [] where !r.uses.contains(u) {
          rows.append(L("移除 \(u.name) → \(u.position)", "Remove \(u.name) → \(u.position)"))
        }
        for u in r.uses where previous?.uses.contains(u) != true {
          rows.append(
            "\(u.name) → \(u.position)"
              + (u.format.isEmpty ? "" : L(" · 限定完整模板", " · Full template required")))
        }
        script("Pre", previous?.pre, r.pre)
        script("Post", previous?.post, r.post)
      }
    }
    return rows
  }
}
