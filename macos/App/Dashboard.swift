import AppKit
import ServiceManagement
import SwiftUI

enum Page: Equatable {
  case active, secrets, proxies, audit
  var title: String {
    switch self {
    case .audit: return L("审计记录", "Audit History")
    case .active: return L("正在运行", "Running")
    case .secrets: return L("密钥", "Secrets")
    case .proxies: return L("代理配置", "Proxies")
    }
  }
  var icon: String {
    switch self {
    case .audit: return "list.clipboard"
    case .active: return "waveform.path.ecg"
    case .secrets: return "key"
    case .proxies: return "network"
    }
  }
}

private struct Confirmation: Identifiable {
  let id = UUID()
  let title: String
  let detail: String
  let request: Request
  var destructive = true
}

struct Dashboard: View {
  @EnvironmentObject private var model: Manager
  @State private var navigation: DashboardNavigation
  @State private var lastProfile: String?
  @StateObject private var workspace = ProfileWorkspace()
  @State private var profileName: ProfileNameEdit?
  @State private var edit: EditItem?
  @State private var connection: Summary?
  @State private var rename: Summary?
  @State private var diagnostics: RuntimeInfo?
  @State private var pending: Confirmation?
  @State private var pendingServiceChange: ServiceChange?
  @State private var copied: String?
  @State private var clearCopy: Task<Void, Never>?
  init(selection: DashboardSelection = .active) {
    _navigation = State(initialValue: DashboardNavigation(selection: selection))
  }
  private var selection: DashboardSelection { navigation.selection }
  private var search: String { navigation.search }
  private var current: Page { selection.page }
  private var selectedProfile: EnvironmentProfile? {
    guard case .profile(let name) = selection else { return nil }
    return model.environments.first { $0.name == name }
  }
  private var searchingProxies: Bool { current == .proxies && !search.isEmpty }
  private var proxyRows: [Summary] {
    model.profiles.filter { item in
      item.kind != "env" && (!searchingProxies ||
        matches(item.name, item.kind, item.access, fixed: item.localUsername != nil))
    }
  }
  private var searchHint: String {
    if current != .secrets { return L("按别名、协议或策略查找", "Alias, protocol, or policy") }
    return selectedProfile == nil
      ? L("按条目路径或字段查找", "Secret path or field")
      : L("查找密钥、字段或环境变量", "Secret, field, or variable")
  }
  private var available: Bool { model.status == .enabled && model.connected && !model.locked }
  private var serviceLabel: String {
    if model.status == .requiresApproval { return L("等待系统批准", "Awaiting approval") }
    if model.status != .enabled { return L("服务未启用", "Service disabled") }
    if model.pollingPaused { return L("已暂停连接", "Connection paused") }
    if !model.connected { return L("服务未连接", "Disconnected") }
    return model.locked ? L("已锁定", "Locked") : L("服务在线", "Service online")
  }
  private var pageAction: String {
    switch current {
    case .audit: return L("搜索别名、事件或进程", "Search aliases, events or processes")
    case .active: return L("查看正在运行的代理", "View Running Proxies")
    case .secrets: return L("管理密钥条目", "Manage Secrets")
    case .proxies: return L("管理代理配置", "Manage Proxies")
    }
  }
  private func matches(_ name: String, _ kind: String, _ access: String?, fixed: Bool) -> Bool {
    guard !search.isEmpty else { return true }
    let spec = proxySpecs[kind]
    let policy = access.map {
      $0 == "session" ? L("口令认证 会话", "Password Session") : L("免密", "Passwordless")
    }
    let label = kind == "env" ? L("环境变量", "Environment variables") : accessLabel(access, kind, fixed)
    return [name, kind, spec?.name, spec?.category, access, policy, label]
      .contains { $0?.localizedCaseInsensitiveContains(search) == true }
  }
  private func accessLabel(_ access: String?, _ kind: String, _ fixed: Bool) -> String {
    if fixed {
      return LocalLogin.usesUsername(kind) ? L("固定口令", "Fixed password") : L("固定令牌", "Fixed token")
    }
    return access == "session" ? L("口令认证", "Password") : L("免密", "Passwordless")
  }
  private func connectionCount(_ count: Int) -> String {
    L("\(count) 条连接", count == 1 ? "1 connection" : "\(count) connections")
  }
  private func sessionCount(_ count: Int) -> String {
    L("\(count) 个会话", count == 1 ? "1 session" : "\(count) sessions")
  }
  private func launchInfo(_ p: RuntimeInfo) -> String {
    let time = Date(timeIntervalSince1970: Double(p.started)).formatted(date: .omitted, time: .standard)
    let source = L("\(p.source) 于 \(time) 启动", "Started by \(p.source) at \(time)")
    return p.sessions.isEmpty ? source : source + " · " + sessionCount(p.sessions.count)
  }
  private func copy(_ value: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(value, forType: .string)
    copied = L("已复制", "Copied")
    clearCopy?.cancel()
    clearCopy = Task {
      try? await Task.sleep(nanoseconds: 2_000_000_000)
      if !Task.isCancelled { copied = nil }
    }
  }
  private func copy(failure message: String?) {
    copied = message
    clearCopy?.cancel()
    clearCopy = Task {
      try? await Task.sleep(nanoseconds: 4_000_000_000)
      if !Task.isCancelled { copied = nil }
    }
  }
  private func clearDialogs() {
    pending = nil
    pendingServiceChange = nil
    edit = nil
    connection = nil
    rename = nil
    diagnostics = nil
    clearCopy?.cancel()
    copied = nil
    profileName = nil
    workspace.reset()
    lastProfile = nil
    navigation = DashboardNavigation(selection: current == .active ? .active : current == .secrets ? .secrets : .proxies)
  }
  private func select(_ item: DashboardSelection) {
    if case .profile(let name) = item { lastProfile = name }
    navigation.select(item)
  }
  var body: some View {
    NavigationSplitView {
      DashboardSidebar(
        selection: selection, available: available, serviceLabel: serviceLabel,
        groups: ProxyGroup.groups(proxyRows, filtering: searchingProxies),
        filtering: searchingProxies, select: select,
        addProfile: { profileName = ProfileNameEdit(original: nil) },
        collapsed: $navigation.collapsed, proxyTarget: navigation.proxyTarget
      ).navigationSplitViewColumnWidth(min: 200, ideal: 232, max: 340)
    } detail: {
      VStack(spacing: 0) {
        if model.serviceChange == .update {
          HStack {
            Label(
              L("后台服务与当前应用版本不一致，部分代理可能不可用。",
                "The service version differs from the app. Some proxies may be unavailable."),
              systemImage: "exclamationmark.triangle")
              .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button(L("更新后台服务", "Update Service")) { pendingServiceChange = .update }
              .disabled(model.busy)
          }.padding(12).background(.orange.opacity(0.1))
        }
        if model.status == .requiresApproval {
          placeholder(
            pageAction,
            L(
              "请在「系统设置 → 通用 → 登录项与扩展」中允许 MacKMS 在后台运行。",
              "Allow MacKMS to run in the background in System Settings → General → Login Items & Extensions."
            ), L("打开登录项设置", "Open Login Items")
          ) { model.enable() }
        } else if model.status != .enabled {
          placeholder(
            pageAction, L("请先启用本机 MacKMS 服务。", "Enable the local MacKMS service to continue."),
            L("启用后台服务", "Enable Background Service")
          ) { model.enable() }
        } else if !model.connected {
          disconnected
        } else if model.locked {
          VStack(spacing: 12) {
            Image(systemName: "lock").font(.system(size: 36)).foregroundStyle(.secondary)
            Text(L("MacKMS 已锁定", "MacKMS is locked")).font(.title2.bold())
            if model.proxiesWhileLocked {
              Text(L("代理仍在运行，定时授权到期后会自动停止。", "Proxies are still running. Timed grants expire on schedule."))
                .foregroundStyle(.secondary)
            }
            HStack {
              if model.proxiesWhileLocked {
                Button(L("停止所有代理", "Stop All Proxies"), role: .destructive) {
                  Task { _ = await model.perform(Request(action: "lock")) }
                }
              }
              Button(L("解锁", "Unlock")) {
                Task { _ = await model.perform(Request(action: "unlock")) }
              }.buttonStyle(.borderedProminent).disabled(model.busy)
            }
          }
          .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
          content.searchable(text: $navigation.search, prompt: searchHint)
        }
      }.navigationTitle(current.title)
        .toolbar {
          if let copied { Text(copied).foregroundStyle(.secondary) }
          if available {
            Button {
              Task { await model.refresh() }
            } label: {
              Label(L("刷新", "Refresh"), systemImage: "arrow.clockwise")
            }
          }
        }
    }
    .frame(minWidth: 760, minHeight: 450)
    .onChange(of: available) { if !$0 { clearDialogs() } }
    .onChange(of: model.environments) { profiles in
      workspace.reconcile(profiles)
      if !profiles.contains(where: { $0.name == lastProfile }) { lastProfile = nil }
      navigation.selection = selection.resolved(entries: model.profiles, profiles: profiles)
    }
    .onChange(of: model.profiles.map(\.version)) { _ in
      navigation.selection = selection.resolved(entries: model.profiles, profiles: model.environments)
    }
    .onChange(of: model.serviceChange) { if $0 != pendingServiceChange { pendingServiceChange = nil } }
    .onReceive(
      DistributedNotificationCenter.default().publisher(for: .serviceWillQuit(team: model.team))
    ) { _ in
      model.pausePolling()
    }
    .onReceive(
      DistributedNotificationCenter.default().publisher(
        for: Notification.Name("com.apple.screenIsLocked"))
    ) { _ in
      clearDialogs()
      model.screenLocked()
    }
    .sheet(item: $edit) { item in
      ConfigurationSheet(item: item, backToChooser: chooseProxy, saved: didSave)
        .id(item.id).environmentObject(model)
    }
    .sheet(item: $profileName) { item in
      ProfileNameSheet(edit: item) { name in
        select(.profile(name))
      }.id(item.id).environmentObject(model)
    }
    .sheet(item: $connection) {
      ConnectionSettings(proxy: $0, copy: copy).id($0.version).environmentObject(model)
    }
    .sheet(item: $rename) { entry in
      RenameProxySheet(proxy: entry) { name in
        if available { select(.proxy(entry.kind, name)) }
      }.id(entry.version).environmentObject(model)
    }
    .sheet(item: $diagnostics) {
      DebugLogSheet(proxy: $0).id($0.id).environmentObject(model)
    }
    .alert(
      pendingServiceChange == .repair
        ? L("修复后台服务？", "Repair Background Service?")
        : L("更新后台服务？", "Update Background Service?"),
      isPresented: Binding(
        get: { pendingServiceChange != nil }, set: { if !$0 { pendingServiceChange = nil } }),
      presenting: pendingServiceChange
    ) { change in
      Button(L("取消", "Cancel"), role: .cancel) {}
      Button(
        change == .repair ? L("修复并重启", "Repair and Restart") : L("更新并重启", "Update and Restart"),
        role: .destructive
      ) { Task { await model.updateService(change) } }
    } message: { _ in
      Text(L(
        "将重新注册当前应用内的后台服务，断开所有代理连接并结束会话。已保存的密钥和配置会保留。",
        "Registering the bundled service again disconnects all proxies and ends sessions. Saved secrets and settings are kept."))
    }
    .alert(
      pending?.title ?? "",
      isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
      presenting: pending
    ) { p in
      Button(L("取消", "Cancel"), role: .cancel) {}
      Button(L("确认", "Confirm"), role: p.destructive ? .destructive : nil) {
        Task { _ = await model.perform(p.request) }
      }
    } message: { p in
      Text(p.detail)
    }
    .alert(
      L("操作失败", "Operation Failed"),
      isPresented: Binding(
        get: { model.failure != nil && edit == nil && connection == nil && rename == nil && profileName == nil },
        set: { if !$0 { model.failure = nil } })
    ) {
      Button(L("好", "OK"), role: .cancel) {}
    } message: {
      Text(model.failure ?? "")
    }
  }
  @ViewBuilder private var disconnected: some View {
    if model.pollingPaused {
      placeholder(
        L("已暂停自动连接", "Automatic connection paused"),
        L("重新连接时会按需启动后台服务。", "Reconnecting starts the background service if needed."),
        L("重新连接", "Reconnect")
      ) { Task { await model.reconnect() } }
    } else if let error = model.connectionError {
      VStack(spacing: 12) {
        Image(systemName: "exclamationmark.triangle").font(.system(size: 32)).foregroundStyle(.secondary)
        Text(L("服务未连接", "Disconnected")).font(.title2.bold())
        Text(error).foregroundStyle(.secondary)
        if model.serviceChange == .repair {
          Text(L(
            "如果更新应用后仍无法连接，可以修复后台服务。",
            "If you still can’t connect after updating MacKMS, repair the background service."))
        }
        HStack {
          Button(L("重新连接", "Reconnect")) { Task { await model.reconnect() } }
            .buttonStyle(.borderedProminent)
          if model.serviceChange == .repair {
            Button(L("修复后台服务…", "Repair Service…")) { pendingServiceChange = .repair }
          }
        }.disabled(model.busy)
      }
      .multilineTextAlignment(.center).padding()
      .frame(maxWidth: .infinity, maxHeight: .infinity)
    } else {
      ProgressView(L("正在连接后台服务…", "Connecting to the background service…"))
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
  }
  private func chooseProxy() {
    guard available else { return }
    edit = EditItem(original: nil, kind: "")
  }
  private var didSave: (String, String) -> Void {
    let openedAt = navigation.revision
    return { kind, name in
      guard available else { return }
      if kind == "env" {
        navigation.search = ""
        if let profile = selectedProfile { workspace.include(name, in: profile) }
      } else {
        navigation.createdProxy(kind, name, openedAt: openedAt)
      }
    }
  }
  private func addProxy(_ kind: String?) {
    if kind == "http" {
      HTTPWindow.open(nil, model: model, saved: didSave)
    } else {
      edit = EditItem(original: nil, kind: kind ?? "")
    }
  }
  private func removeEntry(_ item: Summary) {
    let detail = item.kind == "env"
      ? L("将删除整个密钥条目。请先确认没有 Profile 或 HTTP 代理仍在引用它。",
          "This deletes the entire secret. Check that no profile or HTTP proxy still uses it.")
      : L("将删除 Keychain 条目并关闭关联的全部代理连接。",
          "This deletes the Keychain entry and closes all associated proxy connections.")
    pending = Confirmation(
      title: L("删除 \(item.name)？", "Delete \(item.name)?"), detail: detail,
      request: Request(action: "remove", name: item.name, version: item.version))
  }
  private func placeholder(
    _ title: String, _ detail: String, _ label: String, action: @escaping () -> Void
  ) -> some View {
    VStack(spacing: 12) {
      Image(systemName: current.icon).font(.system(size: 36)).foregroundStyle(.secondary)
      Text(title).font(.title2.bold())
      Text(detail).foregroundStyle(.secondary).multilineTextAlignment(.center)
      Button(label, action: action).buttonStyle(.borderedProminent)
    }.frame(maxWidth: .infinity, maxHeight: .infinity)
  }
  private func stopLocal(_ id: String) {
    pending = Confirmation(
      title: L("停止固定口令连接？", "Stop direct access?"),
      detail: L(
        "将断开使用固定口令的连接。其他会话不受影响。",
        "Clients using saved local credentials will disconnect. Other sessions will stay active."),
      request: Request(action: "revoke", name: id))
  }

  @ViewBuilder private func proxyActions(_ p: Summary) -> some View {
    let active = model.running.first { $0.kind == p.kind && $0.name == p.name }
    Button(L("连接参数", "Connection Settings")) { connection = p }
    if p.access == "session" {
      if let id = active?.fixedSession {
        Button(L("停止直连", "Stop Direct Access")) { stopLocal(id) }
      } else if p.localUsername != nil {
        Menu(L("启动代理", "Start Proxy")) {
          ForEach(ProxyDuration.allCases, id: \.self) { duration in
            Button(duration.label) {
              Task { _ = await model.perform(duration.start(p)) }
            }
          }
        }.fixedSize().disabled(model.busy)
      }
    } else if active == nil {
      Menu(L("启动免密代理", "Start Proxy")) {
        ForEach(ProxyDuration.allCases, id: \.self) { duration in
          Button(duration.label) {
            pending = Confirmation(
              title: L("开启免密代理 \(p.name)？", "Start \(p.name) without a password?"),
              detail: L(
                "\(duration.label)。即使屏幕锁定，其他能连接此端口的本机程序也能使用代理。",
                "\(duration.label). Any local app that can reach this port can use the proxy, even while the screen is locked."),
              request: duration.start(p),
              destructive: false)
          }
        }
      }.fixedSize().disabled(model.busy)
    }
  }

  @ViewBuilder private var content: some View {
    switch current {
    case .secrets:
      if let profile = selectedProfile {
        ProfileDetail(
          original: profile, workspace: workspace, search: $navigation.search, copy: copy,
          allSecrets: { select(.secrets) },
          edit: { edit = $0 },
          rename: { profileName = ProfileNameEdit(original: profile) },
          remove: {
            pending = Confirmation(
              title: L("删除 Profile「\(profile.name)」？", "Delete profile “\(profile.name)”?"),
              detail: L("只删除这个 Profile 及其映射，保留所有密钥条目。",
                        "Only this profile and its mappings will be removed. All secrets will be kept."),
              request: Request(action: "remove-environment", name: profile.name, version: profile.version))
          }
        ).id(profile.version)
      } else {
        SecretLibrary(
          search: search, lastProfile: lastProfile, select: { select(.profile($0)) },
          copy: copy, edit: { edit = $0 }, remove: removeEntry)
      }
    case .audit:
      AuditHistory(search: search)
    case .proxies:
      proxyList
    case .active:
      VStack(spacing: 0) {
        if !model.running.isEmpty {
          HStack {
            Text(Page.active.title).font(.title2.bold())
            Text(String(model.running.count)).foregroundStyle(.secondary)
            Spacer()
            Button(L("全部停止", "Stop All"), role: .destructive) {
              pending = Confirmation(
                title: L("停止所有代理？", "Stop all proxies?"),
                detail: L(
                  "将停止所有运行中的代理，断开连接并撤销全部会话。代理配置会保留。",
                  "All running proxies will stop, all clients will disconnect, and all sessions will end. Saved settings will be kept."
                ),
                request: Request(action: "stop-all"))
            }.disabled(model.busy)
          }.padding()
          Divider()
        }
        activeList
      }
    }
  }

  private var proxyList: some View {
    let kind = searchingProxies ? nil : selection.kind
    let rows = proxyRows.filter { kind == nil || $0.kind == kind }
    let spec = kind.flatMap { proxySpecs[$0] }
    let title = searchingProxies ? L("搜索结果", "Search Results") : spec?.name ?? kind ?? Page.proxies.title
    let running = Set(model.running.map { DashboardSelection.proxy($0.kind, $0.name) })
    let count = rows.filter { running.contains(.proxy($0.kind, $0.name)) }.count
    let add = spec.map { L("新增 \($0.name) 代理", "New \($0.name) Proxy") } ?? L("新增代理", "New Proxy")
    return VStack(spacing: 0) {
      HStack {
        Text(title).font(.title2.bold()).lineLimit(1)
        Text(L("\(rows.count) 个配置 · \(count) 个运行中", "\(rows.count) configured · \(count) running"))
          .font(.callout).foregroundStyle(.secondary).lineLimit(1)
        Spacer()
        Button { addProxy(spec?.id) } label: {
          Label(add, systemImage: "plus")
        }.buttonStyle(.borderedProminent).fixedSize().disabled(model.busy)
      }.padding()
      Divider()
      if rows.isEmpty {
        Text(searchingProxies ? L("没有匹配的代理", "No matching proxies") : L("暂无代理配置", "No saved proxies"))
          .foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
      } else {
        ScrollViewReader { reader in
          ScrollView {
            LazyVStack(spacing: 0) {
              ForEach(rows) { item in
                proxyRow(item)
                  .background(
                    RoundedRectangle(cornerRadius: 9).fill(
                      Color.accentColor.opacity(selection.alias == item.name ? 0.10 : 0))
                  ).id(item.name)
                Divider().padding(.horizontal, 10)
              }
            }.padding(10)
          }
          .onAppear { if let name = selection.alias { reader.scrollTo(name) } }
          .onChange(of: navigation.proxyTarget) { _ in
            if let name = selection.alias { reader.scrollTo(name) }
          }
          .onChange(of: searchingProxies) { if !$0, let name = selection.alias { reader.scrollTo(name) } }
        }
      }
    }
  }

  private func proxyRow(_ p: Summary) -> some View {
    let summary = Button {
      select(.proxy(p.kind, p.name))
    } label: {
      HStack(spacing: 12) {
        Image(systemName: proxySpecs[p.kind]?.icon ?? "network").font(.title2).foregroundStyle(.tint)
        VStack(alignment: .leading, spacing: 6) {
          Text(p.name).font(.headline).lineLimit(1).truncationMode(.middle).help(p.name)
          if p.plaintextUpstream == true {
            Label(L("上游明文", "Plaintext upstream"), systemImage: "lock.open").foregroundStyle(.orange)
          }
          if let detail = HTTPConfig.localizedSummary(p.detail) { Text(detail).font(.callout) }
          let policy = accessLabel(p.access, p.kind, p.localUsername != nil)
          Text("\(proxySpecs[p.kind]?.name ?? p.kind) · \(policy) · 127.0.0.1:\(String(p.port ?? 0))")
            .foregroundStyle(.secondary)
        }
      }.contentShape(Rectangle())
    }.buttonStyle(.plain)
    let more = Group {
      if proxySpecs[p.kind] != nil { Button(L("重命名", "Rename")) { rename = p } }
      Button(L("编辑", "Edit")) {
        if p.kind == "http" {
          HTTPWindow.open(p, model: model)
        } else {
          edit = EditItem(original: p, kind: p.kind)
        }
      }
      Button(role: .destructive) { removeEntry(p) } label: {
        Label(L("删除", "Delete"), systemImage: "trash")
      }
    }
    let primary = Group {
      if proxySpecs[p.kind] != nil { proxyActions(p) }
    }
    let compact = HStack(spacing: 7) {
      primary
      Menu { more } label: {
        Label(L("更多操作", "More Actions"), systemImage: "ellipsis").labelStyle(.iconOnly)
      }.menuIndicator(.hidden)
    }.fixedSize()
    return ViewThatFits(in: .horizontal) {
      HStack {
        summary
        Spacer()
        primary
        more.labelStyle(.iconOnly)
      }
      HStack {
        summary
        Spacer()
        compact
      }
      VStack(alignment: .leading, spacing: 10) {
        summary
        compact.frame(maxWidth: .infinity, alignment: .trailing)
      }
    }.padding(12)
  }

  @ViewBuilder private func copyConnection(_ p: RuntimeInfo) -> some View {
    if ConnectionCommand.supports(p.kind) {
      let saved = model.profiles.first { $0.name == p.name && $0.kind == p.kind }
      let result = Result {
        try ConnectionCommand.make(
          kind: p.kind, name: p.name, port: String(p.port), access: p.access,
          username: saved?.localUsername ?? "", database: saved?.clientDatabase)
      }
      Button(L("复制连接", "Copy Connection")) {
        switch result {
        case .success(let command?): copy(command.text)
        case .success(nil): break
        case .failure(let error): copy(failure: (error as? Failure)?.message)
        }
      }.help(L("复制 SSH 命令、JDBC URL 或 Redis URL，不含密码", "Copy an SSH command, JDBC URL or Redis URL without passwords"))
    }
  }

  @ViewBuilder private var activeList: some View {
    Group {
      let live = model.running.filter {
        matches($0.name, $0.kind, $0.access, fixed: $0.fixedSession != nil)
      }
      if live.isEmpty {
        placeholder(
          search.isEmpty ? L("暂无正在运行的代理", "No running proxies") : L("没有匹配的代理", "No matching proxies"),
          L("也可以通过 mkms run 申请会话。", "You can also start a session with mkms run."),
          L("前往代理配置", "Go to Proxies")
        ) {
          select(.proxies)
        }
      } else {
        List(live) { p in
          HStack(spacing: 14) {
            Image(systemName: "circle.fill").font(.caption).foregroundStyle(.green)
            VStack(alignment: .leading, spacing: 6) {
              HStack {
                Text(p.name).font(.headline)
                if p.recording == true {
                  Circle().fill(.red).frame(width: 7,height: 7).help(L("正在录制","Recording"))
                }
              }
              if let n = p.dropped, n > 0 {
                Text(L("录制异常，丢弃 \(n) 条", "Recording failed · \(n) dropped")).foregroundStyle(.orange)
              }
              if p.hostRejected == true {
                Text(L("SSH 主机密钥校验失败","SSH host key verification failed")).foregroundStyle(.red)
              }
              if let detail = HTTPConfig.localizedSummary(p.detail) {
                Text(L("运行版本", "Version") + " \((p.version ?? "").prefix(8)) · \(detail)").font(.callout)
              }
              let policy = accessLabel(p.access, p.kind, p.fixedSession != nil)
              Text("\(proxySpecs[p.kind]?.name ?? p.kind) · \(policy) · \(connectionCount(p.connections))")
                .foregroundStyle(.secondary)
              Text(launchInfo(p)).font(.caption).foregroundStyle(.secondary)
              if p.debugMode == .basic || p.debugMode == .detail {
                Text(p.debugMode == .detail
                  ? L("正在记录 SQL 和结果片段", "Logging SQL and result snippets")
                  : L("正在记录连接日志", "Logging connections"))
                  .font(.caption).foregroundStyle(.orange)
              }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 6) {
              Text("127.0.0.1:\(String(p.port))").monospaced()
              if p.untilShutdown == true {
                Text(L("持续运行", "Continuous")).foregroundStyle(.secondary)
              }
              if p.expires > 0 {
                let expiry = Date(timeIntervalSince1970: Double(p.expires)).formatted(
                  date: .omitted, time: .standard)
                Text(L("最早到期 \(expiry)", "First expiry \(expiry)")).foregroundStyle(.secondary)
              }
            }
            Button(L("复制地址", "Copy Address")) { copy("127.0.0.1:\(p.port)") }
            copyConnection(p)
            Button {
              diagnostics = p
            } label: {
              Label(L("调试日志", "Debug Log"), systemImage: "terminal")
            }.labelStyle(.iconOnly).disabled(model.needsServiceUpdate || model.busy)
              .help(L("调试日志", "Debug Log"))
            Menu(L("管理", "Manage")) {
              if p.kind == "http", let item = model.profiles.first(where: { $0.name == p.name }) {
                Button(L("查看配置", "View Settings")) { HTTPWindow.open(item, model: model) }
              }
              if let id = p.fixedSession {
                Button(L("停止固定口令连接", "Stop Direct Access")) { stopLocal(id) }
              }
              ForEach(p.sessions.filter { $0 != p.fixedSession }, id: \.self) { s in
                Button(L("撤销会话 \(s.prefix(8))", "Revoke Session \(s.prefix(8))")) {
                  pending = Confirmation(
                    title: L("撤销该会话？", "Revoke this session?"),
                    detail: L("仅断开此会话的连接。", "Only clients in this session will disconnect."),
                    request: Request(action: "revoke", name: s))
                }
              }
              Button(L("停止代理", "Stop Proxy"), role: .destructive) {
                pending = Confirmation(
                  title: L("停止 \(p.name)？", "Stop \(p.name)?"),
                  detail: L(
                    "将断开 \(p.connections) 条连接并撤销 \(p.sessions.count) 个会话，保留配置。",
                    "This closes \(connectionCount(p.connections)) and revokes \(sessionCount(p.sessions.count)). Your settings are kept."),
                  request: Request(action: "stop", name: p.id))
              }
            }.fixedSize()
          }.padding(.vertical, 10)
        }
      }
    }
  }
}
