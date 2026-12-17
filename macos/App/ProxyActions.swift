import SwiftUI

enum ProxyDuration: CaseIterable {
  case halfHour, hour, eightHours, untilShutdown

  var label: String {
    switch self {
    case .halfHour: return L("30 分钟", "30 minutes")
    case .hour: return L("1 小时", "1 hour")
    case .eightHours: return L("8 小时", "8 hours")
    case .untilShutdown: return L("持续运行至关机", "Run until shutdown")
    }
  }

  func start(_ proxy: Summary) -> Request {
    var request = proxy.access == "loopback"
      ? Request(action: "start", access: "loopback", names: [proxy.name])
      : Request(action: "start-local", name: proxy.name, version: proxy.version)
    switch self {
    case .halfHour: request.ttl = 1800
    case .hour: request.ttl = 3600
    case .eightHours: request.ttl = 28800
    case .untilShutdown: request.untilShutdown = true
    }
    return request
  }
}

struct RenameProxySheet: View {
  let proxy: Summary
  let onRenamed: (String) -> Void
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var name: String
  @State private var saving = false
  @State private var failure: String?
  @FocusState private var focused: Bool

  init(proxy: Summary, onRenamed: @escaping (String) -> Void = { _ in }) {
    self.proxy = proxy
    self.onRenamed = onRenamed
    _name = State(initialValue: proxy.name)
  }

  private var issue: String? {
    if model.running.contains(where: { $0.name == proxy.name }) {
      return L("请先停止代理再重命名。", "Stop the proxy before renaming it.")
    }
    return EditItem(original: proxy, kind: proxy.kind).aliasIssue(name, profiles: model.profiles)
  }

  private func save() {
    guard !saving, issue == nil, name != proxy.name else { return }
    let request = Request(action: "rename-proxy", name: proxy.name, version: proxy.version, newName: name)
    saving = true
    failure = nil
    Task {
      defer { saving = false }
      if await model.perform(request) {
        onRenamed(request.newName ?? proxy.name)
        dismiss()
      } else {
        failure = model.failure
        model.failure = nil
      }
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(L("重命名代理", "Rename Proxy")).font(.title2.bold())
      LabeledContent(L("当前别名", "Current Alias"), value: proxy.name)
      TextField(L("新别名", "New Alias"), text: $name)
        .focused($focused).disabled(saving)
        .onChange(of: name) { _ in failure = nil }
      Text(proxy.group?.isEmpty == false
        ? L("改名后，请更新客户端的 X-KMS-App、proxy:// 引用和项目配置。",
            "Update X-KMS-App, proxy:// references and project files after renaming.")
        : L("改名后，请更新项目配置和命令中的 proxy:// 引用。",
            "Update proxy:// references in your project files and commands after renaming."))
        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      if let problem = issue ?? failure {
        Text(problem).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
      }
      HStack {
        Spacer()
        Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(saving)
        Button(L("重命名", "Rename")) { save() }
          .keyboardShortcut(.defaultAction)
          .disabled(name == proxy.name || issue != nil || saving)
      }
    }
    .padding(20).frame(width: 430)
    .onAppear { focused = true }
    .interactiveDismissDisabled(saving)
  }
}
