import SwiftUI

struct DebugLogSheet: View {
  let proxy: RuntimeInfo
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var snapshot = DebugSnapshot(mode: .off, lines: [])
  @State private var command: DebugCommand?
  @State private var confirmDetail = false
  @State private var failure: String?
  @State private var follow = true

  private var available: Bool {
    model.connected && !model.locked && model.running.contains { $0.id == proxy.id }
  }

  private func update(_ action: DebugCommand) async {
    do {
      snapshot = try await model.debug(proxy.id, command: action)
      failure = nil
    } catch {
      guard !Task.isCancelled else { return }
      if action == .read { snapshot = DebugSnapshot(mode: snapshot.mode, lines: []) }
      failure = (error as? Failure)?.message ?? L("无法读取调试日志。", "Could not read the debug log.")
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack {
        Text(L("调试日志", "Debug Log")).font(.title2.bold())
        Text(verbatim: proxy.name).foregroundStyle(.secondary).lineLimit(1)
        Spacer()
        Picker(L("记录内容", "Log Level"), selection: Binding(
          get: { snapshot.mode },
          set: { mode in
            if mode == .detail { confirmDetail = true }
            else { command = mode }
          })
        ) {
          Text(L("关闭", "Off")).tag(DebugCommand.off)
          Text(L("连接与转发", "Connections")).tag(DebugCommand.basic)
          if proxy.kind == "trino" { Text(L("含 SQL 和结果", "Include SQL & Results")).tag(DebugCommand.detail) }
        }.pickerStyle(.segmented).labelsHidden().fixedSize().disabled(command != nil)
          .alert(L("记录 SQL 和结果片段？", "Log SQL and result snippets?"), isPresented: $confirmDetail) {
            Button(L("取消", "Cancel"), role: .cancel) {}
            Button(L("开启详细日志", "Enable Detailed Log")) { command = .detail }
          } message: {
            Text(L("此代理所有会话的 SQL 和结果片段可能包含敏感数据。关闭窗口后仍会记录。",
                   "SQL and result snippets from all sessions on this proxy may contain sensitive data. Logging continues after you close this window."))
          }
      }
      Text(L("日志只保留在内存中。切换模式、锁屏或停止代理会清空日志。",
             "Logs stay in memory. Switching modes, locking the screen or stopping the proxy clears them."))
        .font(.callout).foregroundStyle(.secondary)
      ScrollViewReader { reader in
        ScrollView {
          Text(verbatim: snapshot.lines.joined(separator: "\n"))
            .font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
          Color.clear.frame(height: 1).id("end")
        }
        .padding(10).background(.background, in: RoundedRectangle(cornerRadius: 6))
        .overlay {
          if snapshot.lines.isEmpty && failure == nil {
            Text(snapshot.mode == .off ? L("调试日志已关闭", "Logging is off") : L("等待连接或请求…", "Waiting for traffic…"))
              .foregroundStyle(.secondary)
          }
        }
        .onChange(of: snapshot.lines.last) { _ in
          if follow { reader.scrollTo("end", anchor: .bottom) }
        }
        .onChange(of: follow) { if $0 { reader.scrollTo("end", anchor: .bottom) } }
      }
      if let failure {
        HStack {
          Text(failure).foregroundStyle(.red)
          Button(L("刷新", "Refresh")) { command = .read }.disabled(command != nil)
        }
      }
      HStack {
        Toggle(L("跟随最新日志", "Follow Latest"), isOn: $follow)
        Spacer()
        Button(L("清空", "Clear")) { command = .clear }
          .disabled(command != nil || snapshot.lines.isEmpty)
        Button(L("完成", "Done")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(command != nil)
      }
    }
    .padding(20).frame(width: 720, height: 460)
    .interactiveDismissDisabled(command != nil)
    .onChange(of: available) { if !$0 { dismiss() } }
    .onDisappear { snapshot = DebugSnapshot(mode: .off, lines: []) }
    // User commands supersede pending reads, including a late pre-clear snapshot.
    .task(id: command) {
      if let action = command {
        await update(action)
        command = nil
        return
      }
      while !Task.isCancelled && available && failure == nil {
        await update(.read)
        try? await Task.sleep(nanoseconds: 1_000_000_000)
      }
    }
  }
}
