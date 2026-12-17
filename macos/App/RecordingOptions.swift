import SwiftUI

struct RecordingOptions: View {
  let kind: String
  @Binding var enabled: Bool
  @Binding var settings: CaptureSettings

  private func choose() {
    let panel = NSOpenPanel()
    panel.canChooseDirectories = true
    panel.canChooseFiles = false
    panel.canCreateDirectories = true
    panel.allowsMultipleSelection = false
    if panel.runModal() == .OK, let url = panel.url { settings.root = url.path }
  }

  var body: some View {
    Section(L("业务载荷", "Payloads")) {
      Toggle(L("录制到本机", "Record locally"), isOn: $enabled)
      if enabled {
        HStack {
          Text(settings.root.isEmpty ? L("尚未选择目录", "No folder selected") : settings.root)
            .lineLimit(1).truncationMode(.middle).help(settings.root)
          Spacer()
          Button(L("选择目录…", "Choose Folder…"), action: choose)
        }
        Text(
          L(
            "文件可能包含隐私和未知密码。已知凭据会被遮盖，锁屏后录制继续。",
            "Files may include private data and unknown passwords. Known credentials are masked. Recording continues during screen lock."
          )
        )
        .foregroundStyle(.secondary)
        if kind == "ssh" {
          Toggle(
            L("额外录制终端输入（可能含盲打密码）", "Include terminal input (may contain hidden passwords)"),
            isOn: $settings.input
          ).foregroundStyle(.orange)
        } else {
          Toggle(L("同时记录响应内容", "Include response payloads"), isOn: $settings.responses)
          if kind == "s3" || kind == "aliyun-oss" {
            Toggle(L("包含对象实体", "Include object data"), isOn: $settings.objects)
          }
        }
        Picker(L("写入策略", "Write policy"), selection: $settings.mode) {
          Text(L("异步 · 繁忙时丢弃", "Async · Drop on overload")).tag("async")
          Text(L("严格 · 失败即停止", "Sync · Stop on failure")).tag("sync")
        }
        if settings.mode == "sync" {
          Text(
            L(
              "写入失败会中断后续转发，已发送的数据无法撤回。",
              "Write failures stop forwarding. Data already sent cannot be recalled.")
          ).foregroundStyle(.secondary)
        }
        TextField(
          L("单条上限（字节）", "Payload limit (bytes)"), value: $settings.maxPayloadBytes, format: .number)
        if ["http", "s3", "aliyun-oss"].contains(kind) {
          TextField(
            L("正文上限（字节）", "Body limit (bytes)"), value: $settings.maxBodyBytes, format: .number)
        }
        TextField(L("单文件（MiB）", "File size (MiB)"), value: $settings.fileMiB, format: .number)
        TextField(L("代理总容量（MiB）", "Proxy quota (MiB)"), value: $settings.quotaMiB, format: .number)
        TextField(L("保留天数", "Days to keep"), value: $settings.days, format: .number)
        Toggle(L("滚动时压缩为 .gz", "Compress rotated files as .gz"), isOn: $settings.compress)
      }
    }
  }
}

struct AuditHistory: View {
  @EnvironmentObject private var model: Manager
  let search: String
  @State private var rows = [AuditEntry]()
  @State private var problem: String?
  @State private var confirm = false
  @State private var busy = false

  private func load(_ clear: Bool = false) async {
    guard !busy else { return }
    busy = true
    defer { busy = false }
    do {
      rows = try await model.audit(clear: clear)
      problem = nil
    } catch { problem = (error as? Failure)?.message }
  }

  var body: some View {
    let results = rows.filter { row in
      search.isEmpty
        || [
          row.alias, row.kind, row.code.rawValue, row.caller?.executable ?? "",
          row.caller?.identifier ?? "", row.caller?.team ?? "", String(row.caller?.pid ?? 0),
        ]
        .contains { $0.localizedCaseInsensitiveContains(search) }
    }
    VStack(alignment: .leading, spacing: 0) {
      HStack {
        Text(Page.audit.title).font(.title2.bold())
        Text(String(results.count)).foregroundStyle(.secondary)
        Spacer()
        Button(L("重新载入", "Reload")) { Task { await load() } }
        Button(L("清空记录", "Clear Records"), role: .destructive) { confirm = true }
          .confirmationDialog(
            L("清空授权记录？业务录制文件会保留。", "Clear authorization history? Payload files are kept."),
            isPresented: $confirm
          ) {
            Button(L("清空", "Clear"), role: .destructive) { Task { await load(true) } }
          }
      }.padding().disabled(busy)
      Divider()
      if let problem { Text(problem).foregroundStyle(.red).padding() }
      List(results) { entry in
        VStack(alignment: .leading, spacing: 5) {
          HStack {
            Image(systemName: entry.success ? "checkmark.circle" : "exclamationmark.triangle")
              .foregroundStyle(entry.success ? Color.secondary : Color.orange)
            Text(entry.alias).bold()
            Text(entry.kind)
            Spacer()
            Text(entry.time.formatted(date: .abbreviated, time: .standard)).foregroundStyle(
              .secondary)
          }
          Text(entry.code.rawValue + (entry.count > 1 ? " × \(entry.count)" : "")).monospaced()
          if let caller = entry.caller {
            Text("\(caller.executable) · PID \(caller.pid)").lineLimit(2).truncationMode(.middle)
            Text("\(caller.team)  \(caller.identifier)").foregroundStyle(.secondary)
          }
          if let mode = entry.access {
            Text(mode + (entry.expires.map { " · " + $0.formatted() } ?? "")).foregroundStyle(
              .secondary)
          }
        }.font(.callout).padding(.vertical, 6).textSelection(.enabled)
      }
    }.task { await load() }
  }
}
