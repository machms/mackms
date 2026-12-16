import SwiftUI

struct MCPIntegration: View {
  private struct Server: Encodable {
    let command: String
    let args = ["mcp"]
  }

  let command: String
  let configuration: String?
  private let asSheet: Bool
  @Environment(\.dismiss) private var dismiss
  @State private var copied: String?

  init(bundle: URL = Bundle.main.bundleURL, asSheet: Bool = false) {
    self.asSheet = asSheet
    command = bundle.appendingPathComponent("Contents/Helpers/mkms").path
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    let servers = ["mackms": Server(command: command)]
    configuration = (try? encoder.encode(["mcpServers": servers])).map { String(decoding: $0, as: UTF8.self) }
  }

  private func copy(_ text: String) {
    NSPasteboard.general.clearContents()
    if NSPasteboard.general.setString(text, forType: .string) { copied = text }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(L("MCP 集成", "MCP Integration")).font(.title2.bold())
      Text(L("将以下配置添加到 Agent 的 MCP 设置，让它编写 Trino 拦截脚本。MacKMS 在本机用模拟 SQL 测试脚本，只另存新文件。",
             "Add this configuration to your agent’s MCP settings to let it write Trino interceptors. MacKMS tests them locally using sample SQL and saves each as a new file."))
        .fixedSize(horizontal: false, vertical: true)
      if let configuration {
        ScrollView {
          Text(verbatim: configuration)
            .font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(12).frame(height: 200)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
      } else {
        Text(L("无法生成 MCP 配置。", "Could not generate the MCP configuration.")).foregroundStyle(.red)
      }
      Text(L("在 Trino 代理的「连接参数 → SQL 拦截」中选择并核对脚本，保存后重启代理即可生效。",
             "In the Trino proxy’s Connection Settings → SQL Interception, select and review the script, then save and restart the proxy."))
        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      HStack {
        Button(copied == command ? L("已复制路径", "Path Copied") : L("复制 mkms 路径", "Copy mkms Path")) {
          copy(command)
        }
        Spacer()
        if asSheet {
          Button(L("完成", "Done")) { dismiss() }.keyboardShortcut(.cancelAction)
        }
        if let configuration {
          Button(copied == configuration ? L("已复制配置", "Configuration Copied") : L("复制配置", "Copy Configuration")) {
            copy(configuration)
          }.keyboardShortcut(.defaultAction)
        }
      }
    }
    .padding(20).frame(width: 580)
    .task(id: copied) {
      guard copied != nil else { return }
      try? await Task.sleep(nanoseconds: 2_000_000_000)
      if !Task.isCancelled { copied = nil }
    }
  }
}
