import CryptoKit
import SwiftUI

// Only an explicitly selected file and its digest cross the service boundary.
// Editing a file must never implicitly authorize a new version of the policy.
struct SQLInterceptor: Equatable {
  let file: String
  let digest: String
  static let directory = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/MacKMS/Interceptors/trino", isDirectory: true)

  static func folder(_ kind: String) -> URL {
    directory.deletingLastPathComponent().appendingPathComponent(kind, isDirectory: true)
  }

  static func valid(_ file: String) -> Bool {
    file.range(of: #"^[A-Za-z0-9_-]{1,64}\.py\z"#, options: .regularExpression) != nil
  }

  static func read(_ file: String, in folder: URL = directory) throws -> Self {
    try snapshot(file, in: folder).selection
  }

  // Review and select the exact same bytes, even if a draft is replaced while the sheet is open.
  struct Snapshot: Identifiable {
    let selection: SQLInterceptor
    let source: String
    var id: String { selection.digest }
  }

  static func snapshot(_ file: String, in folder: URL = directory) throws -> Snapshot {
    let invalid = Failure(L(
      "请检查脚本路径和权限。脚本必须是 64 KiB 以内的 UTF-8 普通文件。",
      "Check the path and permissions. Use a regular UTF-8 file up to 64 KiB."))
    guard valid(file) else { throw invalid }
    let fd = open(folder.appendingPathComponent(file).path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK)
    guard fd >= 0 else { throw invalid }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? handle.close() }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
          info.st_nlink == 1, info.st_mode & 0o022 == 0, (1...65536).contains(info.st_size),
          let bytes = try? handle.read(upToCount: 65537), bytes.count == info.st_size,
          let source = String(data: bytes, encoding: .utf8) else { throw invalid }
    let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    return Snapshot(selection: Self(file: file, digest: digest), source: source)
  }

  static func createDirectory(_ directory: URL = Self.directory) throws {
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let fd = open(directory.path, O_DIRECTORY | O_NOFOLLOW_ANY | O_RDONLY)
    guard fd >= 0 else { throw Failure(L("脚本目录无效。", "Invalid script directory.")) }
    close(fd)
  }

  static func createExample(_ name: String) throws -> Self {
    try createDirectory()
    guard valid(name),
      let url = Bundle.main.url(forResource: name, withExtension: nil, subdirectory: "Interceptors")
    else { throw Failure(L("找不到示例脚本。", "Example script not found.")) }
    let bytes = try Data(contentsOf: url)
    let target = directory.appendingPathComponent(name)
    let fd = open(target.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW_ANY, 0o600)
    guard fd >= 0 else {
      throw Failure(L("无法创建示例，请检查同名文件和目录权限。",
                      "Could not create the example. Check for an existing file and folder permissions."))
    }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try handle.write(contentsOf: bytes)
    try handle.close()
    return Self(file: name, digest: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined())
  }
}

struct SQLInterceptorPicker: View {
  @Binding var selected: SQLInterceptor?
  var kind = "trino"
  private var folder: URL { SQLInterceptor.folder(kind) }
  @State private var files: [String] = []
  @State private var changed = false
  @State private var issue: String?
  @State private var showMCP = false
  @State private var review: SQLInterceptor.Snapshot?

  private func update(_ action: () throws -> Void) {
    issue = nil
    do { try action() } catch {
      issue = (error as? Failure)?.message ?? L("无法访问脚本目录。", "Cannot access the script directory.")
    }
  }

  private func refresh() {
    let paths = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
    files = paths.filter(SQLInterceptor.valid).sorted()
    changed = false
    update {
      if let selected {
        if !files.contains(selected.file) { files.append(selected.file) }
        changed = try SQLInterceptor.read(selected.file, in: folder) != selected
      }
    }
  }

  private func choose(_ file: String) {
    update {
      selected = file.isEmpty ? nil : try SQLInterceptor.read(file, in: folder)
      changed = false
    }
  }

  private func example(_ file: String) {
    update {
      selected = try SQLInterceptor.createExample(file)
      refresh()
    }
  }

  var body: some View {
    Section(kind == "ssh" ? L("命令拦截","Command Interception") : L("SQL 拦截", "SQL Interception")) {
      Picker(L("Python 脚本", "Python Script"), selection: Binding(
        get: { selected?.file ?? "" }, set: choose
      )) {
        Text(L("关闭", "Off")).tag("")
        ForEach(files, id: \.self) { Text($0).tag($0) }
      }
      HStack {
        if kind == "trino" { Menu(L("创建示例", "Create Example")) {
          Button(L("只读查询", "Read Only")) { example("read_only.py") }
          Button(L("库表白名单", "Schema and Table Allowlist")) { example("allowlist.py") }
        }.fixedSize() }
        Button(L("打开脚本目录", "Open Folder")) {
          update {
            try SQLInterceptor.createDirectory(folder)
            NSWorkspace.shared.open(folder)
          }
        }
        if kind == "trino" {
          Button("MCP…") { showMCP = true }
            .help(L("用 Agent 编写和测试脚本", "Write and test scripts with your agent"))
        }
        Spacer()
        Button(L("刷新", "Refresh"), action: refresh)
      }
      if let issue {
        Text(issue).foregroundStyle(.red)
      } else if let selected {
        HStack {
          if changed {
            Text(L("脚本已修改，请核对后重新载入。", "Script changed. Review it before reloading."))
              .foregroundStyle(.orange)
          } else {
            Text(kind == "ssh" ? L("脚本检查 exec 命令，执行失败时拒绝请求。","Scripts check exec requests and fail closed.") : L("脚本可读取 SQL。解析或执行失败时拒绝请求。",
                   "The script can read SQL. Parsing or script failures block the request."))
              .foregroundStyle(.secondary)
          }
          Spacer()
          Button(changed ? L("载入修改…", "Reload Changes…") : L("查看脚本", "View Script")) {
            update { review = try SQLInterceptor.snapshot(selected.file, in: folder) }
          }
          .fixedSize()
        }
      }
    }
    .onAppear(perform: refresh)
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refresh() }
    .sheet(isPresented: $showMCP) { MCPIntegration(asSheet: true) }
    .sheet(item: $review, onDismiss: refresh) { snapshot in
      SQLInterceptorReview(snapshot: snapshot, selected: $selected)
    }
  }
}

struct SQLInterceptorReview: View {
  let snapshot: SQLInterceptor.Snapshot
  @Binding var selected: SQLInterceptor?
  @Environment(\.dismiss) private var dismiss

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(verbatim: snapshot.selection.file).font(.title2.bold())
      ScrollView {
        Text(verbatim: snapshot.source)
          .font(.system(.body, design: .monospaced)).textSelection(.enabled)
          .frame(maxWidth: .infinity, alignment: .leading)
      }
      .padding(12).background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
      Text(verbatim: "SHA-256  " + snapshot.selection.digest)
        .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
      HStack {
        Spacer()
        if snapshot.selection != selected {
          Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
          Button(L("载入修改", "Reload Changes")) {
            selected = snapshot.selection
            dismiss()
          }.keyboardShortcut(.defaultAction)
        } else {
          Button(L("完成", "Done")) { dismiss() }.keyboardShortcut(.cancelAction)
        }
      }
    }.padding(20).frame(width: 600, height: 420)
  }
}
