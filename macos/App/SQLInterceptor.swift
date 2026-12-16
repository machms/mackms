import CryptoKit
import SwiftUI

// Only an explicitly selected file and its digest cross the service boundary.
// Editing a file must never implicitly authorize a new version of the policy.
struct SQLInterceptor: Equatable {
  let file: String
  let digest: String
  static let directory = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/MacKMS/Interceptors/trino", isDirectory: true)

  static func valid(_ file: String) -> Bool {
    file.range(of: #"^[A-Za-z0-9_-]{1,64}\.py\z"#, options: .regularExpression) != nil
  }

  static func read(_ file: String, in folder: URL = directory) throws -> Self {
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
          String(data: bytes, encoding: .utf8) != nil else { throw invalid }
    return Self(file: file, digest: SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined())
  }

  static func createDirectory() throws {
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
  @State private var files: [String] = []
  @State private var changed = false
  @State private var issue: String?

  private func update(_ action: () throws -> Void) {
    issue = nil
    do { try action() } catch {
      issue = (error as? Failure)?.message ?? L("无法访问脚本目录。", "Cannot access the script directory.")
    }
  }

  private func refresh() {
    let paths = (try? FileManager.default.contentsOfDirectory(atPath: SQLInterceptor.directory.path)) ?? []
    files = paths.filter(SQLInterceptor.valid).sorted()
    changed = false
    update {
      if let selected {
        if !files.contains(selected.file) { files.append(selected.file) }
        changed = try SQLInterceptor.read(selected.file) != selected
      }
    }
  }

  private func choose(_ file: String) {
    update {
      selected = file.isEmpty ? nil : try SQLInterceptor.read(file)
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
    Section(L("SQL 拦截", "SQL Interception")) {
      Picker(L("Python 脚本", "Python Script"), selection: Binding(
        get: { selected?.file ?? "" }, set: choose
      )) {
        Text(L("关闭", "Off")).tag("")
        ForEach(files, id: \.self) { Text($0).tag($0) }
      }
      HStack {
        Menu(L("创建示例", "Create Example")) {
          Button(L("只读查询", "Read Only")) { example("read_only.py") }
          Button(L("库表白名单", "Schema and Table Allowlist")) { example("allowlist.py") }
        }.fixedSize()
        Button(L("打开脚本目录", "Open Scripts Folder")) {
          update {
            try SQLInterceptor.createDirectory()
            NSWorkspace.shared.open(SQLInterceptor.directory)
          }
        }
        Spacer()
        Button(L("刷新", "Refresh"), action: refresh)
      }
      if let issue {
        Text(issue).foregroundStyle(.red)
      } else if let selected {
        if changed {
          HStack {
            Text(L("脚本已修改，请核对后重新载入。", "Script changed. Review it before reloading."))
              .foregroundStyle(.orange)
            Spacer()
            Button(L("载入修改", "Reload Changes")) { choose(selected.file) }
          }
        } else {
          Text(L("脚本可读取 SQL。解析或执行失败时拒绝请求。",
                 "The script can read SQL. Parsing or script failures block the request."))
            .foregroundStyle(.secondary)
        }
      }
    }
    .onAppear(perform: refresh)
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refresh() }
  }
}
