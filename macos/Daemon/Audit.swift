import Foundation
import Security

extension AuditCaller {
  @TaskLocal static var current: AuditCaller?

  static func process(_ pid: pid_t) -> Self {
    var caller = Self(pid: pid)
    var code: SecCode?
    var binary: SecStaticCode?
    var path: CFURL?
    var attributes: CFDictionary?
    guard
      SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code)
        == errSecSuccess,
      let code, SecCodeCopyStaticCode(code, [], &binary) == errSecSuccess, let binary
    else { return caller }
    if SecCodeCopyPath(binary, [], &path) == errSecSuccess, let path {
      caller.executable = (path as URL).path
    }
    if SecCodeCopySigningInformation(
      binary, SecCSFlags(rawValue: kSecCSSigningInformation), &attributes) == errSecSuccess,
      let info = attributes as? [CFString: Any]
    {
      caller.team = info[kSecCodeInfoTeamIdentifier] as? String ?? ""
      caller.identifier = info[kSecCodeInfoIdentifier] as? String ?? ""
      if let executable = info[kSecCodeInfoMainExecutable] as? URL {
        caller.executable = executable.path
      }
    }
    return caller
  }
}

// Only typed metadata enters this ledger. Never serialize an IPC request,
// profile values, an error string, an address or the process argument list.
final class AuditLedger {
  private let folder: URL
  private let lock = NSLock()
  private let limit: Int
  private var failed = false
  init(
    folder: URL = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/MacKMS/Audit"), limit: Int = 2 << 20
  ) {
    self.folder = folder
    self.limit = limit
  }

  private func openFile(_ name: String, write: Bool) throws -> FileHandle? {
    let fd = open(
      folder.appendingPathComponent(name).path,
      (write ? O_APPEND | O_WRONLY | O_CREAT : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW_ANY | O_NONBLOCK,
      0o600)
    if fd == -1 && errno == ENOENT && !write { return nil }
    guard fd >= 0 else { throw unavailable }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var s = stat()
    guard fstat(fd, &s) == 0, s.st_mode & S_IFMT == S_IFREG, s.st_uid == geteuid(), s.st_nlink == 1,
      s.st_mode & 0o777 == 0o600
    else { throw unavailable }
    return file
  }

  private let current = "events.jsonl", previous = "events.1.jsonl"
  private var unavailable: Failure {
    Failure(L("审计文件不可用，请检查目录和权限。", "Check audit directory permissions."))
  }

  private func directory() throws -> Int32 {
    try FileManager.default.createDirectory(
      at: folder, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
    let fd = open(folder.path, O_DIRECTORY | O_NOFOLLOW_ANY | O_RDONLY | O_CLOEXEC)
    var s = stat()
    guard fd >= 0, fstat(fd, &s) == 0, s.st_uid == geteuid(), s.st_mode & 0o777 == 0o700
    else {
      if fd >= 0 { close(fd) }
      throw unavailable
    }
    return fd
  }

  func record(
    _ code: AuditCode, _ entry: Summary, caller: AuditCaller? = AuditCaller.current,
    expires: Date? = nil, count: Int = 1
  ) {
    let item = AuditEntry(
      id: UUID(), time: Date(), code: code, alias: entry.name, kind: entry.kind,
      caller: caller, access: entry.access, expires: expires, count: count,
      success: ![.denied, .failed, .hostFailed, .declined].contains(code))
    lock.lock()
    defer { lock.unlock() }
    do {
      var data = try JSONEncoder().encode(item)
      data.append(10)
      let dir = try directory()
      defer { close(dir) }
      guard var file = try openFile(current, write: true) else { throw unavailable }
      defer { try? file.close() }
      if try file.seekToEnd() + UInt64(data.count) > UInt64(limit) {
        try file.close()
        guard renameat(dir, current, dir, previous) == 0,
          let fresh = try openFile(current, write: true)
        else { throw unavailable }
        file = fresh
      }
      try file.write(contentsOf: data)
    } catch { failed = true }
  }

  func read() throws -> [AuditEntry] {
    lock.lock()
    defer { lock.unlock() }
    if failed { throw unavailable }
    var events = [AuditEntry]()
    for path in [current, previous] {
      guard let file = try openFile(path, write: false) else { continue }
      defer { try? file.close() }
      let data = try file.read(upToCount: limit + 8192) ?? Data()
      let decoder = JSONDecoder()
      events += data.split(separator: 10).reversed().compactMap {
        try? decoder.decode(AuditEntry.self, from: $0)
      }
    }
    return events
  }

  func clear() throws {
    lock.lock()
    defer { lock.unlock() }
    let fd = try directory()
    defer { close(fd) }
    for path in [current, previous] {
      guard unlinkat(fd, path, 0) == 0 || errno == ENOENT else { throw unavailable }
    }
    failed = false
  }
}
