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
  private let writer: DispatchQueue
  private let capacity = DispatchSemaphore(value: 1024)
  private let state = NSLock()
  private var overflow = false
  private let limit: Int
  private var failed = false
  init(
    folder: URL = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/MacKMS/Audit"), limit: Int = 2 << 20,
    writer: DispatchQueue = DispatchQueue(label: "kms.audit")
  ) {
    self.folder = folder
    self.writer = writer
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
      success: ![.denied, .failed, .hostFailed, .declined, .confirmationExpired, .deliveryFailed, .sshDenied].contains(code))
    // A blocked filesystem must not stall revocation or grow an unbounded queue.
    guard capacity.wait(timeout: .now()) == .success else {
      state.withLock { overflow = true }
      return
    }
    writer.async { [self] in
      defer { capacity.signal() }
      append(item)
    }
  }

  func flush() { writer.sync {} }

  private func append(_ item: AuditEntry) {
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
    try writer.sync { try load() }
  }

  private func load() throws -> [AuditEntry] {
    if failed || state.withLock({ overflow }) { throw unavailable }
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

  // Establish FIFO order during authorization, then wait outside the
  // service state lock. Recheck the generation when the writer catches up.
  func enqueueClear(validate: @escaping () throws -> Void) -> () throws -> Void {
    var failure: Error?
    let task = DispatchWorkItem { [self] in
      do {
        try validate()
        try erase()
      } catch { failure = error }
    }
    writer.async(execute: task)
    return {
      task.wait()
      if let failure { throw failure }
    }
  }

  private func erase() throws {
    let fd = try directory()
    defer { close(fd) }
    for path in [current, previous] {
      guard unlinkat(fd, path, 0) == 0 || errno == ENOENT else { throw unavailable }
    }
    failed = false
    state.withLock { overflow = false }
  }
}
