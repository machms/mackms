import Foundation

struct CaptureSettings: Codable, Equatable {
  var root = ""
  var mode = "async"
  var responses = false
  var objects = false
  var input = false
  var compress = false
  var maxPayloadBytes = 64 * 1024
  var maxBodyBytes = 64 * 1024
  var fileMiB = 50
  var quotaMiB = 1024
  var days = 7
  var device: UInt64?
  var inode: UInt64?

  static func supports(_ kind: String) -> Bool {
    ["mysql", "trino", "http", "redis", "s3", "aliyun-oss", "ssh"].contains(kind)
  }

  func verified(for kind: String) throws -> Self {
    let parts = root.split(separator: "/", omittingEmptySubsequences: false)
    let invalid = Failure(
      L(
        "请检查录制目录和容量设置。需选择本人拥有、禁止其他用户写入且不含符号链接的本地目录。",
        "Check capture limits and select a local directory you own, with no symbolic links or write access for others."
      ))
    guard Self.supports(kind), ["sync", "async"].contains(mode),
      !objects || ["s3", "aliyun-oss"].contains(kind), !input || kind == "ssh",
      (256...1_048_576).contains(maxPayloadBytes), (256...1_048_576).contains(maxBodyBytes),
      (1...1024).contains(fileMiB), (fileMiB...102400).contains(quotaMiB),
      (1...3650).contains(days),
      parts.count > 1, parts.first == "", root.utf8.count <= 1024,
      root.rangeOfCharacter(from: .controlCharacters) == nil,
      ![
        "system", "library", "applications", "usr", "bin", "sbin", "var", "dev", "etc", "cores",
        "opt",
      ].contains(parts[1].lowercased()),
      parts.dropFirst().allSatisfy({
        !$0.isEmpty && $0 != "." && $0 != ".." && !$0.lowercased().hasSuffix(".app")
      })
    else { throw invalid }
    let fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
    guard fd >= 0 else { throw invalid }
    defer { close(fd) }
    var info = stat()
    var fs = statfs()
    guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o022 == 0,
      fstatfs(fd, &fs) == 0, fs.f_flags & UInt32(MNT_LOCAL) != 0, access(root, W_OK) == 0
    else { throw invalid }
    var result = self
    result.device = UInt64(bitPattern: Int64(info.st_dev))
    result.inode = info.st_ino
    return result
  }
}

enum AuditCode: String, Codable {
  case approved = "secret.inject.approved"
  case denied = "secret.inject.denied"
  case created = "proxy.grant.created"
  case revoked = "proxy.grant.revoked"
  case expired = "proxy.grant.expired"
  case failed = "proxy.local_auth_failed"
  case hostFailed = "ssh.host_key_rejected"
  case modified = "vault.entry.modified"
  case deleted = "vault.entry.deleted"
  case confirmed = "proxy.operation.approved"
  case declined = "proxy.operation.denied"
  case confirmationExpired = "proxy.operation.expired"
  case deliveryFailed = "proxy.operation.delivery_failed"
  case sshDenied = "ssh.grant.denied"
  case capture = "payload_capture.config_changed"
}

struct AuditCaller: Codable {
  let pid: pid_t
  var executable = ""
  var team = ""
  var identifier = ""
}

struct AuditEntry: Codable, Identifiable {
  let id: UUID
  let time: Date
  let code: AuditCode
  let alias: String
  let kind: String
  let caller: AuditCaller?
  let access: String?
  let expires: Date?
  let count: Int
  let success: Bool
}
