import Foundation

enum AppLanguage: String, Sendable {
  case chinese = "zh-Hans"
  case english = "en"

  static func preferred(_ languages: [String]) -> AppLanguage {
    for language in languages {
      switch language.lowercased().prefix(while: { $0 != "-" && $0 != "_" }) {
      case "zh": return .chinese
      case "en": return .english
      default: continue
      }
    }
    return .english
  }

  static let system = preferred(Locale.preferredLanguages)
  // The daemon may process requests from differently localized clients at once.
  @TaskLocal static var current = system
}

func L(_ chinese: String, _ english: String) -> String {
  AppLanguage.current == .chinese ? chinese : english
}

enum MacKMSVersion {
  // Both signed bundles use the same numeric version and build number.
  static let serviceBuild: String? = {
    guard let info = Bundle.main.infoDictionary,
      let version = info["CFBundleShortVersionString"] as? String,
      let build = info["CFBundleVersion"] as? String
    else { return nil }
    return "\(version) (\(build))"
  }()

  static var current: String {
    let info = Bundle.main.infoDictionary ?? [:]
    let number = info["CFBundleShortVersionString"] as? String ?? ""
    return info["MacKMSVersion"] as? String ?? number
  }

  static var about: String { display(current) }

  static func display(_ version: String) -> String {
    version.replacingOccurrences(of: "-beta", with: L(" 内测版", " Beta"))
      .replacingOccurrences(of: "-dev", with: L(" · 开发构建", " · Development"))
  }
}

struct Failure: Error {
  let message: String
  init(_ message: String) { self.message = message }
}

// Separate from upstream values and never part of the HTTP configuration or CLI references.
struct LocalLogin: Codable, Equatable {
  var username = ""
  var password = ""

  static func usesUsername(_ kind: String) -> Bool {
    proxySpecs[kind]?.localFields.contains("username") == true
  }

  func issue(for kind: String, keepingPassword: Bool = false) -> String? {
    guard let spec = proxySpecs[kind], spec.accessModes.contains("session") else {
      return L("该代理不支持本地口令", "This proxy does not support local passwords.")
    }
    if Self.usesUsername(kind) {
      guard
        username.range(of: #"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,31}\z"#, options: .regularExpression)
          != nil
      else {
        return L(
          "本地用户名需为 1 至 32 位，以字母、数字或下划线开头，可含 . @ -",
          "Use 1–32 characters. Start with a letter, digit or underscore. You can also use . @ -")
      }
      if kind == "trino" && !password.utf8.allSatisfy({ (33...126).contains($0) }) {
        return L(
          "Trino 本地口令请使用不含空格的可见 ASCII 字符",
          "Use visible ASCII characters without spaces for the local Trino password.")
      }
    } else {
      if !username.isEmpty { return L("该协议仅使用本地令牌", "This protocol uses a local token only.") }
      if !password.utf8.allSatisfy({ (33...126).contains($0) }) {
        return L("本地令牌请使用不含空格的可见 ASCII 字符", "Use visible ASCII characters without spaces.")
      }
    }
    if password.isEmpty && !keepingPassword {
      return Self.usesUsername(kind)
        ? L("请输入本地口令", "Enter a local password.") : L("请输入本地令牌", "Enter a local token.")
    }
    if password.utf8.count > 4096 || password.rangeOfCharacter(from: .controlCharacters) != nil {
      return L("口令不能包含控制字符，最多 4096 字节", "Use up to 4096 bytes without control characters.")
    }
    return nil
  }
}

enum BucketMode: String, Codable {
  case alias, original
}

struct Profile: Codable {
  var name: String
  let kind: String
  var values: [String: String]
  var port: Int?
  var access: String?
  var version = UUID().uuidString
  var http: HTTPConfig?
  var localLogin: LocalLogin?
  // Absent on older object-storage profiles, which always used the files alias.
  var bucketMode: BucketMode?
  var capture: CaptureSettings?
  var sshHostKey: Data?
  // A protocol policy is pinned to the script approved in Connection Settings.
  var interceptor: String?
  var interceptorSHA256: String?
  // Assigned only to an authorized, in-memory worker launch.
  var bindings: [String: String]?
  var socket: String?
  var relay: String?
  var router: Bool?

  // Expose only the local client's database and non-sensitive transport/auth status.
  var plaintextUpstream: Bool {
    proxySpecs[kind]?.supportsUpstreamTransport == true && values["upstream_transport"] == "plaintext"
  }

  var localTLS: Bool? {
    switch values["local_tls"] {
    case "enabled": return true
    case "disabled": return false
    default: return nil
    }
  }

  var upstreamAuth: String? {
    switch kind {
    case "kafka": return values["mechanism"]
    case "trino": return values["auth"]
    default: return nil
    }
  }

  var clientDatabase: String? {
    let key = kind == "mysql" ? "database" : kind == "redis" ? "db" : nil
    return key.flatMap { values[$0] }.flatMap { $0.isEmpty ? nil : $0 }
  }

  var summary: Summary {
    Summary(
      name: name, kind: kind, fields: values.keys.sorted(), port: port, access: access,
      version: version, group: http?.group, detail: http?.summary,
      localUsername: localLogin?.username,
      bucketMode: bucketMode, capture: capture, interceptor: interceptor, interceptorSHA256: interceptorSHA256,
      clientDatabase: clientDatabase, plaintextUpstream: plaintextUpstream ? true : nil,
      localTLS: localTLS, upstreamAuth: upstreamAuth)
  }
}

struct Summary: Codable, Identifiable {
  var id: String { name }
  let name: String
  let kind: String
  let fields: [String]
  let port: Int?
  let access: String?
  let version: String
  var group: String?
  var detail: String?
  var localUsername: String?
  var bucketMode: BucketMode?
  var capture: CaptureSettings?
  var interceptor: String?
  var interceptorSHA256: String?
  var clientDatabase: String?
  var plaintextUpstream: Bool?
  var localTLS: Bool?
  var upstreamAuth: String?
}

enum DebugCommand: String, Codable {
  case off, basic, detail, read, clear
}

struct DebugSnapshot: Codable {
  let mode: DebugCommand
  let lines: [String]
}

struct RuntimeInfo: Codable, Identifiable {
  let id: String
  let name: String
  let kind: String
  let port: Int
  let access: String
  let connections: Int
  let source: String
  let started: Int64
  let expires: Int64
  let sessions: [String]
  var version: String?
  var detail: String?
  var fixedSession: String?
  var untilShutdown: Bool?
  var debugMode: DebugCommand?
  var recording: Bool?
  var dropped: Int?
  var hostRejected: Bool?
}

struct Request: Codable {
  let action: String
  var language: String?
  var name: String?
  var kind: String?
  var version: String?
  var values: [String: String]?
  var port: Int?
  var access: String?
  var refs: [String: String]?
  var argv: [String]?
  var cwd: String?
  var names: [String]?
  var ttl: Int?
  var environment: EnvironmentProfile?
  var http: HTTPConfig?
  var rebind: Bool?
  var removedFields: [String]?
  var localLogin: LocalLogin?
  var bucketMode: BucketMode?
  var newName: String?
  var untilShutdown: Bool?
  var interceptor: String?
  var interceptorSHA256: String?
  var debugMode: DebugCommand?
  var capture: CaptureSettings?
}

struct Reply: Codable {
  var error: String?
  var timedOut: Bool?
  var profiles: [Summary]?
  var running: [RuntimeInfo]?
  var locked: Bool?
  var env: [String: String]?
  var environments: [EnvironmentProfile]?
  var profileRefs: [String: String]?
  var http: HTTPConfig?
  var serviceBuild: String?
  var hasRunningProxies: Bool?
  var debug: DebugSnapshot?
  var audit: [AuditEntry]?
  var sshPublicKey: Data?
}

@objc(KMSAPI) protocol KMSAPI {
  @objc(ping:) func ping(_ reply: @escaping (Bool) -> Void)
  @objc(send:reply:) func send(_ data: Data, reply: @escaping (Data) -> Void)
}

extension Notification.Name {
  static func serviceWillQuit(team: String) -> Self {
    Self("dev.machms.\(team).kmsd.willQuit")
  }
}

func requirement(_ team: String, _ identifier: String) -> String {
  "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and identifier \"\(identifier)\" and ! (entitlement[\"com.apple.security.get-task-allow\"] exists)"
}
