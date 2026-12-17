import CryptoKit
import Foundation

struct ReleaseVersion: Comparable {
  let numbers: [Int]
  let beta: Bool
  var numeric: String { numbers.map(String.init).joined(separator: ".") }
  var label: String { numeric + (beta ? "-beta" : "") }

  init?(_ value: String, local: Bool = false) {
    var text = value
    if local && text.hasSuffix("-dev") { text.removeLast(4) }
    beta = text.hasSuffix("-beta")
    if beta { text.removeLast(5) }
    let parts = text.split(separator: ".", omittingEmptySubsequences: false)
    numbers = parts.compactMap { Int($0) }
    guard parts.count == 3, numbers.count == 3, numbers.allSatisfy({ $0 >= 0 }),
      numeric == text else { return nil }
  }

  static func < (lhs: Self, rhs: Self) -> Bool {
    if lhs.numbers == rhs.numbers { return lhs.beta && !rhs.beta }
    return lhs.numbers.lexicographicallyPrecedes(rhs.numbers)
  }
}

struct UpdateRelease: Equatable {
  struct Package: Equatable {
    let url: URL
    let size: Int64
    let sha256: String
    var name: String { url.lastPathComponent }
  }

  let version: ReleaseVersion
  let tag: String
  let build: Int64
  let minimumMacOS: String
  let package: Package?

  var page: URL { UpdateFeed.releases.appendingPathComponent("tag").appendingPathComponent(tag) }

  private static func systemVersion(_ text: String) -> [Int]? {
    let parts = text.components(separatedBy: ".")
    let numbers = parts.compactMap(Int.init)
    guard (2...3).contains(parts.count), numbers.count == parts.count,
      numbers.allSatisfy({ $0 >= 0 }), numbers.map(String.init) == parts else { return nil }
    return numbers.count == 2 ? numbers + [0] : numbers
  }

  func supports(_ os: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion) -> Bool {
    guard let required = Self.systemVersion(minimumMacOS) else { return false }
    return ![os.majorVersion, os.minorVersion, os.patchVersion].lexicographicallyPrecedes(required)
  }

  fileprivate static func parse(_ raw: Any?, architecture: String) throws -> Self {
    guard let fields = raw as? Object, fields.count == 5,
      let label = fields["version"] as? String, label.utf8.count <= 32, let version = ReleaseVersion(label),
      let tag = fields["tag"] as? String, tag == label || tag == "v" + label,
      let build = integer(fields["build"]), build > 0,
      let minimum = fields["minimum_macos"] as? String, systemVersion(minimum) != nil,
      let assets = fields["assets"] as? [Object], (1...4).contains(assets.count)
    else { throw invalidManifest }

    let universal = ["arm64-x86_64", "x86_64-arm64"]
    let base = UpdateFeed.base.appendingPathComponent("releases").appendingPathComponent(tag)
    var packages = [String: Package]()
    for asset in assets {
      guard asset.count == 3, let arch = asset["arch"] as? String,
        (["arm64", "x86_64"] + universal).contains(arch), packages[arch] == nil,
        let size = integer(asset["size"]), (1...536_870_912).contains(size),
        let hash = asset["sha256"] as? String,
        hash.range(of: #"^[0-9a-f]{64}\z"#, options: .regularExpression) != nil
      else { throw invalidManifest }
      let url = base.appendingPathComponent("MacKMS-\(label)-\(arch).dmg")
      packages[arch] = Package(url: url, size: size, sha256: hash)
    }
    let package = ([architecture] + universal).compactMap { packages[$0] }.first
    return Self(version: version, tag: tag, build: build, minimumMacOS: minimum, package: package)
  }
}

private typealias Object = [String: Any]
private var invalidManifest: Failure {
  Failure(L("更新清单未通过验证，请稍后重试。", "Update manifest verification failed. Try again later."))
}

private func integer(_ raw: Any?) -> Int64? {
  guard let number = raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
  return Int64(number.stringValue)
}

// Foundation collapses duplicate keys (including escaped spellings). Count the
// members in the original UTF-8 JSON and require that every one survived.
private func object(_ data: Data) throws -> Object {
  guard data.count <= UpdateManifest.limit, String(data: data, encoding: .utf8) != nil else { throw invalidManifest }
  var members = 0, depth = 0
  var quoted = false, escaped = false, comma = false
  for byte in data {
    if quoted {
      if escaped { escaped = false }
      else if byte == UInt8(ascii: "\\") { escaped = true }
      else if byte == UInt8(ascii: "\"") { quoted = false }
      continue
    }
    switch byte {
    case 9, 10, 13, 32: continue
    case UInt8(ascii: "\""): quoted = true
    case UInt8(ascii: ":"): members += 1
    case UInt8(ascii: "{"), UInt8(ascii: "["):
      depth += 1
      guard depth <= 12 else { throw invalidManifest }
    case UInt8(ascii: "}"), UInt8(ascii: "]"):
      guard !comma else { throw invalidManifest }
      depth -= 1
    // The only non-string scalars in v1 are integers and null.
    case 48...57, UInt8(ascii: "-"), UInt8(ascii: ","), UInt8(ascii: "n"), UInt8(ascii: "u"), UInt8(ascii: "l"): break
    default: throw invalidManifest
    }
    comma = byte == UInt8(ascii: ",")
  }
  func count(_ value: Any) -> Int {
    if let fields = value as? Object { return fields.count + fields.values.reduce(0) { $0 + count($1) } }
    if let items = value as? [Any] { return items.reduce(0) { $0 + count($1) } }
    return 0
  }
  guard let result = try? JSONSerialization.jsonObject(with: data) as? Object, count(result) == members
  else { throw invalidManifest }
  return result
}

private func decode(_ text: String) throws -> Data {
  let base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
  let padded = base64 + String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
  guard !text.isEmpty, !text.contains("="), !text.contains("+"), !text.contains("/"),
    let bytes = Data(base64Encoded: padded), bytes.base64EncodedString() == padded
  else { throw invalidManifest }
  return bytes
}

struct UpdateManifest {
  static let limit = 64 * 1024
  private static let trustedKeys = [
    "c728123f3ad74469d5a164f6": "MB89M_igjdY1l9WjkAe350d1VZRgiPPJGDhXlpoeiH0"
  ]

  private struct Checkpoint: Codable, Equatable {
    let serial: Int64
    let digest: Data
  }
  private let checkpoint: Checkpoint
  private let release: UpdateRelease?

  private static func signedPayload(_ data: Data, keys: [String: String]) throws -> Data {
    let response = try object(data)
    guard response.count == 3, let code = integer(response["code"]) else { throw invalidManifest }
    if code != 0, response["data"] is NSNull, response["message"] is String {
      throw Failure(L("更新清单暂不可用，请稍后重试。", "Updates are temporarily unavailable. Try again later."))
    }
    guard code == 0, response["message"] as? String == "success",
      let envelope = response["data"] as? Object, envelope.count == 2,
      let payload = envelope["payload"] as? String,
      let signatures = envelope["signatures"] as? [Object], (1...2).contains(signatures.count)
    else { throw invalidManifest }

    var valid = false
    for item in signatures {
      guard item.count == 2, let header = item["protected"] as? String, let signature = item["signature"] as? String
      else { throw invalidManifest }
      let fields = try object(decode(header))
      let bytes = try decode(signature)
      guard fields.count == 3, fields["alg"] as? String == "Ed25519",
        fields["typ"] as? String == "mackms-update+jws",
        let id = fields["kid"] as? String, !id.isEmpty, bytes.count == 64 else { throw invalidManifest }
      if let pinned = keys[id] {
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: decode(pinned))
        if key.isValidSignature(bytes, for: Data("\(header).\(payload)".utf8)) { valid = true }
      }
    }
    guard valid else { throw invalidManifest }
    return try decode(payload)
  }

  static func verify(
    _ data: Data, now: Date = Date(), architecture: String = UpdateFeed.architecture,
    keys: [String: String] = trustedKeys
  ) throws -> Self {
    let payload = try signedPayload(data, keys: keys)
    let fields = try object(payload)
    guard let schema = integer(fields["schema"]),
      (schema == 2 && fields.count == 7 && fields["expires_at"] == nil)
        || (schema == 1 && fields.count == 8),
      fields["product"] as? String == "mackms", fields["channel"] as? String == "latest",
      let serial = integer(fields["serial"]), serial > 0,
      let issued = fields["issued_at"] as? String
    else { throw invalidManifest }
    let formatter = ISO8601DateFormatter()
    guard let start = formatter.date(from: issued), formatter.string(from: start) == issued,
      start.timeIntervalSince(now) <= 300
    else {
      throw Failure(L("更新清单的签发时间无效，请检查系统时间。", "Invalid update issue date. Check your clock."))
    }
    // A previously signed v1 document must never gain an unlimited lifetime.
    if schema == 1 {
      guard let expires = fields["expires_at"] as? String,
        let end = formatter.date(from: expires), formatter.string(from: end) == expires,
        start < end, end.timeIntervalSince(start) <= 30 * 86400, end > now
      else { throw invalidManifest }
    }
    let release: UpdateRelease?
    switch fields["state"] as? String {
    case "active": release = try UpdateRelease.parse(fields["release"], architecture: architecture)
    case "paused" where fields["release"] is NSNull: release = nil
    default: throw invalidManifest
    }
    return Self(checkpoint: Checkpoint(serial: serial, digest: Data(SHA256.hash(data: payload))), release: release)
  }

  // Lock the directory, not the file that the atomic rename replaces. A pause
  // must also advance the checkpoint before returning control to the window.
  func accept(in directory: URL) throws -> UpdateRelease {
    do {
      try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let fd = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
      guard fd >= 0 else { throw CocoaError(.fileReadNoPermission) }
      defer { close(fd) }
      guard flock(fd, LOCK_EX) == 0 else { throw CocoaError(.fileLocking) }
      let file = directory.appendingPathComponent("mackms-latest.json")
      var previous: Checkpoint?
      do {
        previous = try JSONDecoder().decode(Checkpoint.self, from: Data(contentsOf: file))
      } catch CocoaError.fileReadNoSuchFile {}
      if let previous, checkpoint.serial <= previous.serial {
        guard checkpoint == previous else { throw invalidManifest }
      } else {
        try JSONEncoder().encode(checkpoint).write(to: file, options: .atomic)
      }
    } catch let failure as Failure { throw failure }
    catch {
      throw Failure(L("无法读写更新记录，请检查磁盘空间和权限。", "Cannot access the update record. Check disk space and permissions."))
    }
    guard let release else { throw Failure(L("更新已暂停，请稍后重试。", "Updates are paused. Try again later.")) }
    return release
  }
}
