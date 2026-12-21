import Foundation
import Network

// Both the signed daemon and the GUI compile the same generated catalog.
struct InputField {
  enum Kind {
    case string, password, port, integer, host_list, select, endpoint, expiry
  }
  let key: String
  let labelText: (zh: String, en: String)
  var label: String { L(labelText.zh, labelText.en) }
  let type: Kind
  let required: Bool
  var target = false
  var sensitive = false
  var preset = ""
  var pattern = ""
  var requiredWith = ""
  var options: [String] = []
  var min = 0
  var maxItems = 0
}

// Only explicit client-facing scalars can cross the proxy:// boundary.
// The daemon selects the bucket name. No upstream dictionary is available here.
enum LocalSource {
  case loopback_host, listen_port, session_id, session_secret
  case local_http_endpoint, local_bucket, local_address, application_id

  func value(port: Int, id: String, secret: String, app: String, bucket: String?) -> String {
    let host = "127.0.0.1"
    switch self {
    case .loopback_host: return host
    case .listen_port: return String(port)
    case .application_id: return app
    case .session_id: return id
    case .session_secret: return secret
    case .local_http_endpoint: return "http://\(host):\(port)"
    case .local_bucket: return bucket ?? "files"
    case .local_address: return "\(host):\(port)"
    }
  }
}

struct ProtocolSpec: Identifiable {
  let id: String
  let nameText: (zh: String, en: String)
  var name: String { L(nameText.zh, nameText.en) }
  let category: String
  let icon: String
  let defaultPort: Int
  let envPrefix: String
  let accessModes: [String]
  let hintText: (zh: String, en: String)
  var hint: String { L(hintText.zh, hintText.en) }
  let fields: [InputField]
  let local: [(key: String, source: LocalSource)]

  var localFields: [String] { local.map { $0.key } }
  var supportsBucketMode: Bool { id == "s3" || id == "aliyun-oss" }
  var supportsUpstreamTransport: Bool { fields.contains { $0.key == "upstream_transport" } }

  func localValues(
    port: Int, grant: String, secret: String, app: String = "", bucket: String? = nil
  ) -> [String: String] {
    Dictionary(
      uniqueKeysWithValues: local.map {
        ($0.key, $0.source.value(port: port, id: grant, secret: secret, app: app, bucket: bucket))
      })
  }
}

let proxySpecs = Dictionary(uniqueKeysWithValues: protocolList.map { ($0.id, $0) })

extension InputField {
  static func expiryDate(_ value: String) -> Date? {
    let parser = ISO8601DateFormatter()
    if value.contains(".") { parser.formatOptions.insert(.withFractionalSeconds) }
    return parser.date(from: value)
  }

  func validate(_ value: String) throws {
    let invalid = Failure(L("请检查上游字段 \(label)", "Check the upstream field “\(label)”."))
    guard value.utf8.count <= (["jump_hosts","private_key","certificate"].contains(key) ? 65536 : 4096), !value.utf8.contains(0) else { throw invalid }
    if !pattern.isEmpty && value.range(of: "^(?:\(pattern))\\z", options: .regularExpression) == nil
    {
      throw invalid
    }
    switch type {
    case .string, .password: break
    case .port:
      guard !value.hasPrefix("+"), UInt16(value) ?? 0 > 0 else { throw invalid }
    case .integer:
      guard let n = Int(value), n >= min else { throw invalid }
    case .select:
      guard options.contains(value) else { throw invalid }
    case .endpoint:
      let endpoint: String
      if value.hasPrefix("https://") {
        endpoint = String(value.dropFirst(8))
      } else if value.hasPrefix("http://") {
        endpoint = String(value.dropFirst(7))
      } else {
        endpoint = value
      }
      let parts = endpoint.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        .split(separator: ":")
      guard let host = parts.first, host.utf8.count <= 253,
        parts.count == 1 || (parts.count == 2 && UInt16(parts[1]) ?? 0 > 0)
      else { throw invalid }
    case .host_list:
      let nodes = value.split(separator: ",", omittingEmptySubsequences: false)
        .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
      guard nodes.count <= maxItems else { throw invalid }
      var seen = Set<String>()
      for node in nodes {
        guard let colon = node.lastIndex(of: ":") else { throw invalid }
        var host = String(node[..<colon])
        let number = node[node.index(after: colon)...]
        guard number.count <= 5, !number.hasPrefix("+"), let port = UInt16(number), port > 0
        else { throw invalid }
        if host.hasPrefix("[") && host.hasSuffix("]") {
          guard !host.contains("%"), let ip = IPv6Address(String(host.dropFirst().dropLast()))
          else { throw invalid }
          host = "[\(ip.rawValue.base64EncodedString())]"
        } else {
          guard host.utf8.count <= 253,
            host.range(of: #"^[a-z0-9._-]+\z"#, options: .regularExpression) != nil
          else { throw invalid }
        }
        guard seen.insert("\(host):\(port)").inserted else { throw invalid }
      }
    case .expiry:
      guard let date = Self.expiryDate(value), date > Date()
      else {
        throw Failure(
          L("\(label) 需要有效的 RFC3339 时间", "Enter a valid future RFC3339 timestamp for “\(label)”."))
      }
    }
  }
}
