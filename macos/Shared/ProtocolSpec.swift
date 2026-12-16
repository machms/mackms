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
