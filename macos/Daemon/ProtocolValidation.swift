import Foundation
import Network

extension ProtocolSpec {
  func validate(_ values: [String: String], previous: Profile?, changes: [String: String]) throws {
    let allowed = Set(fields.map(\.key))
    guard Set(values.keys).isSubset(of: allowed) else {
      throw Failure(L("代理上游字段无效", "Invalid upstream proxy field."))
    }
    for field in fields {
      let value = values[field.key] ?? ""
      if value.isEmpty {
        guard !field.required, (values[field.requiredWith] ?? "").isEmpty else {
          throw Failure(L("缺少上游字段 \(field.label)", "Missing upstream field “\(field.label)”."))
        }
      } else {
        try field.validate(value)
      }
    }
    // Never let a partial update move retained credentials to a new destination.
    if let old = previous,
      fields.contains(where: { $0.target && (old.values[$0.key] ?? "") != (values[$0.key] ?? "") })
    {
      guard old.values.keys.allSatisfy({ changes[$0] != nil }) else {
        throw Failure(
          L("更改上游时需要重新录入完整配置", "Re-enter the full configuration when changing the upstream."))
      }
    }
  }
}

extension InputField {
  fileprivate func validate(_ value: String) throws {
    let invalid = Failure(L("请检查上游字段 \(label)", "Check the upstream field “\(label)”."))
    guard value.utf8.count <= 4096, !value.utf8.contains(0) else { throw invalid }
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
      let endpoint = value.hasPrefix("https://") ? String(value.dropFirst(8)) : value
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
      let parser = ISO8601DateFormatter()
      if value.contains(".") { parser.formatOptions.insert(.withFractionalSeconds) }
      guard let date = parser.date(from: value), date > Date()
      else {
        throw Failure(
          L("\(label) 需要有效的 RFC3339 时间", "Enter a valid future RFC3339 timestamp for “\(label)”."))
      }
    }
  }
}
