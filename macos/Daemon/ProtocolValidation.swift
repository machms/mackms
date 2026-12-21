import Foundation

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
    if values["upstream_transport"] == "plaintext",
      !(values["tls_server_name"] ?? "").isEmpty || !(values["tls_cert_sha256"] ?? "").isEmpty
    {
      throw Failure(
        L("明文上游不能设置 TLS 证书域名或指纹。", "Plaintext upstreams cannot use a TLS server name or certificate fingerprint."))
    }
    if id == "ssh" {
      func checkIdentity(_ entry: [String: String]) throws {
        let key = !(entry["private_key"] ?? "").isEmpty
        guard key != (!(entry["password"] ?? "").isEmpty),
          key || ((entry["passphrase"] ?? "").isEmpty && (entry["certificate"] ?? "").isEmpty)
        else {
          throw Failure(
            L(
              "每台 SSH 主机都需填写密码或私钥，二选一。",
              "Provide either a password or a private key for each SSH host."))
        }
      }
      try checkIdentity(values)
      if let chain = values["jump_hosts"], !chain.isEmpty {
        let invalid = Failure(
          L(
            "跳板机链应为含 1 至 4 台主机的 JSON 数组，字段值均为字符串。",
            "Enter 1 to 4 jump hosts as a JSON array with string values."))
        guard let hops = try? JSONDecoder().decode([[String: String]].self, from: Data(chain.utf8)),
          (1...4).contains(hops.count)
        else { throw invalid }
        let keys: Set<String> = [
          "host", "port", "username", "fingerprint", "password",
          "private_key", "passphrase", "certificate",
        ]
        for hop in hops {
          guard Set(hop.keys).isSubset(of: keys), let host = hop["host"], !host.isEmpty,
            host.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
            !(hop["username"] ?? "").isEmpty
          else { throw invalid }
          for field in fields {
            if let value = hop[field.key], !value.isEmpty { try field.validate(value) }
          }
          try checkIdentity(hop)
        }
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
