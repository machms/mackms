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
    if id == "kafka" {
      if values["mechanism"] == "NONE" {
        guard (values["username"] ?? "").isEmpty && (values["password"] ?? "").isEmpty else {
          throw Failure(
            L(
              "无 SASL 认证时不能填写用户名或密码。",
              "Leave username and password empty when SASL mechanism is NONE."))
        }
      } else {
        if (values["username"] ?? "").isEmpty {
          throw Failure(L("缺少上游字段 用户名", "Missing upstream field “Username”."))
        }
        if (values["password"] ?? "").isEmpty {
          throw Failure(L("缺少上游字段 密码", "Missing upstream field “Password”."))
        }
      }
    }
    if id == "trino" {
      if values["auth"] == "NONE" {
        guard (values["password"] ?? "").isEmpty else {
          throw Failure(
            L(
              "无密码认证时不能填写密码或 JWT。",
              "Leave password empty when authentication is NONE."))
        }
      } else if (values["password"] ?? "").isEmpty {
        throw Failure(L("缺少上游字段 密码或 JWT", "Missing upstream field “Password or JWT”."))
      }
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
  }
}
