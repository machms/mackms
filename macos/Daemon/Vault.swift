import Foundation
import Security

// The private group comes from the signed service, never from an IPC client.
struct Vault {
  let group: String
  let service: String

  private func query(_ name: String? = nil) -> [CFString: Any] {
    var q: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecUseDataProtectionKeychain: true,
      kSecAttrSynchronizable: false,
      kSecAttrAccessGroup: group,
      kSecAttrService: service,
    ]
    if let name { q[kSecAttrAccount] = name }
    return q
  }

  private func checked(_ status: OSStatus) throws {
    guard status == errSecSuccess else {
      switch status {
      case errSecItemNotFound: throw Failure(L("条目不存在", "The entry does not exist."))
      case errSecDuplicateItem: throw Failure(L("别名已被使用", "This alias is already in use."))
      case errSecMissingEntitlement:
        throw Failure(
          L("服务缺少 Keychain 访问组授权", "The service is missing its Keychain access group entitlement."))
      case errSecInteractionNotAllowed:
        throw Failure(
          L("Keychain 当前不可用，请确认本机已解锁", "Keychain is unavailable. Make sure your Mac is unlocked."))
      default:
        throw Failure(L("Keychain 操作失败（\(status)）", "Keychain operation failed (\(status))."))
      }
    }
  }

  func get(_ name: String) throws -> Profile {
    var q = query(name)
    q[kSecReturnData] = true
    var result: CFTypeRef?
    try checked(SecItemCopyMatching(q as CFDictionary, &result))
    guard let data = result as? Data,
      let profile = try? JSONDecoder().decode(Profile.self, from: data),
      profile.name == name
    else { throw Failure(L("条目数据不完整", "The entry is incomplete.")) }
    return profile
  }

  func list() throws -> [Summary] {
    var q = query()
    q[kSecReturnAttributes] = true
    q[kSecMatchLimit] = kSecMatchLimitAll
    var result: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &result)
    if status == errSecItemNotFound { return [] }
    try checked(status)
    guard let rows = result as? [[CFString: Any]] else {
      throw Failure(L("无法读取条目索引", "Could not read the entry index."))
    }
    // Listing must not read each secret when the GUI polls for changes.
    return try rows.map { row in
      guard let meta = row[kSecAttrGeneric] as? Data,
        let summary = try? JSONDecoder().decode(Summary.self, from: meta),
        summary.name == row[kSecAttrAccount] as? String
      else { throw Failure(L("条目摘要无效", "Invalid entry summary.")) }
      return summary
    }.sorted { $0.name < $1.name }
  }

  func save(_ profile: Profile, replacing original: String?) throws {
    let data = try JSONEncoder().encode(profile)
    let metadata = try JSONEncoder().encode(profile.summary)
    guard profile.bindings == nil, profile.socket == nil, profile.relay == nil,
      profile.router == nil,
      data.count <= (["http","ssh"].contains(profile.kind) ? 96 : 16) * 1024
    else { throw Failure(L("条目过大或含运行时数据", "The entry is too large or contains runtime data.")) }
    if let original {
      // Rename the account and replace both copies of the name in a single Keychain operation.
      var changes: [CFString: Any] = [kSecValueData: data, kSecAttrGeneric: metadata]
      if original != profile.name { changes[kSecAttrAccount] = profile.name }
      try checked(SecItemUpdate(query(original) as CFDictionary, changes as CFDictionary))
    } else {
      var q = query(profile.name)
      q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      q[kSecValueData] = data
      q[kSecAttrGeneric] = metadata
      try checked(SecItemAdd(q as CFDictionary, nil))
    }
  }

  // Keep mappings in a separate namespace, even when a secret and profile share a name.
  private var environmentVault: Vault { Vault(group: group, service: service + ".environment") }

  func environments() throws -> [EnvironmentProfile] {
    var q = environmentVault.query()
    q[kSecReturnData] = true
    q[kSecReturnAttributes] = true
    q[kSecMatchLimit] = kSecMatchLimitAll
    var result: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &result)
    if status == errSecItemNotFound { return [] }
    try checked(status)
    guard let rows = result as? [[CFString: Any]] else {
      throw Failure(L("无法读取环境配置", "Could not read profiles."))
    }
    return try rows.map { row in
      guard let data = row[kSecValueData] as? Data,
        let env = try? JSONDecoder().decode(EnvironmentProfile.self, from: data),
        env.name == row[kSecAttrAccount] as? String
      else { throw Failure(L("环境配置数据不完整", "The profile is incomplete.")) }
      return env
    }.sorted { $0.name < $1.name }
  }

  func saveEnvironment(_ env: EnvironmentProfile, replacing original: String?) throws {
    let data = try JSONEncoder().encode(env)
    guard data.count <= 12 * 1024 else { throw Failure(L("环境配置过大", "The profile is too large.")) }
    if let original {
      // Rename and replace in one Keychain operation.
      try checked(
        SecItemUpdate(
          environmentVault.query(original) as CFDictionary,
          [kSecAttrAccount: env.name, kSecValueData: data] as CFDictionary))
    } else {
      var q = environmentVault.query(env.name)
      q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      q[kSecValueData] = data
      try checked(SecItemAdd(q as CFDictionary, nil))
    }
  }

  func deleteEnvironment(_ name: String) throws { try environmentVault.delete(name) }

  func delete(_ name: String) throws {
    try checked(SecItemDelete(query(name) as CFDictionary))
  }
}
