import Foundation

final class TestVault: Storage {
  var items = [String: Profile]()
  var configs = [String: EnvironmentProfile]()
  func environments() throws -> [EnvironmentProfile] { Array(configs.values) }
  func saveEnvironment(_ env: EnvironmentProfile, replacing original: String?) throws {
    if let original { configs.removeValue(forKey: original) }
    configs[env.name] = env
  }
  func deleteEnvironment(_ name: String) throws { configs.removeValue(forKey: name) }
  func get(_ name: String) throws -> Profile {
    guard let p = items[name] else { throw Failure("not found") }
    return p
  }
  func list() throws -> [Summary] { items.values.map(\.summary) }
  func save(_ p: Profile, replacing original: String?) throws {
    guard original == p.name || items[p.name] == nil else { throw Failure("conflict") }
    if let original, items.removeValue(forKey: original) == nil { throw Failure("not found") }
    items[p.name] = p
  }
  func delete(_ name: String) throws { items.removeValue(forKey: name) }
}
