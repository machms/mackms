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
  func save(_ p: Profile, creating: Bool) throws {
    guard creating == (items[p.name] == nil) else { throw Failure("conflict") }
    items[p.name] = p
  }
  func delete(_ name: String) throws { items.removeValue(forKey: name) }
}
