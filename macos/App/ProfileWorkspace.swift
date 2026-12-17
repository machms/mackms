import Foundation

// Keep unsaved mappings through a status refresh or a visit to another page.
// A new Keychain version cannot inherit edits from a previous revision.
struct ProfileWorkspace {
  private var edits = [String: EnvironmentProfile]()
  private var recent = [String: Set<String>]()

  subscript(original: EnvironmentProfile) -> EnvironmentProfile {
    get { edits[original.version] ?? original }
    set { edits[original.version] = newValue == original ? nil : newValue }
  }

  mutating func include(_ path: String, in profile: EnvironmentProfile) {
    if !profile.contains(path) { recent[profile.name, default: []].insert(path) }
  }

  mutating func reconcile(_ profiles: [EnvironmentProfile]) {
    let versions = Set(profiles.map(\.version))
    let names = Set(profiles.map(\.name))
    edits = edits.filter { versions.contains($0.key) }
    recent = recent.filter { names.contains($0.key) }
  }

  func entries(in profile: EnvironmentProfile, from summaries: [Summary]) -> [Summary] {
    let paths = Set(profile.mappings.map(\.path)).union(recent[profile.name] ?? [])
    var local = [Summary]()
    var shared = [Summary]()
    for entry in summaries where entry.kind == "env" {
      if profile.contains(entry.name) { local.append(entry) }
      else if paths.contains(entry.name) { shared.append(entry) }
    }
    return local + shared
  }
}

extension EnvironmentProfile {
  func contains(_ path: String) -> Bool { path.hasPrefix(name + "/") }
}

extension EnvironmentMapping {
  func matches(_ query: String) -> Bool {
    query.isEmpty || [path, field, variable].contains { $0.localizedCaseInsensitiveContains(query) }
  }

  static func suggestedVariable(path: String, field: String) -> String {
    let name = path.split(separator: "/").last.map(String.init) ?? ""
    var result = (name + "_" + field).uppercased().replacingOccurrences(of: "-", with: "_")
    if result.first?.isNumber == true { result = "_" + result }
    return String(result.prefix(128))
  }
}

extension Summary {
  func matchesSecret(_ query: String) -> Bool {
    query.isEmpty || name.localizedCaseInsensitiveContains(query)
      || fields.contains { $0.localizedCaseInsensitiveContains(query) }
  }
}
