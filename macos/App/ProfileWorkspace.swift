import SwiftUI

// One draft per profile. Its version identifies the snapshot the user edited.
@MainActor final class ProfileWorkspace: ObservableObject {
  @Published private var edits = [String: EnvironmentProfile]()
  @Published private var recent = [String: Set<String>]()
  @Published private var saving: EnvironmentProfile?

  subscript(original: EnvironmentProfile) -> EnvironmentProfile {
    get {
      guard let edit = edits[original.name], edit.version == original.version else { return original }
      return edit
    }
    set {
      guard !isSaving(original), conflict(for: original) == nil,
        newValue.version == original.version, newValue.name == original.name else { return }
      edits[original.name] = newValue == original ? nil : newValue
    }
  }

  func isSaving(_ profile: EnvironmentProfile) -> Bool { saving?.name == profile.name }
  var saveInProgress: Bool { saving != nil }

  func conflict(for current: EnvironmentProfile) -> EnvironmentProfile? {
    guard let draft = edits[current.name], draft.version != current.version else { return nil }
    return draft
  }

  func resolve(_ conflict: EnvironmentProfile, against current: EnvironmentProfile, useDraft: Bool) {
    guard !isSaving(current), self.conflict(for: current) == conflict else { return }
    edits[current.name] = nil
    if useDraft {
      var next = current
      next.mappings = conflict.mappings
      self[current] = next
    }
  }

  func save(_ original: EnvironmentProfile, using model: Manager) async {
    guard !saveInProgress, !model.busy, model.connected, !model.locked,
      model.environments.contains(original), let submitted = edits[original.name],
      submitted.version == original.version,
      (try? submitted.references(entries: model.profiles)) != nil else { return }
    // Manager.busy ends before the post-write status request. Keep this
    // profile read-only through that refresh, even across navigation.
    saving = submitted
    let ok = await model.perform(Request(
      action: "save-environment", name: original.name, version: original.version, environment: submitted))
    guard saving == submitted else { return }
    if ok && edits[original.name] == submitted { edits[original.name] = nil }
    saving = nil
  }

  func include(_ path: String, in profile: EnvironmentProfile) {
    if !profile.contains(path) { recent[profile.name, default: []].insert(path) }
  }

  func reconcile(_ profiles: [EnvironmentProfile]) {
    let names = Set(profiles.map(\.name))
    edits = edits.filter { names.contains($0.key) }
    recent = recent.filter { names.contains($0.key) }
  }

  func reset() {
    edits.removeAll()
    recent.removeAll()
    saving = nil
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
