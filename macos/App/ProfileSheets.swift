import SwiftUI

struct ProfileNameEdit: Identifiable {
  let id = UUID()
  let original: EnvironmentProfile?
}

struct ProfileNameSheet: View {
  let edit: ProfileNameEdit
  let saved: (String) -> Void
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var name = ""
  @State private var saving = false
  @State private var failure: String?
  @FocusState private var focused: Bool

  private var issue: String? {
    if !EnvironmentProfile.validName(name) {
      return L(
        "最多 128 位，可用字母、数字、下划线和连字符，不能以连字符开头。",
        "Use up to 128 letters, digits, underscores or hyphens. Do not start with a hyphen.")
    }
    if model.environments.contains(where: { $0.name == name && name != edit.original?.name }) {
      return L("配置名已存在。", "This profile name is already in use.")
    }
    return nil
  }

  private func save() {
    guard !saving, issue == nil, name != edit.original?.name else { return }
    var next = edit.original ?? EnvironmentProfile(name: name, mappings: [])
    next.name = name
    let request = Request(
      action: "save-environment", name: edit.original?.name, version: edit.original?.version,
      environment: next)
    saving = true
    Task {
      defer { saving = false }
      if await model.perform(request) {
        if model.connected && !model.locked { saved(next.name) }
        dismiss()
      } else {
        failure = model.failure
        model.failure = nil
      }
    }
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 15) {
      Text(edit.original == nil ? L("新增 Profile", "New Profile") : L("重命名 Profile", "Rename Profile"))
        .font(.title2.bold())
      LabeledContent(L("配置名", "Profile Name")) {
        TextField("orders-dev", text: $name).textFieldStyle(.roundedBorder)
          .focused($focused).disableAutocorrection(true).disabled(saving)
      }
      if !name.isEmpty, let issue {
        Text(issue).foregroundStyle(.red)
      } else if !name.isEmpty {
        Text(L("默认前缀  \(name)/", "Default prefix  \(name)/")).monospaced().foregroundStyle(.secondary)
      }
      if edit.original != nil {
        Text(L("已有密钥路径保持不变。新前缀只用于之后新增的密钥。",
               "Existing paths stay unchanged. The new prefix applies to new secrets only."))
          .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      }
      if let failure { Text(failure).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction).disabled(saving)
        Button(edit.original == nil ? L("创建", "Create") : L("重命名", "Rename"), action: save)
          .keyboardShortcut(.defaultAction)
          .disabled(issue != nil || name == edit.original?.name || saving || model.busy)
      }
    }.padding(20).frame(width: 420).interactiveDismissDisabled(saving)
      .onAppear {
        name = edit.original?.name ?? ""
        focused = true
      }
  }
}

struct MappingSheet: View {
  let profile: EnvironmentProfile
  let entries: [Summary]
  let add: (EnvironmentMapping) -> Void
  @Environment(\.dismiss) private var dismiss
  @State private var row: EnvironmentMapping

  init(profile: EnvironmentProfile, entries: [Summary], source: Summary,
       add: @escaping (EnvironmentMapping) -> Void) {
    self.profile = profile
    self.entries = entries
    self.add = add
    let key = source.fields.first ?? ""
    _row = State(initialValue: EnvironmentMapping(
      path: source.name, field: key,
      variable: EnvironmentMapping.suggestedVariable(path: source.name, field: key)))
  }

  private var issue: String? {
    if profile.mappings.contains(where: { $0.variable == row.variable }) {
      return L("环境变量名重复。", "This variable is already mapped.")
    }
    do {
      _ = try EnvironmentProfile(name: profile.name, mappings: [row]).references(entries: entries)
    } catch {
      return (error as? Failure)?.message ?? L("请检查映射。", "Check the mapping.")
    }
    return nil
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(L("引用已有密钥", "Use Existing Secret")).font(.title2.bold())
      Text(L("引用到 \(profile.name)，保留原路径。", "Use the original path in \(profile.name)."))
        .foregroundStyle(.secondary).lineLimit(2)
      MappingFields(row: $row, entries: entries, suggestName: true)
      Text(row.reference).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
        .foregroundStyle(.secondary).lineLimit(3)
      if let issue { Text(issue).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button(L("取消", "Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(L("添加映射", "Add Mapping")) {
          add(row)
          dismiss()
        }.keyboardShortcut(.defaultAction).disabled(issue != nil)
      }
    }.padding(20).frame(width: 490)
  }
}

struct MappingFields: View {
  @Binding var row: EnvironmentMapping
  let entries: [Summary]
  var suggestName = false
  var localCount = 0
  var variableFocus: FocusState<UUID?>.Binding?

  private func choose(_ path: String, _ field: String) {
    let wasSuggested = row.variable == EnvironmentMapping.suggestedVariable(path: row.path, field: row.field)
    if suggestName && (row.variable.isEmpty || wasSuggested) {
      row.variable = EnvironmentMapping.suggestedVariable(path: path, field: field)
    }
    row.path = path
    row.field = field
  }

  var body: some View {
    let fields = entries.first(where: { $0.name == row.path })?.fields ?? []
    let path = Binding(
      get: { row.path },
      set: { path in choose(path, entries.first { $0.name == path }?.fields.first ?? "") })
    let field = Binding(get: { row.field }, set: { choose(row.path, $0) })
    let variable = TextField(L("环境变量名", "Environment Variable"), text: $row.variable)
      .font(.system(.body, design: .monospaced)).disableAutocorrection(true)
      .textFieldStyle(.roundedBorder)
    Group {
      Picker(L("密钥条目", "Secret"), selection: path) {
        if !entries.contains(where: { $0.name == row.path }) {
          Text(L("\(row.path)（缺失）", "\(row.path) (missing)")).tag(row.path)
        }
        if localCount > 0 && localCount < entries.count {
          Section(L("当前 Profile", "This Profile")) {
            ForEach(entries.prefix(localCount)) { Text($0.name).tag($0.name) }
          }
          Section(L("其他密钥条目", "Other Secrets")) {
            ForEach(entries.dropFirst(localCount)) { Text($0.name).tag($0.name) }
          }
        } else {
          ForEach(entries) { Text($0.name).tag($0.name) }
        }
      }.lineLimit(1).truncationMode(.middle).help(row.path)
      Picker(L("字段", "Field"), selection: field) {
        if !fields.contains(row.field) {
          Text(L("\(row.field)（缺失）", "\(row.field) (missing)")).tag(row.field)
        }
        ForEach(fields, id: \.self) { Text($0).tag($0) }
      }.lineLimit(1).truncationMode(.middle).help(row.field)
      if let variableFocus {
        Image(systemName: "arrow.right").foregroundStyle(.secondary)
        variable.focused(variableFocus, equals: row.id)
      } else {
        LabeledContent(L("环境变量名", "Environment Variable")) { variable.labelsHidden() }
      }
    }
  }
}
