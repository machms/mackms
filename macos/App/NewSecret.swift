import SwiftUI

// Only a creation sheet owns these values. Names and paths are the only
// information passed back to the dashboard after an authorized save.
struct NewSecretDraft {
  struct Field: Identifiable {
    let id = UUID()
    var key: String
    var value = ""
  }

  var prefix = ""
  var name = ""
  var fields = [Field(key: "token")]

  var path: String {
    guard !prefix.isEmpty else { return name }
    return prefix + (prefix.hasSuffix("/") ? "" : "/") + name
  }

  var fieldIssue: String? {
    var keys = [String]()
    for field in fields {
      if let issue = AddFieldSheet.issue(for: field.key, existing: keys) { return issue }
      keys.append(field.key)
    }
    return nil
  }

  var complete: Bool {
    !name.isEmpty && !fields.isEmpty && fieldIssue == nil && fields.allSatisfy { !$0.value.isEmpty }
  }

  func request(profiles: [Summary]) throws -> Request {
    if let issue = EditItem(original: nil, kind: "env").aliasIssue(path, profiles: profiles) ?? fieldIssue {
      throw Failure(issue)
    }
    guard complete else { throw Failure(L("请填写密钥名称和字段值。", "Enter the secret name and field values.")) }
    return Request(
      action: "save", name: path, kind: "env",
      values: Dictionary(uniqueKeysWithValues: fields.map { ($0.key, $0.value) }))
  }
}

struct NewSecretPath: View {
  @Binding var draft: NewSecretDraft
  @FocusState private var focused: Bool

  var body: some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack(alignment: .bottom) {
        VStack(alignment: .leading) {
          Text(L("路径前缀", "Path Prefix")).foregroundStyle(.secondary)
          TextField(
            L("路径前缀", "Path Prefix"), text: $draft.prefix,
            prompt: Text(L("可留空", "Optional"))
          ).labelsHidden()
        }
        Text("/").foregroundStyle(.secondary)
        VStack(alignment: .leading) {
          Text(L("密钥名称", "Secret Name")).foregroundStyle(.secondary)
          TextField(
            L("密钥名称", "Secret Name"), text: $draft.name,
            prompt: Text(L("例如 database", "e.g. database"))
          ).labelsHidden().focused($focused)
        }
      }.textFieldStyle(.roundedBorder).disableAutocorrection(true)
      let field = draft.fields.first?.key ?? ""
      Text("kms://\(draft.path)\(draft.name.isEmpty ? "…" : "")/\(field.isEmpty ? "…" : field)")
        .font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary)
        .textSelection(.enabled).lineLimit(3)
    }.onAppear { focused = true }
  }
}

struct NewSecretFields: View {
  @Binding var draft: NewSecretDraft
  @FocusState private var focused: UUID?

  // A focused field may still commit after removal. Never apply that
  // edit to the next field at the same array index.
  private func text(_ id: UUID, _ key: WritableKeyPath<NewSecretDraft.Field, String>) -> Binding<String> {
    Binding(
      get: { draft.fields.first { $0.id == id }?[keyPath: key] ?? "" },
      set: { value in
        guard let i = draft.fields.firstIndex(where: { $0.id == id }) else { return }
        draft.fields[i][keyPath: key] = value
      })
  }

  var body: some View {
    ForEach(draft.fields.map(\.id), id: \.self) { id in
      HStack {
        TextField(L("字段名", "Field"), text: text(id, \.key), prompt: Text(L("字段名", "Field")))
          .focused($focused, equals: id).disableAutocorrection(true).frame(width: 155)
        SecureField(L("密钥值", "Secret Value"), text: text(id, \.value), prompt: Text(L("密钥值", "Secret Value")))
        Button(role: .destructive) {
          draft.fields.removeAll { $0.id == id }
        } label: {
          Label(L("移除字段", "Remove Field"), systemImage: "minus.circle").labelStyle(.iconOnly)
        }.buttonStyle(.plain).disabled(draft.fields.count == 1)
      }.labelsHidden().textFieldStyle(.roundedBorder)
    }
    if let issue = draft.fieldIssue { Text(issue).foregroundStyle(.red) }
    Button {
      let row = NewSecretDraft.Field(key: "")
      draft.fields.append(row)
      focused = row.id
    } label: {
      Label(L("添加字段", "Add Field"), systemImage: "plus")
    }
  }
}
