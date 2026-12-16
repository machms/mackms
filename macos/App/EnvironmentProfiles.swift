import SwiftUI

struct EnvironmentProfiles: View {
  @EnvironmentObject private var model: Manager
  let copy: (String) -> Void
  @State private var original: EnvironmentProfile?
  @State private var draft = EnvironmentProfile(name: "", mappings: [])
  @State private var editingName = false
  @State private var removing = false
  @State private var savedDrafts = [String: EnvironmentProfile]()
  private var entries: [Summary] { model.profiles.filter { $0.kind == "env" } }
  private var problem: String? {
    if draft.name.isEmpty { return L("请填写配置名。", "Enter a profile name.") }
    if model.environments.contains(where: { $0.name == draft.name && $0.name != original?.name }) {
      return L("配置名已存在。", "This profile name is already in use.")
    }
    do { _ = try draft.references(entries: entries) } catch {
      return (error as? Failure)?.message ?? L("请检查映射。", "Check the variable mappings.")
    }
    return nil
  }

  private func newRow() -> EnvironmentMapping {
    EnvironmentMapping(path: entries.first?.name ?? "", field: entries.first?.fields.first ?? "")
  }
  private func load(_ profile: EnvironmentProfile?) {
    original = profile
    editingName = profile == nil
    if let profile {
      draft = savedDrafts[profile.version] ?? profile
    } else {
      draft = EnvironmentProfile(name: "", mappings: [newRow()])
    }
  }
  private func update(_ remove: Bool = false) {
    let q = Request(
      action: remove ? "remove-environment" : "save-environment",
      name: original?.name, version: original?.version, environment: remove ? nil : draft)
    Task {
      guard await model.perform(q) else { return }
      if let original { savedDrafts[original.version] = nil }
      load(
        remove
          ? model.environments.first : model.environments.first { $0.name == q.environment?.name })
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack {
        Text(L("配置名", "Profile Name"))
        if editingName {
          TextField(L("例如 orders-dev", "e.g. orders-dev"), text: $draft.name).frame(maxWidth: 240)
        } else {
          Picker(
            L("配置名", "Profile Name"),
            selection: Binding(
              get: { original?.name ?? "" },
              set: { name in
                if let original { savedDrafts[original.version] = draft }
                load(model.environments.first { $0.name == name })
              })
          ) {
            ForEach(model.environments) { Text($0.name).tag($0.name) }
          }.labelsHidden().frame(maxWidth: 220)
          Button(L("重命名", "Rename")) { editingName = true }.buttonStyle(.link)
        }
        Spacer()
        Button {
          load(nil)
        } label: {
          Label(L("新增配置", "New Profile"), systemImage: "plus")
        }
        .disabled(editingName || draft != original)
      }
      HStack {
        Text(L("环境变量映射", "Environment Variable Mappings")).font(.headline)
        Spacer()
        Button(L("添加映射", "Add Mapping")) { draft.mappings.append(newRow()) }.disabled(entries.isEmpty)
      }
      if entries.isEmpty {
        Text(L("请先在「密钥条目」中添加可注入的字段。", "Add a field to a secret in Secret Entries first.")).foregroundStyle(
          .secondary)
      }
      ScrollView {
        Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 10) {
          GridRow {
            Text(L("条目路径", "Secret Path"))
            Text(L("字段", "Field"))
            Text(L("环境变量名", "Environment Variable"))
          }.foregroundStyle(.secondary)
          ForEach($draft.mappings) { $row in
            GridRow {
              Picker(
                L("条目路径", "Secret Path"),
                selection: Binding(
                  get: { row.path },
                  set: { path in
                    row.path = path
                    row.field = entries.first { $0.name == path }?.fields.first ?? ""
                  })
              ) {
                if !entries.contains(where: { $0.name == row.path }) {
                  Text(row.path.isEmpty ? L("请选择", "Select") : L("\(row.path)（缺失）", "\(row.path) (missing)"))
                    .tag(row.path)
                }
                ForEach(entries) { Text($0.name).tag($0.name) }
              }.labelsHidden()
              let fields = entries.first { $0.name == row.path }?.fields ?? []
              Picker(L("字段", "Field"), selection: $row.field) {
                if !fields.contains(row.field) {
                  Text(
                    row.field.isEmpty ? L("请选择", "Select") : L("\(row.field)（缺失）", "\(row.field) (missing)")
                  ).tag(row.field)
                }
                ForEach(fields, id: \.self) { Text($0).tag($0) }
              }.labelsHidden()
              TextField(L("环境变量名", "Environment Variable"), text: $row.variable).monospaced()
              Button {
                let id = row.id
                draft.mappings.removeAll { $0.id == id }
              } label: {
                Label(L("移除映射", "Remove Mapping"), systemImage: "minus.circle").labelStyle(.iconOnly)
              }.buttonStyle(.plain)
            }
          }
        }
      }
      Text(L("命令行示例", "CLI Example")).font(.headline)
      HStack {
        Text(problem == nil ? draft.command : "—").monospaced().textSelection(.enabled)
        Spacer()
        Button(L("复制命令", "Copy Command")) { copy(draft.command) }.disabled(problem != nil)
      }.padding(10).background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
      Divider()
      HStack {
        if let problem {
          Text(problem).font(.callout).foregroundStyle(.red)
        } else if draft != original {
          Text(L("有未保存的修改", "Unsaved changes")).foregroundStyle(.orange)
        }
        Spacer()
        if original != nil {
          Button(L("删除", "Delete"), role: .destructive) { removing = true }
            .confirmationDialog(
              L("删除环境配置？密钥条目会保留。", "Delete this profile? Your secrets will be kept."), isPresented: $removing
            ) {
              Button(L("删除配置", "Delete Profile"), role: .destructive) { update(true) }
            }
        }
        Button(L("取消", "Cancel")) {
          if let original { savedDrafts[original.version] = nil }
          load(model.environments.first { $0.name == original?.name } ?? model.environments.first)
        }
        Button(L("保存", "Save")) { update() }.buttonStyle(.borderedProminent)
          .disabled(problem != nil || draft == original)
      }.disabled(model.busy)
    }.padding().onAppear { load(model.environments.first) }
  }
}
