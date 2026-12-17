import SwiftUI

struct SecretLibrary: View {
  @EnvironmentObject private var model: Manager
  let search: String
  let lastProfile: String?
  let select: (String) -> Void
  let copy: (String) -> Void
  let edit: (EditItem) -> Void
  let remove: (Summary) -> Void

  var body: some View {
    let entries = model.profiles.filter { $0.kind == "env" && $0.matchesSecret(search) }
    VStack(spacing: 0) {
      HStack {
        Text(L("全部密钥", "All Secrets")).font(.title2.bold())
        Text(String(entries.count)).foregroundStyle(.secondary)
        Spacer()
        if let lastProfile {
          Button(L("返回 Profile", "Back to Profile")) { select(lastProfile) }.help(lastProfile)
        }
        Button { edit(EditItem(original: nil, kind: "env")) } label: {
          Label(L("新增密钥", "New Secret"), systemImage: "plus")
        }.buttonStyle(.borderedProminent).disabled(model.busy)
      }.padding()
      Divider()
      if entries.isEmpty {
        Text(search.isEmpty ? L("暂无密钥条目", "No secrets yet") : L("没有匹配的密钥", "No matching secrets"))
          .foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
      } else {
        List(entries) { entry in
          let used = model.environments.filter { $0.mappings.contains { $0.path == entry.name } }
          HStack(spacing: 12) {
            Image(systemName: "key").font(.title2).foregroundStyle(.tint)
            VStack(alignment: .leading, spacing: 5) {
              Text(entry.name).font(.headline).lineLimit(1).truncationMode(.middle).help(entry.name)
              Text(entry.fields.joined(separator: " · ")).foregroundStyle(.secondary)
              if used.isEmpty {
                Text(L("未关联 Profile", "Not mapped to a profile")).font(.caption).foregroundStyle(.secondary)
              } else {
                Menu(L("\(used.count) 个 Profile", "Profiles (\(used.count))")) {
                  ForEach(used) { profile in Button(profile.name) { select(profile.name) } }
                }.menuStyle(.borderlessButton).fixedSize()
              }
            }
            Spacer()
            CopyReferences(entry: entry, copy: copy)
            Button(L("编辑", "Edit")) { edit(EditItem(original: entry, kind: "env")) }
            Button(role: .destructive) { remove(entry) } label: {
              Label(L("删除", "Delete"), systemImage: "trash").labelStyle(.iconOnly)
            }
          }.padding(.vertical, 9)
        }
      }
    }
  }
}

private struct CopyReferences: View {
  let entry: Summary
  let copy: (String) -> Void

  var body: some View {
    Menu(L("复制引用", "Copy Reference")) {
      ForEach(entry.fields, id: \.self) { key in
        Button(key) { copy("kms://\(entry.name)/\(key)") }
      }
    }.fixedSize()
  }
}

struct ProfileDetail: View {
  @EnvironmentObject private var model: Manager
  let original: EnvironmentProfile
  @ObservedObject var workspace: ProfileWorkspace
  @Binding var search: String
  let copy: (String) -> Void
  let allSecrets: () -> Void
  let edit: (EditItem) -> Void
  let rename: () -> Void
  let remove: () -> Void
  @State private var source: Summary?
  @State private var scrollTo: UUID?
  @FocusState private var focused: UUID?

  private var draft: EnvironmentProfile {
    get { workspace[original] }
    nonmutating set { workspace[original] = newValue }
  }
  private var entries: [Summary] { model.profiles.filter { $0.kind == "env" } }
  private var dirty: Bool { draft != original }
  private var problem: String? {
    do { _ = try draft.references(entries: entries) } catch {
      return (error as? Failure)?.message ?? L("请检查映射。", "Check the variable mappings.")
    }
    return nil
  }
  private func append(_ row: EnvironmentMapping) {
    search = ""
    draft.mappings.append(row)
    scrollTo = row.id
    if row.variable.isEmpty { focused = row.id }
  }
  private func save() {
    guard dirty, problem == nil, !model.busy else { return }
    Task { await workspace.save(original, using: model) }
  }
  private var header: some View {
    HStack {
      VStack(alignment: .leading, spacing: 4) {
        Text(original.name).font(.title2.bold()).lineLimit(1).truncationMode(.middle).help(original.name)
        HStack(spacing: 8) {
          Text(L("默认前缀", "Default prefix")).fixedSize()
          Text(original.name + "/").monospaced().lineLimit(1).truncationMode(.middle)
        }.font(.callout).foregroundStyle(.secondary)
      }
      Spacer()
      Button(action: allSecrets) {
        Label(L("全部密钥", "All Secrets"), systemImage: "archivebox")
      }
      Menu {
        Button(L("重命名 Profile", "Rename Profile"), action: rename).disabled(dirty)
          .help(L("请先保存或取消映射修改。", "Save or cancel mapping changes first."))
        Button(L("删除 Profile…", "Delete Profile…"), role: .destructive, action: remove)
      } label: {
        Label(L("管理 Profile", "Manage Profile"), systemImage: "ellipsis").labelStyle(.iconOnly)
      }.menuIndicator(.hidden).fixedSize().disabled(model.busy)
    }.padding(.horizontal, 20).padding(.vertical, 14)
  }

  private func sourceRow(_ entry: Summary, referenced: Bool) -> some View {
    HStack(spacing: 10) {
      Image(systemName: "key").foregroundStyle(.tint)
      Text(entry.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle).help(entry.name)
      if referenced && !original.contains(entry.name) {
        Label(L("引用", "Linked"), systemImage: "link").font(.caption)
          .foregroundStyle(.tint).fixedSize()
      }
      Spacer(minLength: 4)
      let keys = entry.fields.joined(separator: " · ")
      Text(keys).font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary)
        .lineLimit(1).help(keys)
      Menu {
        Button(L("添加映射", "Add Mapping")) { source = entry }
        CopyReferences(entry: entry, copy: copy)
        Button(L("编辑密钥", "Edit Secret")) { edit(EditItem(original: entry, kind: "env")) }
      } label: {
        Label(L("管理条目", "Manage Secret"), systemImage: "ellipsis").labelStyle(.iconOnly)
      }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
    }.padding(.horizontal, 12).frame(minHeight: 39)
  }

  private func sources(_ local: [Summary], _ matches: [EnvironmentMapping]) -> some View {
    let paths = Set(matches.map(\.path))
    let visible = local.filter { $0.matchesSecret(search) || paths.contains($0.name) }
    let linked = Set(draft.mappings.map(\.path))
    return VStack(alignment: .leading, spacing: 9) {
      HStack {
        Text(L("密钥条目", "Secrets")).font(.headline)
        Text(String(visible.count)).foregroundStyle(.secondary)
        Spacer()
        Button {
          source = entries.first { !original.contains($0.name) && !linked.contains($0.name) } ?? entries.first
        } label: {
          Label(L("引用已有", "Use Existing"), systemImage: "link")
        }.buttonStyle(.link).disabled(entries.isEmpty)
        Button {
          edit(EditItem(original: nil, kind: "env", defaultPrefix: original.name))
        } label: {
          Label(L("新增密钥", "New Secret"), systemImage: "plus")
        }.buttonStyle(.borderedProminent)
      }
      if visible.isEmpty {
        Text(search.isEmpty ? L("暂无密钥条目", "No secrets yet") : L("没有匹配的密钥", "No matching secrets"))
          .foregroundStyle(.secondary).frame(maxWidth: .infinity, minHeight: 38)
      } else {
        LazyVStack(spacing: 0) {
          ForEach(visible) { entry in
            if entry.name != visible.first?.name { Divider().padding(.horizontal, 12) }
            sourceRow(entry, referenced: linked.contains(entry.name))
          }
        }.background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
          .overlay(RoundedRectangle(cornerRadius: 10).stroke(.separator))
      }
    }
  }

  private func mappingBinding(_ row: EnvironmentMapping) -> Binding<EnvironmentMapping> {
    Binding(
      get: { draft.mappings.first(where: { $0.id == row.id }) ?? row },
      set: { value in
        guard model.connected, !model.locked, model.environments.contains(original) else { return }
        if let index = draft.mappings.firstIndex(where: { $0.id == row.id }) {
          draft.mappings[index] = value
        }
      })
  }
  private func mappings(_ local: [Summary], _ matches: [EnvironmentMapping]) -> some View {
    let localNames = Set(local.map(\.name))
    let choices = local + entries.filter { !localNames.contains($0.name) }
    return VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text(L("环境变量映射", "Environment Variable Mappings")).font(.headline)
        Text(String(matches.count)).foregroundStyle(.secondary)
        Spacer()
        Button {
          let used = Set(draft.mappings.map(\.path))
          if let entry = local.first(where: { !used.contains($0.name) }) ?? choices.first {
            append(EnvironmentMapping(path: entry.name, field: entry.fields.first ?? ""))
          }
        } label: {
          Label(L("添加映射", "Add Mapping"), systemImage: "plus")
        }.disabled(choices.isEmpty)
      }
      if matches.isEmpty {
        Text(search.isEmpty ? L("暂无映射", "No mappings yet") : L("没有匹配的映射", "No matching mappings"))
          .foregroundStyle(.secondary).frame(maxWidth: .infinity, minHeight: 38)
      } else {
        Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 9) {
          GridRow {
            Text(L("密钥条目", "Secret"))
            Text(L("字段", "Field"))
            Color.clear.frame(width: 16, height: 1)
            Text(L("环境变量名", "Environment Variable"))
            Color.clear.frame(width: 18, height: 1)
          }.font(.callout).foregroundStyle(.secondary)
          ForEach(matches) { row in
            GridRow {
              MappingFields(row: mappingBinding(row), entries: choices, localCount: local.count,
                            variableFocus: $focused).labelsHidden()
              Button {
                draft.mappings.removeAll { $0.id == row.id }
              } label: {
                Label(L("移除映射", "Remove Mapping"), systemImage: "minus.circle").labelStyle(.iconOnly)
              }.buttonStyle(.plain).foregroundStyle(.secondary)
            }.id(row.id)
          }
        }
      }
    }
  }

  private var footer: some View {
    HStack {
      if workspace.isSaving(original) {
        ProgressView().controlSize(.small)
        Text(L("正在保存映射…", "Saving mappings…")).foregroundStyle(.secondary)
      } else if let problem {
        Text(problem).foregroundStyle(.secondary).font(.callout).lineLimit(2).help(problem)
      } else if dirty {
        Text(L("有未保存的修改", "Unsaved changes")).foregroundStyle(.orange)
      } else {
        Image(systemName: "terminal").foregroundStyle(.secondary)
        Text(original.command).font(.system(.callout, design: .monospaced))
          .lineLimit(1).truncationMode(.middle).help(original.command).textSelection(.enabled)
        Button { copy(original.command) } label: {
          Label(L("复制命令", "Copy Command"), systemImage: "doc.on.doc").labelStyle(.iconOnly)
        }.help(L("复制命令", "Copy Command"))
      }
      Spacer(minLength: 4)
      Button(L("取消", "Cancel")) { draft = original }.disabled(!dirty)
      Button(L("保存", "Save"), action: save).buttonStyle(.borderedProminent)
        .disabled(!dirty || problem != nil || workspace.saveInProgress)
    }.padding(.horizontal, 20).padding(.vertical, 13)
  }

  @ViewBuilder var body: some View {
    if let conflict = workspace.conflict(for: original), !workspace.isSaving(original) {
      MappingConflict(current: original, draft: conflict) { useDraft in
        guard model.environments.contains(original), model.connected, !model.locked else { return }
        workspace.resolve(conflict, against: original, useDraft: useDraft)
      }.disabled(model.busy)
    } else {
      editor.disabled(model.busy || workspace.isSaving(original))
    }
  }

  private var editor: some View {
    let local = workspace.entries(in: draft, from: entries)
    let matches = draft.mappings.filter { $0.id == focused || $0.matches(search) }
    return VStack(spacing: 0) {
      header
      Divider()
      ScrollViewReader { reader in
        ScrollView {
          VStack(alignment: .leading, spacing: 20) {
            sources(local, matches)
            mappings(local, matches)
          }.padding(18)
        }.onChange(of: scrollTo) { if let id = $0 { reader.scrollTo(id) } }
      }
      Divider()
      footer
    }.sheet(item: $source) { entry in
      MappingSheet(profile: draft, entries: entries, source: entry, add: append)
    }
  }
}

private struct MappingConflict: View {
  let current: EnvironmentProfile
  let draft: EnvironmentProfile
  let resolve: (Bool) -> Void
  @State private var discarding = false

  private func list(_ title: String, _ profile: EnvironmentProfile) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      Text(title).font(.headline)
      if profile.mappings.isEmpty { Text(L("暂无映射", "No mappings yet")).foregroundStyle(.secondary) }
      ForEach(profile.mappings) { row in
        Text("\(row.variable) ← \(row.reference)")
          .font(.system(.callout, design: .monospaced)).textSelection(.enabled)
          .fixedSize(horizontal: false, vertical: true)
      }
    }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
      .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(current.name).font(.title2.bold()).lineLimit(1).truncationMode(.middle)
      Label(L("此 Profile 已在别处更新", "This profile changed elsewhere"),
            systemImage: "exclamationmark.triangle").font(.headline)
      ScrollView {
        VStack(alignment: .leading, spacing: 12) {
          Text(L("请对比两份映射。继续编辑会保留草稿中的映射，保存前不会改动最新版本。",
                 "Compare both versions. You can keep editing the draft without changing the latest version until you save."))
            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
          list(L("未保存的草稿", "Unsaved Draft"), draft)
          list(L("最新版本", "Latest Version"), current)
        }
      }
      HStack {
        Spacer()
        Button(L("放弃草稿…", "Discard Draft…"), role: .destructive) { discarding = true }
        Button(L("继续编辑草稿", "Continue Editing Draft")) { resolve(true) }.buttonStyle(.borderedProminent)
      }
    }.padding(20)
      .alert(L("放弃未保存的映射并使用最新版本？", "Discard unsaved mappings and use the latest version?"),
             isPresented: $discarding) {
        Button(L("取消", "Cancel"), role: .cancel) {}
        Button(L("放弃草稿", "Discard Draft"), role: .destructive) { resolve(false) }
      }
  }
}
