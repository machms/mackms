import SwiftUI

enum DashboardSelection: Hashable {
  case active, audit, secrets, profile(String), proxies, group(String), proxy(String, String)

  var page: Page {
    switch self {
    case .active: return .active
    case .audit: return .audit
    case .secrets, .profile: return .secrets
    case .proxies, .group, .proxy: return .proxies
    }
  }

  var kind: String? {
    switch self {
    case .group(let kind), .proxy(let kind, _): return kind
    default: return nil
    }
  }

  var alias: String? {
    if case .proxy(_, let name) = self { return name }
    return nil
  }

  func resolved(entries: [Summary], profiles: [EnvironmentProfile]) -> Self {
    switch self {
    case .profile(let name) where !profiles.contains(where: { $0.name == name }):
      return .secrets
    case .proxy(let kind, let name) where !entries.contains(where: { $0.kind == kind && $0.name == name }):
      return .group(kind)
    default: return self
    }
  }
}

struct DashboardNavigation {
  var selection: DashboardSelection {
    didSet { if selection != oldValue { revision = UUID() } }
  }
  var search = "" {
    didSet { if search != oldValue { revision = UUID() } }
  }
  var collapsed = Set<String>()
  private(set) var revision = UUID()
  private(set) var proxyTarget = UUID()

  init(selection: DashboardSelection) { self.selection = selection }

  mutating func select(_ item: DashboardSelection) {
    search = ""
    selection = item
    if let kind = item.kind {
      // Selecting a search result also reveals an already selected alias.
      collapsed.remove(kind)
      proxyTarget = UUID()
    }
  }

  mutating func createdProxy(_ kind: String, _ name: String, openedAt revision: UUID) {
    // A standalone HTTP editor may finish after the user has moved on.
    guard selection.page == .proxies, self.revision == revision else { return }
    select(.proxy(kind, name))
  }
}

struct ProxyGroup: Identifiable {
  let id: String
  let rows: [Summary]
  var title: String { proxySpecs[id]?.name ?? id }

  static func groups(_ entries: [Summary], filtering: Bool) -> [Self] {
    let byKind = Dictionary(grouping: entries.filter { $0.kind != "env" }, by: \.kind)
    let other = byKind.keys.filter { proxySpecs[$0] == nil }.sorted()
    return (protocolList.map(\.id) + other).compactMap { kind in
      let rows = byKind[kind] ?? []
      return filtering && rows.isEmpty ? nil : Self(id: kind, rows: rows)
    }
  }
}

struct DashboardSidebar: View {
  @EnvironmentObject private var model: Manager
  @Environment(\.colorScheme) private var scheme
  let selection: DashboardSelection
  let available: Bool
  let serviceLabel: String
  let groups: [ProxyGroup]
  let filtering: Bool
  let select: (DashboardSelection) -> Void
  let addProfile: () -> Void
  @State private var profilesOpen = true
  @State private var proxiesOpen = true
  @Binding var collapsed: Set<String>
  let proxyTarget: UUID
  @State private var searchCollapsed = Set<String>()

  private var closedGroups: Set<String> {
    get { filtering ? searchCollapsed : collapsed }
    nonmutating set {
      if filtering { searchCollapsed = newValue } else { collapsed = newValue }
    }
  }

  private var ink: Color { scheme == .dark ? .white : .black }
  private var secondary: Color { ink.opacity(0.6) }
  private var online: Color { Color(red: 0.17, green: 0.76, blue: 0.34) }

  private func background(_ active: Bool) -> some View {
    RoundedRectangle(cornerRadius: 7).fill(Color.accentColor.opacity(active ? 0.17 : 0))
  }

  private func disclosure(_ title: String, open: Bool, toggle: @escaping () -> Void) -> some View {
    let action = open ? L("收起 \(title)", "Collapse \(title)") : L("展开 \(title)", "Expand \(title)")
    return Button(action: toggle) {
      Image(systemName: open ? "chevron.down" : "chevron.right")
        .font(.system(size: 10, weight: .bold)).foregroundStyle(secondary)
        .frame(width: 22, height: 28).contentShape(Rectangle())
    }.buttonStyle(.plain).accessibilityLabel(action).help(action)
  }

  private func root(_ item: DashboardSelection) -> some View {
    let page = item.page
    let active = selection == item || (selection.page == page &&
      (page == .secrets ? !profilesOpen : !proxiesOpen))
    return HStack(spacing: 2) {
      Button {
        if page == .secrets { profilesOpen = true }
        if page == .proxies { proxiesOpen = true }
        select(item)
      } label: {
        HStack(spacing: 9) {
          Image(systemName: page.icon).font(.title3).foregroundStyle(.tint).frame(width: 19)
          Text(page.title).fontWeight(page == .active && !active ? .regular : .semibold)
          Spacer(minLength: 0)
          if page == .active, available, !model.running.isEmpty {
            Text(String(model.running.count)).font(.callout).monospacedDigit()
              .foregroundStyle(secondary).padding(.horizontal, 6).padding(.vertical, 1)
              .background(ink.opacity(0.07), in: Capsule())
          }
        }.frame(height: 34).contentShape(Rectangle())
      }.buttonStyle(.plain).accessibilityAddTraits(active ? .isSelected : [])
      if available && page == .secrets {
        Button(action: addProfile) {
          Label(L("新增 Profile", "New Profile"), systemImage: "plus").labelStyle(.iconOnly)
            .frame(width: 23, height: 28).contentShape(Rectangle())
        }.buttonStyle(.plain).foregroundStyle(.tint).disabled(model.busy)
          .help(L("新增 Profile", "New Profile"))
        disclosure(page.title, open: profilesOpen) { profilesOpen.toggle() }
      } else if available && page == .proxies {
        disclosure(page.title, open: proxiesOpen) { proxiesOpen.toggle() }
      }
    }.padding(.leading, 10).padding(.trailing, page == .active ? 9 : 3)
      .background(background(active))
  }

  private var profileList: some View {
    ScrollViewReader { reader in
      ScrollView {
        LazyVStack(spacing: 0) {
          ForEach(model.environments) { profile in
            let item = DashboardSelection.profile(profile.name)
            Button { select(item) } label: {
              HStack(spacing: 8) {
                Image(systemName: "doc.text").foregroundStyle(secondary).frame(width: 17)
                Text(profile.name).lineLimit(1).truncationMode(.middle)
                  .fontWeight(selection == item ? .semibold : .regular)
                Spacer(minLength: 0)
              }.padding(.horizontal, 10).frame(height: 29).contentShape(Rectangle())
                .background(background(selection == item))
            }.buttonStyle(.plain).padding(.leading, 22).help(profile.name)
              .accessibilityAddTraits(selection == item ? .isSelected : []).id(item)
          }
        }
      }.frame(height: CGFloat(min(model.environments.count, 4)) * 29)
        .onAppear { reader.scrollTo(selection) }
        .onChange(of: selection) { reader.scrollTo($0) }
    }
  }

  private func groupRow(_ group: ProxyGroup, open: Bool) -> some View {
    let item = DashboardSelection.group(group.id)
    let active = item == selection || (!open && group.id == selection.kind)
    return HStack(spacing: 2) {
      disclosure(group.title, open: open) {
        if open { closedGroups.insert(group.id) } else { closedGroups.remove(group.id) }
      }
      Button { select(item) } label: {
        HStack(spacing: 8) {
          Image(systemName: proxySpecs[group.id]?.icon ?? "network")
            .foregroundStyle(secondary).frame(width: 17)
          Text(group.title).lineLimit(1).fontWeight(.medium)
          Spacer(minLength: 0)
          Text(String(group.rows.count)).font(.callout).monospacedDigit().foregroundStyle(secondary)
        }.padding(.trailing, 10).frame(height: 33).contentShape(Rectangle())
      }.buttonStyle(.plain).help(group.title).accessibilityAddTraits(active ? .isSelected : [])
    }.background(background(active)).padding(.leading, 10).id(item)
  }

  private func proxyRow(_ entry: Summary, running: Bool) -> some View {
    let item = DashboardSelection.proxy(entry.kind, entry.name)
    let state = running ? L("运行中", "Running") : L("未启动", "Stopped")
    return Button { select(item) } label: {
      HStack(spacing: 9) {
        Circle().fill(running ? online : .clear).frame(width: 8, height: 8)
          .accessibilityHidden(true)
        Text(entry.name).lineLimit(1).truncationMode(.middle)
          .fontWeight(selection == item ? .semibold : .regular)
        Spacer(minLength: 0)
      }.padding(.horizontal, 11).frame(height: 29).contentShape(Rectangle())
        .background(background(selection == item))
    }.buttonStyle(.plain).padding(.leading, 33).help(entry.name + " · " + state)
      .accessibilityValue(state).accessibilityAddTraits(selection == item ? .isSelected : []).id(item)
  }

  private var proxyList: some View {
    let running = Set(model.running.map { DashboardSelection.proxy($0.kind, $0.name) })
    return ScrollViewReader { reader in
      ScrollView {
        LazyVStack(spacing: 0) {
          ForEach(groups) { group in
            let open = !closedGroups.contains(group.id)
            groupRow(group, open: open)
            if open {
              ForEach(group.rows) { entry in
                proxyRow(entry, running: running.contains(.proxy(entry.kind, entry.name)))
              }
            }
          }
          if groups.isEmpty && filtering {
            Text(L("没有匹配的代理", "No matching proxies")).foregroundStyle(secondary).padding()
          }
        }
      }.onAppear { reader.scrollTo(selection) }
        .onChange(of: proxyTarget) { _ in reader.scrollTo(selection) }
        .onChange(of: filtering) { active in
          if !active { reader.scrollTo(selection) }
        }
    }
  }

  var body: some View {
    VStack(spacing: 0) {
      root(.active)
      root(.audit)
      root(.secrets)
      if available && profilesOpen && !model.environments.isEmpty { profileList }
      root(.proxies)
      if available && proxiesOpen { proxyList } else { Spacer() }
      Divider()
      HStack(spacing: 8) {
        Circle().fill(available ? online : Color(red: 0.95, green: 0.58, blue: 0.08))
          .frame(width: 7, height: 7)
        Text(serviceLabel).font(.callout).foregroundStyle(secondary)
        Spacer()
      }.padding(.horizontal, 10).frame(height: 41)
    }.padding(.horizontal, 10).padding(.top, 10)
      .foregroundStyle(ink.opacity(0.86))
      .background(ink.opacity(0.035))
      .onChange(of: filtering) { if $0 { proxiesOpen = true } else { searchCollapsed.removeAll() } }
      .onChange(of: proxyTarget) { _ in proxiesOpen = true }
      .onChange(of: selection) { item in
        if case .profile = item { profilesOpen = true }
        if item.page == .proxies { proxiesOpen = true }
      }
  }
}
