import SwiftUI

struct DomainNavigation {
  var page = 0
  var detail = 0
  var search = ""
  var method = ""
  var scripted = false
}

struct HTTPDomainEditor: View {
  @Binding var host: HTTPDomain
  let wide: Bool
  @Binding var navigation: DomainNavigation
  @Binding var selection: UUID?
  @Binding var focused: UUID?
  let test: (HTTPRoute, String) -> Void
  let remove: () -> Void
  @EnvironmentObject private var model: Manager
  @State private var confirm = false
  @State private var confirmRule = false
  private var entries: [Summary] { model.profiles.filter { $0.kind == "env" } }
  private var full: Bool {
    navigation.search.isEmpty && navigation.method.isEmpty && !navigation.scripted
  }
  private func scripts(_ pre: Bool, excluding: UUID? = nil) -> [HTTPScript] {
    var result = host.routes.filter { $0.id != excluding }.map { pre ? $0.pre : $0.post }
    if excluding != nil { result += [pre ? host.pre : host.post] }
    return result.filter { !$0.source.isEmpty }
  }
  private func moveRows(_ offsets: IndexSet, _ destination: Int) {
    guard full else { return }
    let indices = host.routes.indices.filter { host.routes[$0].regex }
    var rules = indices.map { host.routes[$0] }
    rules.move(fromOffsets: offsets, toOffset: destination)
    for (i, value) in zip(indices, rules) { host.routes[i] = value }
  }
  private func choose(_ id: UUID?) {
    selection = id
    navigation.page = 0
    navigation.detail = 0
  }
  private func move(_ id: UUID, _ direction: Int) {
    let regex = host.routes.indices.filter { host.routes[$0].regex }
    guard let i = regex.firstIndex(where: { host.routes[$0].id == id }),
      regex.indices.contains(i + direction)
    else { return }
    host.routes.swapAt(regex[i], regex[i + direction])
  }
  var body: some View {
    VStack(spacing: 0) {
      HStack {
        TextField(L("输入 Host", "Input Host"), text: $host.input)
        Image(systemName: "arrow.right").foregroundStyle(.secondary).accessibilityHidden(true)
        TextField(
          L("输出 Host", "Output Host"), text: $host.origin,
          prompt: Text(verbatim: "https://orders.example.com"))
        Button(role: .destructive) {
          confirm = true
        } label: {
          Label(L("删除域名", "Delete Domain"), systemImage: "trash").labelStyle(.iconOnly)
        }.confirmationDialog(
          L("删除域名和所有规则？", "Delete this domain and all its routes?"), isPresented: $confirm
        ) {
          Button(L("删除域名", "Delete Domain"), role: .destructive, action: remove)
        }
      }.textFieldStyle(.roundedBorder).padding(10)
      if host.origin.lowercased().hasPrefix("http:") {
        Text(L("HTTP 明文传输", "Unencrypted HTTP")).font(.callout).foregroundStyle(.orange)
      }
      Picker(L("域名设置", "Domain Settings"), selection: $navigation.page) {
        Text(L("路径规则", "Routes")).tag(0)
        Text(L("域名变量", "Domain Variables")).tag(1)
        Text(L("公共脚本", "Shared Scripts")).tag(2)
        Text(L("辅助接口", "Helpers")).tag(3)
      }.labelsHidden().pickerStyle(.segmented).padding(.horizontal, 10).padding(.bottom, 10)
      Divider()
      switch navigation.page {
      case 1: variables
      case 2:
        Form {
          Section(L("仅在该域名的路径规则命中时执行", "Run only on matched routes in this domain")) {
            ScriptCard(script: $host.pre, phase: "Pre", samples: scripts(true))
            ScriptCard(script: $host.post, phase: "Post", samples: scripts(false))
          }
        }.formStyle(.grouped)
      case 3: helpers
      default:
        HStack(spacing: 0) {
          if wide || selection == nil { list.frame(maxWidth: wide ? 290 : .infinity) }
          if wide { Divider() }
          if selection == nil && wide {
            Text(L("选择或新增路径规则", "Select a route or add one.")).foregroundStyle(.secondary).frame(
              maxWidth: .infinity)
          }
          ForEach($host.routes) { $rule in
            if selection == rule.id { routeDetail($rule) }
          }
        }
      }
    }
    .onAppear {
      if let focused, host.routes.contains(where: { $0.id == focused }) {
        choose(focused)
        self.focused = nil
      }
    }
    .onChange(of: focused) { id in
      if let id, host.routes.contains(where: { $0.id == id }) {
        choose(id)
        focused = nil
      }
    }
  }

  private var list: some View {
    VStack(spacing: 8) {
      HStack {
        TextField(L("名称、Path 或脚本", "Name, path, or script"), text: $navigation.search)
          .textFieldStyle(.roundedBorder)
        Picker(L("请求方法", "Method"), selection: $navigation.method) {
          Text(L("全部", "All")).tag("")
          Text("GET").tag("GET")
          Text("POST").tag("POST")
        }.labelsHidden().frame(width: 80)
      }.padding(.horizontal, 10).padding(.top, 10)
      HStack {
        Text(
          L(
            "\(host.routes.count) 条规则",
            host.routes.count == 1 ? "1 route" : "\(host.routes.count) routes")
        ).foregroundStyle(.secondary)
        Spacer()
        Button(L("新增规则", "Add Route")) {
          let rule = HTTPRoute(method: navigation.method.isEmpty ? "GET" : navigation.method)
          host.routes.append(rule)
          navigation.search = ""
          navigation.scripted = false
          choose(rule.id)
        }
      }.padding(.horizontal, 10)
      HStack {
        Toggle(L("有脚本", "Has Scripts"), isOn: $navigation.scripted)
        Spacer()
        if !full {
          Button(L("显示完整顺序", "Show All Routes")) {
            navigation.search = ""
            navigation.method = ""
            navigation.scripted = false
          }.buttonStyle(.link)
        }
      }.padding(.horizontal, 10)
      if host.routes.isEmpty {
        Text(L("未配置路径规则，原样转发。", "No routes. Requests pass through unchanged.")).foregroundStyle(
          .secondary
        ).padding()
        Spacer()
      } else {
        let visible = host.routes.filter { r in
          (navigation.method.isEmpty || r.method == navigation.method)
            && (!navigation.scripted || !r.pre.source.isEmpty || !r.post.source.isEmpty)
            && (navigation.search.isEmpty
              || [r.name, r.path, r.pre.name, r.post.name].joined(separator: " ")
                .localizedCaseInsensitiveContains(navigation.search))
        }
        if visible.isEmpty {
          Text(L("没有匹配的规则", "No matching routes")).foregroundStyle(.secondary).padding()
          Spacer()
        } else {
          List {
            ForEach([false, true], id: \.self) { regex in
              let rules = visible.filter { $0.regex == regex }
              if !rules.isEmpty {
                Section(
                  regex ? L("正则 · 从上到下匹配", "Regex · Top to Bottom") : L("精确匹配", "Exact Match")
                ) {
                  ForEach(rules) { route in
                    HStack {
                      Button {
                        choose(route.id)
                      } label: {
                        VStack(alignment: .leading, spacing: 4) {
                          Text(
                            route.method + "  "
                              + (route.name.isEmpty ? L("新规则", "New Route") : route.name)
                          )
                          .fontWeight(.medium)
                          Text(route.path).monospaced().lineLimit(2)
                          if !route.output.isEmpty {
                            Text("→ " + route.output).foregroundStyle(.secondary)
                          }
                          if !route.pre.name.isEmpty || !route.post.name.isEmpty {
                            Text(
                              [route.pre.name, route.post.name].filter { !$0.isEmpty }.joined(
                                separator: " · ")
                            ).font(.caption)
                          }
                        }.frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                      }.buttonStyle(.plain)
                      if regex && rules.count > 1 {
                        VStack {
                          Button {
                            move(route.id, -1)
                          } label: {
                            Label(L("上移", "Move Up"), systemImage: "chevron.up").labelStyle(
                              .iconOnly)
                          }.disabled(rules.first?.id == route.id)
                          Button {
                            move(route.id, 1)
                          } label: {
                            Label(L("下移", "Move Down"), systemImage: "chevron.down").labelStyle(
                              .iconOnly)
                          }.disabled(rules.last?.id == route.id)
                        }.buttonStyle(.borderless).disabled(!full)
                      }
                    }.padding(.vertical, 4)
                      .listRowBackground(
                        selection == route.id ? Color.accentColor.opacity(0.15) : Color.clear)
                  }.onMove(perform: regex && full && rules.count > 1 ? moveRows : nil)
                }
              }
            }
          }
        }
      }
    }
  }
  private var variables: some View {
    Form {
      Section(L("应用变量 · 只读", "App Variables · Read Only")) {
        if entries.isEmpty {
          Text(L("请先添加可注入的密钥条目。", "Add a secret with injectable fields first.")).foregroundStyle(
            .secondary)
        }
        ForEach($host.variables) { $v in
          HStack {
            TextField(L("变量名", "Variable Name"), text: $v.name, prompt: Text("API_KEY"))
            Picker(
              L("条目路径", "Entry Path"),
              selection: Binding(
                get: { v.path },
                set: { path in
                  v.path = path
                  v.field = entries.first { $0.name == path }?.fields.first ?? ""
                })
            ) {
              if !entries.contains(where: { $0.name == v.path }) {
                Text(L("请选择", "Select")).tag(v.path)
              }
              ForEach(entries) { Text($0.name).tag($0.name) }
            }
            let fields = entries.first { $0.name == v.path }?.fields ?? []
            Picker(L("字段", "Field"), selection: $v.field) {
              if !fields.contains(v.field) { Text(L("请选择", "Select")).tag(v.field) }
              ForEach(fields, id: \.self) { Text($0).tag($0) }
            }
            Button(L("移除", "Remove")) {
              let id = v.id
              host.variables.removeAll { $0.id == id }
            }
          }
        }
        Button(L("绑定密钥字段", "Bind Secret Field")) {
          host.variables.append(
            HTTPVariable(path: entries.first?.name ?? "", field: entries.first?.fields.first ?? ""))
        }.disabled(entries.isEmpty)
      }
    }.formStyle(.grouped)
  }
  private var helpers: some View {
    Form {
      Section(L("脚本可调用的 HTTPS 接口", "HTTPS Endpoints for Scripts")) {
        ForEach($host.helpers) { $helper in
          HStack {
            TextField(L("名称", "Name"), text: $helper.name, prompt: Text("clock"))
            Picker(L("方法", "Method"), selection: $helper.method) {
              Text("GET").tag("GET")
              Text("POST").tag("POST")
            }.labelsHidden().frame(width: 85)
            TextField(
              L("地址", "URL"), text: $helper.url, prompt: Text("https://clock.example.com/time"))
            Button(L("移除", "Remove")) {
              let id = helper.id
              host.helpers.removeAll { $0.id == id }
            }
          }
        }
        Button(L("添加辅助接口", "Add Helper")) { host.helpers.append(HTTPHelper()) }
      }
    }.formStyle(.grouped)
  }
  private func routeDetail(_ binding: Binding<HTTPRoute>) -> some View {
    let r = binding.wrappedValue
    return VStack(spacing: 0) {
      HStack {
        if !wide { Button(L("‹ 规则", "‹ Routes")) { choose(nil) }.buttonStyle(.link) }
        Text(r.name.isEmpty ? L("新增规则", "Add Route") : r.name).font(.headline).lineLimit(1)
        Spacer()
        Picker(L("详情", "Details"), selection: $navigation.detail) {
          Text(L("映射", "Mapping")).tag(0)
          Text(L("变量", "Variables")).tag(1)
          Text(L("脚本", "Scripts")).tag(2)
        }.labelsHidden().pickerStyle(.segmented).fixedSize()
        Menu {
          Button(L("复制映射", "Duplicate Mapping")) {
            let copy = HTTPRoute(
              name: r.name + L(" 副本", " Copy"), method: r.method, regex: r.regex,
              path: r.path, output: r.output, response: r.response)
            host.routes.append(copy)
            navigation.search = ""
            navigation.method = ""
            navigation.scripted = false
            choose(copy.id)
          }
          Button(L("删除规则", "Delete Route"), role: .destructive) { confirmRule = true }
        } label: {
          Label(L("规则操作", "Route Actions"), systemImage: "ellipsis.circle").labelStyle(.iconOnly)
        }
        .fixedSize()
        .confirmationDialog(
          L("删除规则和脚本绑定？", "Delete this route and its script bindings?"), isPresented: $confirmRule
        ) {
          Button(L("删除规则", "Delete Route"), role: .destructive) {
            choose(nil)
            host.routes.removeAll { $0.id == r.id }
          }
        }
      }.padding(12)
      Form {
        switch navigation.detail {
        case 0:
          Section(L("输入 Path", "Input Path")) {
            TextField(L("规则名", "Route Name"), text: binding.name)
            Picker(L("方法", "Method"), selection: binding.method) {
              Text("GET").tag("GET")
              Text("POST").tag("POST")
            }.pickerStyle(.segmented)
            Picker(L("匹配方式", "Match"), selection: binding.regex) {
              Text(L("精确", "Exact")).tag(false)
              Text(L("正则", "Regex")).tag(true)
            }.pickerStyle(.segmented)
            HStack {
              TextField("Path", text: binding.path).monospaced()
              if r.regex { Button(L("测试", "Test")) { test(r, "test") } }
            }
            VStack(alignment: .leading, spacing: 0) {
              TextField(
                L("输出 Path", "Output Path"), text: binding.output,
                prompt: Text(L("留空保留原路径", "Leave blank to keep the path"))
              ).monospaced()
              if host.routes.contains(where: {
                $0.id != r.id && $0.method == r.method && $0.regex == r.regex && $0.path == r.path
              }) {
                Text(L("同一请求方法下已有相同的匹配条件。", "This method already has a route with the same match."))
                  .foregroundStyle(.red)
              } else {
                PathCheck(regex: r.regex, path: r.path, output: r.output)
              }
            }
            if r.regex {
              Text(
                L("可用 ${id} 或 ${2}，查询串保持原样。", "Use ${id} or ${2}. The query string is preserved.")
              ).foregroundStyle(.secondary)
            }
          }
          Section(L("响应", "Response")) {
            Picker(L("返回方式", "Response Mode"), selection: binding.response) {
              Text(L("流式透传", "Stream")).tag("stream")
              Text(L("缓冲后透传", "Buffer & Forward")).tag("buffer")
              Text(L("仅返回处理结果", "Result Only")).tag("local_ack")
            }
            if r.response == "local_ack" {
              Text(L("上游响应头和正文不会返回给调用方。", "The client receives no upstream headers or body."))
                .foregroundStyle(.secondary)
            }
          }
        case 1:
          Section(L("允许替换的位置", "Allowed Substitutions")) {
            if !host.variables.isEmpty {
              Text(
                L("可用变量 ", "Available variables · ")
                  + host.variables.map(\.name).joined(separator: L("、", ", "))
              ).foregroundStyle(
                .secondary)
            }
            ForEach(binding.uses) { $use in
              VStack(alignment: .leading) {
                HStack {
                  TextField(L("变量", "Variable"), text: $use.name, prompt: Text("API_KEY"))
                  Button(L("移除", "Remove")) {
                    let id = use.id
                    binding.wrappedValue.uses.removeAll { $0.id == id }
                  }
                }
                TextField(L("位置", "Position"), text: $use.position)
                TextField(
                  L("完整模板", "Full Template"), text: $use.format,
                  prompt: Text("Bearer [[kms:API_KEY]]"))
              }
            }
            Button(L("添加变量位置", "Add Substitution")) {
              let key = host.variables.first?.name ?? "API_KEY"
              binding.wrappedValue.uses.append(HTTPUse(name: key, format: "Bearer [[kms:\(key)]]"))
            }
            Text(
              L(
                "位置可填 header:Authorization、json:/tenant、form:id 或 text。Authorization 和纯文本需要完整模板。",
                "Use header:Authorization, json:/tenant, form:id, or text. Authorization and plain text require a full template."
              )
            )
            .font(.callout).foregroundStyle(.secondary)
          }
          Section(L("会话变量可用范围", "Session Variable Scope")) {
            HStack {
              ForEach(
                [
                  L("同一应用版本", "Same App Version"), L("同一会话", "Same Session"),
                  L("同一输入域名", "Same Input Host"),
                ], id: \.self
              ) {
                Text($0).padding(5).background(.quaternary, in: Capsule())
              }
            }
          }
        default:
          Section {
            if !host.pre.source.isEmpty {
              Button(
                L(
                  "公共 Pre · \(host.pre.name) · \(host.pre.modeTitle)",
                  "Shared Pre · \(host.pre.name) · \(host.pre.modeTitle)")
              ) { navigation.page = 2 }.buttonStyle(
                .link)
            }
            ScriptCard(script: binding.pre, phase: "Pre", samples: scripts(true, excluding: r.id))
            Text(L("请求转发 → ", "Forward Request → ") + r.responseTitle).foregroundStyle(.secondary)
            ScriptCard(
              script: binding.post, phase: "Post", samples: scripts(false, excluding: r.id))
            if !host.post.source.isEmpty {
              Button(
                L(
                  "公共 Post · \(host.post.name) · \(host.post.modeTitle)",
                  "Shared Post · \(host.post.name) · \(host.post.modeTitle)")
              ) { navigation.page = 2 }
              .buttonStyle(.link)
            }
            if r.response == "stream"
              && ((!r.post.source.isEmpty && r.post.body)
                || (!host.post.source.isEmpty && host.post.body))
            {
              Text(
                L(
                  "读取响应正文需要在映射页选择缓冲后透传或仅返回处理结果。",
                  "To read the response body, choose Buffer & Forward or Result Only under Mapping."
                )
              ).foregroundStyle(.orange)
            }
            Button(L("模拟调试", "Simulation")) { test(r, "pre") }
          }
        }
      }.formStyle(.grouped)
    }
  }
}

private struct ScriptCard: View {
  @Binding var script: HTTPScript
  let phase: String
  let samples: [HTTPScript]
  @State private var editing = false
  @State private var draft = HTTPScript()
  @State private var permissions = false
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text(phase).font(.headline)
        if !script.source.isEmpty { Text("\(script.name) · Python v\(script.version)") }
        Spacer()
        if script.source.isEmpty && !samples.isEmpty {
          Menu(L("复用代码", "Reuse Code")) {
            ForEach(Array(samples.enumerated()), id: \.offset) { _, source in
              Button("\(source.name) v\(source.version)") {
                // Copy code only. Each new binding starts without privileges or process reuse.
                draft = HTTPScript(
                  name: source.name, source: source.source, version: source.version)
                permissions = true
                editing = true
              }
            }
          }.fixedSize().help(
            L(
              "仅复制代码，权限和运行方式独立设置。",
              "Copies only the code. Set permissions and execution mode separately."))
        }
        Button(script.source.isEmpty ? L("添加脚本", "Add Script") : L("编辑脚本", "Edit Script")) {
          draft =
            script.source.isEmpty
            ? HTTPScript(
              name: phase.lowercased() + "_hook",
              source: "def \(phase.lowercased())(ctx):\n    pass\n") : script
          permissions = false
          editing = true
        }
        if !script.source.isEmpty { Button(L("移除", "Remove")) { script = HTTPScript() } }
      }
      if !script.source.isEmpty {
        Picker(L("执行方式", "Execution"), selection: $script.mode) {
          Text(L("脚本独立进程执行", "Separate Process")).tag("oneshot")
          Text(L("进程池执行", "Process Pool")).tag("pooled")
        }.pickerStyle(.segmented)
        if script.mode == "pooled" {
          Text(script.poolNotice).foregroundStyle(.orange)
        }
      }
    }
    .onDisappear {
      editing = false
      draft = HTTPScript()
    }
    .sheet(isPresented: $editing, onDismiss: { draft = HTTPScript() }) {
      VStack(alignment: .leading, spacing: 12) {
        HStack {
          Text(L("编辑 \(phase) 脚本", "Edit \(phase) Script")).font(.title2.bold())
          Spacer()
          Text("Python").foregroundStyle(.secondary)
        }
        TextField(L("脚本名称", "Script Name"), text: $draft.name)
        TextEditor(text: $draft.source).disableAutocorrection(true).font(
          .system(.body, design: .monospaced)
        )
        .border(.quaternary).frame(minHeight: 175)
        DisclosureGroup(L("脚本权限", "Script Permissions"), isExpanded: $permissions) {
          Grid(alignment: .leading) {
            field(L("读取变量", "Read Variables"), $draft.read)
            field(L("更新 request 变量", "Update Request Variables"), $draft.requestWrites)
            field(L("更新 session 变量", "Update Session Variables"), $draft.sessionWrites)
            field(L("辅助接口 ctx.http", "Helpers · ctx.http"), $draft.helpers)
            field(L("读取 Header", "Read Headers"), $draft.headers)
            Toggle(
              phase == "Pre"
                ? L("读取并渲染请求正文", "Read and render the request body")
                : L("读取上游响应正文", "Read the upstream response body"), isOn: $draft.body)
          }.padding(.top, 6)
        }
        HStack {
          Spacer()
          Button(L("取消", "Cancel")) { editing = false }.keyboardShortcut(.cancelAction)
          Button(L("保存草稿", "Save Draft")) {
            if !script.source.isEmpty && script.source != draft.source { draft.version += 1 }
            script = draft
            editing = false
          }.buttonStyle(.borderedProminent).disabled(draft.name.isEmpty || draft.source.isEmpty)
        }
      }.padding(20).frame(width: 650, height: 550)
    }
  }
  private func field(_ title: String, _ value: Binding<String>) -> some View {
    GridRow {
      Text(title)
      TextField(title, text: value, prompt: Text(L("多个名称用逗号分隔", "Separate names with commas")))
        .labelsHidden()
    }
  }
}

// Use the worker's RE2 compiler for inline validation. Do not send other draft fields.
private struct PathCheck: View {
  let regex: Bool
  let path: String
  let output: String
  @EnvironmentObject private var model: Manager
  @State private var issue = ""

  var body: some View {
    Text(issue).foregroundStyle(.red).frame(height: issue.isEmpty ? 0 : nil)
      .task(id: [String(regex), path, output]) {
        issue = ""
        if !regex && path == "/" && output.isEmpty { return }
        do {
          try await Task.sleep(nanoseconds: 400_000_000)
          let rule = HTTPRoute(name: "path", regex: regex, path: path, output: output)
          let host = HTTPDomain(input: "path.test", origin: "https://path.test", routes: [rule])
          _ = try await model.preview(
            HTTPPreview(action: "validate", config: HTTPConfig(hosts: [host])))
        } catch {
          guard !Task.isCancelled else { return }
          let message = (error as? Failure)?.message ?? L("路径校验失败", "Path validation failed")
          let prefix = L("第 1 条规则 · ", "Rule 1 · ")
          issue = message.hasPrefix(prefix) ? String(message.dropFirst(prefix.count)) : message
        }
      }
  }
}
