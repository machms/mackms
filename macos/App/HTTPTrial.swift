import SwiftUI

struct HTTPTrial: Identifiable {
  let id = UUID()
  let domain: HTTPDomain
  let route: HTTPRoute
  let mode: String

  func sample(_ action: String) -> HTTPPreview {
    var q = HTTPPreview(
      action: action, host: domain.input, method: route.method,
      path: route.regex ? "/" : route.path,
      variables: domain.variables.map { $0.name + "=demo" }.joined(separator: "\n"),
      mock: domain.helpers.map { $0.name + #"={"unix":101}"# }.joined(separator: "\n"),
      config: HTTPConfig(hosts: [domain]))
    if action == "pre" {
      var seen = Set<String>()
      q.headers = route.uses.compactMap { u in
        guard u.position.hasPrefix("header:"), seen.insert(u.position.lowercased()).inserted else {
          return nil
        }
        return String(u.position.dropFirst(7)) + ": "
          + (u.format.isEmpty ? "[[kms:\(u.name)]]" : u.format)
      }.joined(separator: "\n")
    } else if action == "post" {
      q.headers = "Content-Type: application/json"
      q.body =
        #"{"code":0,"message":"success","data":{"token":"demo","expires_in":3600,"cursor":"page-02"}}"#
    }
    return q
  }
}

struct HTTPMatcher: View {
  @EnvironmentObject private var model: Manager
  let config: HTTPConfig
  @Binding var host: String
  let select: (UUID, UUID) -> Void
  @State private var method = "GET"
  @State private var path = "/"
  @State private var report: HTTPReport?
  @State private var error = ""
  @State private var working = false
  @State private var matchTask: Task<Void, Never>?
  private let editing: UUID?

  init(
    config: HTTPConfig, host: Binding<String>, current: HTTPRoute?,
    select: @escaping (UUID, UUID) -> Void
  ) {
    self.config = config
    self._host = host
    self.select = select
    self.editing = current?.id
    self._method = State(initialValue: current?.method ?? "GET")
    self._path = State(initialValue: current?.regex == false ? current?.path ?? "/" : "/")
  }

  private func invalidate() {
    matchTask?.cancel()
    report = nil
    error = ""
    working = false
  }

  private func scriptLabel(_ value: String) -> String {
    let parts = value.components(separatedBy: " · ")
    guard parts.count == 2, ["oneshot", "pooled"].contains(parts[1]) else { return value }
    return parts[0] + " · " + HTTPScript(mode: parts[1]).modeTitle
  }

  private func run() {
    let q = HTTPPreview(host: host, method: method, path: path, config: config)
    invalidate()
    working = true
    matchTask = Task {
      defer { if !Task.isCancelled { working = false } }
      do {
        let result = try await model.preview(q)
        if !Task.isCancelled { report = result }
      } catch {
        if !Task.isCancelled {
          self.error = (error as? Failure)?.message ?? L("试匹配失败", "Route test failed")
        }
      }
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 8) {
      HStack {
        Text(L("离线试匹配", "Offline Route Test")).bold()
        Text(L("不读密钥，不执行脚本", "Doesn’t read secrets or run scripts.")).font(.caption)
          .foregroundStyle(
            .secondary)
        Spacer()
        Button(L("试匹配", "Test Route"), action: run).disabled(working)
      }
      HStack {
        TextField("Host", text: $host)
        Picker(L("方法", "Method"), selection: $method) {
          Text("GET").tag("GET")
          Text("POST").tag("POST")
        }.labelsHidden().frame(width: 82)
        TextField(L("路径和查询串", "Path and query"), text: $path).onSubmit(run)
      }.disabled(working)
      if !error.isEmpty { Text(error).foregroundStyle(.red) }
      if let m = report?.Match {
        ScrollView {
          VStack(alignment: .leading, spacing: 4) {
            HStack {
              if let id = UUID(uuidString: m.ID),
                let domain = config.hosts.first(where: { $0.routes.contains { $0.id == id } })
              {
                if let editing, id != editing {
                  Text(L("命中其他规则", "A different route matched")).foregroundStyle(.orange)
                }
                Button(L("命中 · ", "Matched · ") + m.Rule) { select(domain.id, id) }.buttonStyle(
                  .link)
              } else {
                Text(L("原样转发", "Forward unchanged"))
              }
              Text(m.URL).monospaced().textSelection(.enabled)
            }
            if let candidates = m.Candidates, candidates.count > 1 {
              Text(L("匹配顺序 ", "Match order · ") + candidates.joined(separator: " → "))
            }
            Text(
              ((m.Captures ?? []) + (m.Scripts ?? []).map(scriptLabel) + (m.Variables ?? []))
                .joined(
                  separator: " · ")
            )
            .foregroundStyle(.secondary)
          }.frame(maxWidth: .infinity, alignment: .leading)
        }
      }
    }.padding(12)
      .onChange(of: config) { _ in invalidate() }
      .onChange(of: [host, method, path]) { _ in invalidate() }
      .onDisappear { invalidate() }
  }
}

struct HTTPTrialView: View {
  let trial: HTTPTrial
  @EnvironmentObject private var model: Manager
  @Environment(\.dismiss) private var dismiss
  @State private var q: HTTPPreview
  @State private var other: HTTPPreview
  @State private var report: HTTPReport?
  @State private var error = ""
  @State private var busy = false
  @State private var execution: Task<Void, Never>?
  @State private var status = "200"
  private var testing: Bool { trial.mode == "test" }

  init(trial: HTTPTrial) {
    self.trial = trial
    _q = State(initialValue: trial.sample(trial.mode == "test" ? "match" : trial.mode))
    _other = State(initialValue: trial.sample(trial.mode == "post" ? "pre" : "post"))
  }

  private func run() {
    guard !busy else { return }
    report = nil
    error = ""
    var input = q
    if input.action == "post" {
      guard let code = Int(status), (200...599).contains(code) else {
        error = L("响应状态码应为 200 到 599。", "Enter an HTTP status code from 200 to 599.")
        return
      }
      input.status = code
    }
    busy = true
    execution = Task {
      defer { busy = false }
      do { report = try await model.preview(input) } catch {
        if !Task.isCancelled {
          self.error = (error as? Failure)?.message ?? L("模拟失败", "Simulation failed")
        }
      }
    }
  }
  private func reset() {
    q = trial.sample(q.action)
    if q.action == "post" { status = String(q.status) }
    report = nil
    error = ""
  }

  private func area(_ title: String, _ text: Binding<String>, _ height: CGFloat = 52) -> some View {
    VStack(alignment: .leading, spacing: 5) {
      Text(title).fontWeight(.medium)
      TextEditor(text: text).disableAutocorrection(true).font(
        .system(.callout, design: .monospaced)
      ).frame(height: height).border(.quaternary)
    }
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack {
        Text(testing ? L("测试路径正则", "Test Path Regex") : L("模拟调试", "Simulation")).font(
          .title2.bold())
        Spacer()
        if !testing {
          Button(L("恢复示例", "Reset Sample")) { reset() }
          Picker(
            L("阶段", "Phase"),
            selection: Binding(
              get: { q.action },
              set: { value in
                guard value != q.action else { return }
                let outgoing = q
                q = other
                other = outgoing
              })
          ) {
            Text("Pre").tag("pre")
            Text("Post").tag("post")
          }.labelsHidden().pickerStyle(.segmented).fixedSize()
        }
      }
      Text(
        testing
          ? trial.route.path : "\(trial.domain.input) · \(trial.route.name) · \(trial.route.path)"
      )
      .monospaced().lineLimit(2).textSelection(.enabled)
      HStack {
        Picker(L("方法", "Method"), selection: $q.method) {
          Text("GET").tag("GET")
          Text("POST").tag("POST")
        }.labelsHidden().frame(width: 90).disabled(testing)
        TextField(L("Path 样例", "Sample path"), text: $q.path).onSubmit(run)
        Button(testing ? L("测试", "Test") : L("模拟执行", "Run Simulation"), action: run).buttonStyle(
          .borderedProminent)
      }
      if !testing {
        HStack(alignment: .top, spacing: 12) {
          VStack {
            area(L("模拟变量 · 每行 名称=值", "Variables · One NAME=value per line"), $q.variables, 70)
            area(L("会话变量原值", "Initial Session Variables"), $q.session, 70)
            area(L("辅助接口模拟响应", "Mock Helper Responses"), $q.mock, 65)
          }
          VStack {
            if q.action == "post" {
              TextField(L("响应状态码", "Status Code"), text: $status)
              area(L("原始响应头", "Original Response Headers"), $q.headers)
              area(L("原始响应体", "Original Response Body"), $q.body, 132)
            } else {
              area(L("请求头", "Request Headers"), $q.headers, 95)
              area(L("请求体", "Request Body"), $q.body, 143)
            }
          }
        }
      }
      Divider()
      if !error.isEmpty { Text(error).foregroundStyle(.red) }
      ScrollView {
        if let report, let m = report.Match {
          VStack(alignment: .leading, spacing: 6) {
            Text(
              m.Rule.isEmpty
                ? (testing ? L("未匹配", "No match") : L("未匹配，原样转发", "No match · Forward unchanged"))
                : L("命中 · ", "Matched · ") + m.Rule
            ).font(.headline)
            if let values = m.Captures { Text(values.joined(separator: " · ")).monospaced() }
            if !testing {
              Text(
                q.action == "pre"
                  ? L("实际请求 · 未发送", "Final Request · Not Sent") : L("返回结果", "Response")
              ).foregroundStyle(.secondary)
              Text(report.Output).monospaced()
              if let changes = report.Changes, !changes.isEmpty {
                Text(L("变量变化", "Variable Changes")).fontWeight(.medium)
                Text(changes.joined(separator: "\n")).monospaced()
              }
            }
          }.textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
        }
      }
      HStack {
        if !testing {
          Text(
            L(
              "仅使用模拟数据，不联网、不写入真实会话。",
              "Offline simulation. Uses mock data and leaves live sessions unchanged.")
          ).foregroundStyle(.secondary)
        }
        Spacer()
        Button(L("关闭", "Close")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
    }.padding(18).disabled(busy).frame(width: 665, height: testing ? 320 : 640)
      .onChange(of: [
        q.action, q.method, q.path, q.variables, q.session, q.mock, q.body, q.headers,
        status,
      ]) { _ in
        report = nil
        error = ""
      }
      .onDisappear {
        execution?.cancel()
        q = HTTPPreview()
        other = HTTPPreview()
        report = nil
        error = ""
      }
  }
}
