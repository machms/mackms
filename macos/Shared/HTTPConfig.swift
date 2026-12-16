import Foundation

struct HTTPConfig: Codable, Equatable {
  var group = ""
  var hosts = [HTTPDomain()]
  var dependencies: Set<String> {
    Set(hosts.flatMap { $0.variables.map(\.path) }.filter { !$0.isEmpty })
  }
  // This metadata is already stored in Keychain. Keep its wire format stable
  // and localize only at display time, including previously saved profiles.
  var summary: String {
    let rules = hosts.flatMap(\.routes)
    let scripts = (hosts.flatMap { [$0.pre, $0.post] } + rules.flatMap { [$0.pre, $0.post] })
      .filter { !$0.source.isEmpty }
    let pooled = scripts.filter { $0.mode == "pooled" }.count
    return "\(hosts.count) 个域名 · \(rules.count) 条规则"
      + (scripts.isEmpty ? "" : " · 独立进程 \(scripts.count - pooled) · 进程池 \(pooled)")
  }

  static func localizedSummary(_ summary: String?) -> String? {
    guard let summary, AppLanguage.current == .english,
      let match = summary.wholeMatch(of: #/(\d+) 个域名 · (\d+) 条规则(?: · 独立进程 (\d+) · 进程池 (\d+))?/#)
    else { return summary }
    var result =
      "\(match.1) \(match.1 == "1" ? "domain" : "domains") · \(match.2) \(match.2 == "1" ? "route" : "routes")"
    if let separate = match.3, let pooled = match.4 {
      result += " · Separate Process \(separate) · Process Pool \(pooled)"
    }
    return result
  }
}

struct HTTPDomain: Identifiable, Codable, Equatable {
  var id = UUID()
  var input = ""
  var origin = ""
  var variables = [HTTPVariable]()
  var helpers = [HTTPHelper]()
  var pre = HTTPScript()
  var post = HTTPScript()
  var routes = [HTTPRoute]()
}

struct HTTPVariable: Identifiable, Codable, Equatable {
  var id = UUID()
  var name = ""
  var path = ""
  var field = ""
}

struct HTTPHelper: Identifiable, Codable, Equatable {
  var id = UUID()
  var name = ""
  var method = "GET"
  var url = ""
}

struct HTTPRoute: Identifiable, Codable, Equatable {
  var id = UUID()
  var name = ""
  var method = "GET"
  var regex = false
  var path = "/"
  var output = ""
  var uses = [HTTPUse]()
  var pre = HTTPScript()
  var post = HTTPScript()
  var response = "stream"
}

struct HTTPUse: Identifiable, Codable, Equatable {
  var id = UUID()
  var name = ""
  var position = "header:Authorization"
  var format = ""
}

struct HTTPScript: Codable, Equatable {
  var name = ""
  var source = ""
  var mode = "oneshot"
  var read = ""
  var requestWrites = ""
  var sessionWrites = ""
  var helpers = ""
  var headers = ""
  var body = false
  var version = 1
}

extension HTTPScript {
  var modeTitle: String {
    mode == "pooled" ? L("进程池执行", "Process Pool") : L("独立进程", "Separate Process")
  }

  var poolNotice: String {
    var data = [String]()
    if !read.isEmpty { data.append(read) }
    if body { data.append(L("正文", "body")) }
    if !headers.isEmpty { data.append(headers) }
    if !helpers.isEmpty { data.append(L("辅助接口响应", "helper responses")) }
    let items = data.isEmpty ? L("脚本数据", "script data") : data.joined(separator: L("、", ", "))
    return L(
      "\(items) 可能留在内存中，直到进程回收。", "The process may retain \(items) in memory until it exits.")
  }
}

extension HTTPRoute {
  var responseTitle: String {
    switch response {
    case "buffer": return L("缓冲后透传", "Buffer & Forward")
    case "local_ack": return L("仅返回处理结果", "Result Only")
    default: return L("流式透传", "Stream")
    }
  }
}
