import Foundation
import Security

struct HTTPPreview: Encodable {
  var action = "match"
  var host = ""
  var method = "GET"
  var path = "/"
  var headers = ""
  var body = ""
  var variables = ""
  var session = ""
  var mock = ""
  var status = 200
  var config = HTTPConfig()
}

struct HTTPReport: Decodable {
  struct MatchInfo: Decodable {
    let URL, Rule, ID: String
    let Captures, Candidates, Scripts, Variables: [String]?
  }
  let Match: MatchInfo?
  let Output, Error: String
  let Changes: [String]?
}

func verifiedHelper(_ url: URL, team: String, role: String) throws -> SecRequirement {
  var code: SecStaticCode?
  var rule: SecRequirement?
  let policy = requirement(team, "dev.machms.\(team).\(role)")
  guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
    SecRequirementCreateWithString(policy as CFString, [], &rule) == errSecSuccess, let rule,
    SecStaticCodeCheckValidity(code, [], rule) == errSecSuccess
  else {
    throw Failure(L("辅助程序验签失败，请重新构建应用", "Helper signature verification failed. Rebuild the app."))
  }
  return rule
}

func verifiedProcess(_ process: Process, rule: SecRequirement) throws {
  var guest: SecCode?
  let attributes = [kSecGuestAttributePid: process.processIdentifier] as CFDictionary
  guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
    let guest, SecCodeCheckValidity(guest, [], rule) == errSecSuccess
  else { throw Failure(L("运行中的辅助程序身份不匹配", "The running helper has an unexpected identity.")) }
}

// Invoked off the main thread. Only the draft and synthetic inputs enter this pipe.
func inspectHTTP(_ q: HTTPPreview, executable url: URL, team: String) throws -> HTTPReport {
  let rule = try verifiedHelper(url, team: team, role: "proxy")
  if q.config.hasScripts {
    _ = try verifiedHelper(
      url.deletingLastPathComponent().appendingPathComponent("kms-python"),
      team: team, role: "python")
  }
  let bytes = try JSONEncoder().encode(q)
  guard bytes.count <= 2 * 1024 * 1024 else {
    throw Failure(L("模拟数据过大", "Simulation data is too large."))
  }
  let process = Process()
  let input = Pipe()
  let output = Pipe()
  process.executableURL = url
  process.environment = ["MACKMS_LANGUAGE": AppLanguage.current.rawValue]
  process.arguments = ["--preview"]
  process.standardInput = input
  process.standardOutput = output
  process.standardError = FileHandle.nullDevice
  try process.run()
  let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
  DispatchQueue.global().asyncAfter(deadline: .now() + 15, execute: timeout)
  defer {
    timeout.cancel()
    if process.isRunning { process.terminate() }
  }
  try verifiedProcess(process, rule: rule)
  try input.fileHandleForWriting.write(contentsOf: bytes)
  try input.fileHandleForWriting.close()
  let result = try output.fileHandleForReading.readToEnd() ?? Data()
  process.waitUntilExit()
  guard process.terminationStatus == 0,
    let report = try? JSONDecoder().decode(HTTPReport.self, from: result)
  else {
    throw Failure(
      L("无法完成离线校验，请检查配置或执行器", "Offline validation failed. Check the configuration and runner."))
  }
  if !report.Error.isEmpty { throw Failure(report.Error) }
  return report
}

extension HTTPConfig {
  var hasScripts: Bool {
    hosts.contains { h in
      !h.pre.source.isEmpty || !h.post.source.isEmpty
        || h.routes.contains { !$0.pre.source.isEmpty || !$0.post.source.isEmpty }
    }
  }
  func requiresRebind(from old: HTTPConfig?) -> Bool {
    guard let old else { return false }
    return hosts.contains { next in
      !next.variables.isEmpty
        && !old.hosts.contains {
          $0.id == next.id && $0.input == next.input && $0.origin == next.origin
            && $0.helpers == next.helpers
        }
    }
  }
}
