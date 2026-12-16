import Foundation

// Never read a user's profiles during the isolation check. The observer can
// only ask for this random disposable service and never receives a secret.
func probe(group: String) throws {
  let test = Vault(group: group, service: "dev.machms.probe." + UUID().uuidString)
  var entry = Profile(name: "check", kind: "env", values: ["token": UUID().uuidString])
  try test.save(entry, creating: true)
  var cleaned = false
  defer { if !cleaned { try? test.delete(entry.name) } }
  guard try test.get(entry.name).values == entry.values, try test.list().count == 1 else {
    throw Failure(L("测试条目读取失败", "Could not read the test entry."))
  }
  entry.values["token"] = UUID().uuidString
  try test.save(entry, creating: false)
  guard try test.get(entry.name).values == entry.values else {
    throw Failure(L("更新验证失败", "Could not verify the update."))
  }
  let env = EnvironmentProfile(
    name: "check",
    mappings: [
      EnvironmentMapping(path: "check", field: "token", variable: "DEMO")
    ])
  try test.saveEnvironment(env, replacing: nil)
  var key = env.name
  defer { try? test.deleteEnvironment(key) }
  var renamed = env
  renamed.name = "renamed"
  try test.saveEnvironment(renamed, replacing: key)
  key = renamed.name
  guard try test.environments() == [renamed], try test.get("check").values == entry.values else {
    throw Failure(L("环境配置隔离或重命名失败", "Could not verify profile isolation or renaming."))
  }
  try test.deleteEnvironment(key)
  guard try test.environments().isEmpty else {
    throw Failure(L("环境配置清理失败", "Could not remove the test profile."))
  }
  let route = HTTPRoute(
    name: "test",
    pre: HTTPScript(
      name: "test",
      source: "def pre(ctx):\n    pass\n#" + String(repeating: "a", count: 24 * 1024)))
  let config = HTTPConfig(hosts: [
    HTTPDomain(input: "test.example", origin: "https://api.example", routes: [route])
  ])
  let proxy = Profile(
    name: "http", kind: "http", values: [:], port: 18081, access: "session", http: config)
  try test.save(proxy, creating: true)
  do {
    defer { try? test.delete(proxy.name) }
    guard try test.get(proxy.name).http == config,
      try test.list().first(where: { $0.name == proxy.name })?.fields == []
    else { throw Failure(L("HTTP 配置读取失败", "Could not read the HTTP configuration.")) }
  }
  print(test.service)
  fflush(stdout)
  guard readLine() == "done" else {
    throw Failure(L("外部验证中断", "External verification was interrupted."))
  }
  try test.delete(entry.name)
  cleaned = true
  guard try test.list().isEmpty else {
    throw Failure(L("测试条目未清理", "The test entry was not removed."))
  }
  print(L("Keychain 读写验证通过", "Keychain CRUD OK"))
}
