import Foundation

// Synthetic upstream values used only for local tests. No Keychain access.
extension ProtocolSpec {
  var testValues: [String: String] {
    let samples = [
      "host": "127.0.0.1", "port": "1", "username": "restricted", "password": "sample-upstream",
      "ak": "sample-key", "sk": "sample-upstream", "region": "cn-hangzhou",
      "bucket": "example-bucket", "endpoint": "oss-cn-hangzhou.aliyuncs.com",
      "brokers": "localhost:1,localhost:2", "mechanism": "SCRAM-SHA-256",
    ]
    if id == "ssh" { return ["host":"127.0.0.1", "port":"22", "username":"tester", "password":"ssh-sample"] }
    var values = Dictionary(
      uniqueKeysWithValues: fields.filter(\.required).map {
        ($0.key, samples[$0.key] ?? $0.options.first ?? "sample-upstream")
      })
    if id == "kafka" {
      values["username"] = "restricted"
      values["password"] = "sample-upstream"
    }
    if id == "trino" {
      values["password"] = "sample-upstream"
    }
    return values
  }
}

private func checkLocalization() throws {
  precondition(AppLanguage.preferred(["fr", "zh-Hans-CN", "en"]) == .chinese)
  precondition(AppLanguage.preferred(["zh_CN"]) == .chinese)
  precondition(AppLanguage.preferred(["en_US", "zh"]) == .english)
  precondition(AppLanguage.preferred(["ja"]) == .english)
  precondition(AppLanguage.preferred([]) == .english)
  let old = try JSONDecoder().decode(Request.self, from: Data(#"{"action":"status"}"#.utf8))
  precondition(old.language == nil)
  let config = HTTPConfig()
  let legacy = "2 个域名 · 1 条规则 · 独立进程 1 · 进程池 2"
  let redis = proxySpecs["redis"]!
  AppLanguage.$current.withValue(.english) {
    precondition(MacKMSVersion.display("0.1.0-beta-dev") == "0.1.0 Beta · Development")
    precondition(HTTPConfig.localizedSummary(config.summary) == "1 domain · 0 routes")
    precondition(
      HTTPConfig.localizedSummary(legacy)
        == "2 domains · 1 route · Separate Process 1 · Process Pool 2")
    precondition(HTTPConfig.localizedSummary("订单") == "订单")
    precondition(redis.fields.first?.label == "Upstream Host")
    for spec in protocolList {
      for text in [spec.name, spec.hint] + spec.fields.map(\.label) {
        precondition(
          !text.isEmpty && text.range(of: #"\p{Han}"#, options: .regularExpression) == nil)
      }
    }
  }
  AppLanguage.$current.withValue(.chinese) {
    precondition(MacKMSVersion.display("0.1.0-beta") == "0.1.0 内测版")
    precondition(HTTPConfig.localizedSummary(legacy) == legacy)
    precondition(redis.fields.first?.label == "上游主机")
    precondition(proxySpecs["aliyun-oss"]?.name == "阿里云 OSS")
  }
}

func checkProtocolValidation() throws {
  try checkLocalization()
  struct Sample: Decodable {
    let kind, key, value: String
    let valid: Bool
  }
  let url = URL(fileURLWithPath: "internal/catalog/testdata/fields.json")
  let samples = try JSONDecoder().decode([Sample].self, from: Data(contentsOf: url))
  for sample in samples {
    let spec = proxySpecs[sample.kind]!
    var values = spec.testValues
    values[sample.key] = sample.value
    if sample.key == "expires" { values["token"] = "sample" }
    if sample.kind == "kafka" && sample.key == "mechanism" && sample.value == "NONE" {
      values["username"] = nil
      values["password"] = nil
    }
    if sample.kind == "trino" && sample.key == "auth" && sample.value == "NONE" {
      values["password"] = nil
    }
    let accepted = (try? spec.validate(values, previous: nil, changes: values)) != nil
    precondition(accepted == sample.valid, "校验结果不一致 \(sample.kind).\(sample.key) \(sample.value)")
  }
}
