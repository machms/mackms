import Foundation

// A profile stores references only. Credential values stay in the daemon.
struct EnvironmentMapping: Codable, Equatable, Identifiable {
  private(set) var id = UUID()
  var path = ""
  var field = ""
  var variable = ""
  var reference: String { "kms://\(path)/\(field)" }
}

struct EnvironmentProfile: Codable, Identifiable, Equatable {
  var name: String
  var mappings: [EnvironmentMapping]
  var version = UUID().uuidString
  var id: String { name }
  var command: String { "mkms run -p \(name) -- python ./xx.py" }

  func references(entries: [Summary], allowEmpty: Bool = false) throws -> [String: String] {
    guard Self.validName(name) else {
      throw Failure(
        L(
          "配置名只能用字母、数字、下划线和连字符，不能以连字符开头。",
          "Use letters, numbers, underscores and hyphens. The profile name cannot start with a hyphen."
        ))
    }
    guard allowEmpty || !mappings.isEmpty else { throw Failure(L("请添加一条映射。", "Add a mapping.")) }
    var refs = [String: String]()
    for row in mappings {
      guard
        row.variable.range(of: #"^[A-Za-z_][A-Za-z0-9_]{0,127}\z"#, options: .regularExpression)
          != nil
      else {
        throw Failure(L("请填写有效的环境变量名。", "Enter a valid environment variable name."))
      }
      guard refs[row.variable] == nil else {
        throw Failure(
          L(
            "环境变量名 \(row.variable) 重复。",
            "The environment variable \(row.variable) is already mapped."))
      }
      guard
        entries.contains(where: {
          $0.kind == "env" && $0.name == row.path && $0.fields.contains(row.field)
        })
      else {
        throw Failure(
          L(
            "请为 \(row.variable) 选择可注入的条目和字段。",
            "Select an available entry and field for \(row.variable)."))
      }
      refs[row.variable] = row.reference
    }
    return refs
  }

  static func validName(_ value: String) -> Bool {
    value.range(of: #"^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}\z"#, options: .regularExpression) != nil
  }
}
