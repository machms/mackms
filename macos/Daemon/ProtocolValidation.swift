import Foundation

extension ProtocolSpec {
  func validate(_ values: [String: String], previous: Profile?, changes: [String: String]) throws {
    let allowed = Set(fields.map(\.key))
    guard Set(values.keys).isSubset(of: allowed) else {
      throw Failure(L("代理上游字段无效", "Invalid upstream proxy field."))
    }
    for field in fields {
      let value = values[field.key] ?? ""
      if value.isEmpty {
        guard !field.required, (values[field.requiredWith] ?? "").isEmpty else {
          throw Failure(L("缺少上游字段 \(field.label)", "Missing upstream field “\(field.label)”."))
        }
      } else {
        try field.validate(value)
      }
    }
    // Never let a partial update move retained credentials to a new destination.
    if let old = previous,
      fields.contains(where: { $0.target && (old.values[$0.key] ?? "") != (values[$0.key] ?? "") })
    {
      guard old.values.keys.allSatisfy({ changes[$0] != nil }) else {
        throw Failure(
          L("更改上游时需要重新录入完整配置", "Re-enter the full configuration when changing the upstream."))
      }
    }
  }
}
