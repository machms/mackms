import Foundation

// Client-side connection text for the local listener. It never contains a password,
// token, private key or upstream credential.
struct ConnectionCommand: Equatable {
  let title: String
  let text: String

  static func supports(_ kind: String) -> Bool { ["ssh", "mysql", "redis"].contains(kind) }

  static func make(
    kind: String, name: String, port: String, access: String, username: String, database: String?
  ) throws -> ConnectionCommand? {
    guard supports(kind) else { return nil }
    guard let number = Int(port), (1024...65535).contains(number) else {
      throw Failure(L("请先填写 1024 到 65535 的本地端口。", "Enter a local port from 1024 to 65535 first."))
    }
    let host = "127.0.0.1"
    switch kind {
    case "ssh":
      if access == "session" && username.isEmpty {
        throw Failure(L("请先设置固定账号，或使用 mkms ssh \(name)。",
                        "Set a fixed login first, or use mkms ssh \(name)."))
      }
      let target = access == "session" ? "\(username)@\(host)" : host
      return ConnectionCommand(title: L("SSH 命令", "SSH Command"), text: "ssh \(target) -p \(number)")
    case "mysql":
      let path = database.flatMap(encoded).map { "/" + $0 } ?? ""
      return ConnectionCommand(title: "JDBC URL", text: "jdbc:mysql://\(host):\(number)\(path)")
    default:
      let index = database.flatMap { $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) ? $0 : nil }
      return ConnectionCommand(
        title: "Redis URL", text: "redis://\(host):\(number)" + (index.map { "/" + $0 } ?? ""))
    }
  }

  private static func encoded(_ name: String) -> String? {
    guard !name.isEmpty else { return nil }
    return name.addingPercentEncoding(
      withAllowedCharacters: CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"))
  }
}
