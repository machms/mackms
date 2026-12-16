import Foundation
import Security

let args = CommandLine.arguments
guard args.count == 3, args[1].hasPrefix("dev.machms.probe."),
  UUID(uuidString: String(args[1].dropFirst("dev.machms.probe.".count))) != nil
else { exit(2) }
for explicitGroup in [true, false] {
  var query: [CFString: Any] = [
    kSecClass: kSecClassGenericPassword,
    kSecAttrService: args[1], kSecAttrAccount: "check",
    kSecUseDataProtectionKeychain: true, kSecAttrSynchronizable: false,
    kSecReturnData: true,
  ]
  if explicitGroup { query[kSecAttrAccessGroup] = args[2] }
  var data: CFTypeRef?
  let result = SecItemCopyMatching(query as CFDictionary, &data)
  guard result == errSecMissingEntitlement || result == errSecItemNotFound, data == nil else {
    fputs("隔离检查失败，状态 \(result)\n", stderr)
    exit(1)
  }
}
print("隔离检查通过")
