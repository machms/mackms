import CryptoKit
import Foundation

struct ReleaseVersion: Comparable {
  let numbers: [Int]
  let beta: Bool
  var numeric: String { numbers.map(String.init).joined(separator: ".") }
  var label: String { numeric + (beta ? "-beta" : "") }

  init?(_ value: String, local: Bool = false) {
    var text = value
    if local && text.hasSuffix("-dev") { text.removeLast(4) }
    beta = text.hasSuffix("-beta")
    if beta { text.removeLast(5) }
    let parts = text.split(separator: ".", omittingEmptySubsequences: false)
    numbers = parts.compactMap { Int($0) }
    guard parts.count == 3, numbers.count == 3, numbers.allSatisfy({ $0 >= 0 }),
      numeric == text else { return nil }
  }

  static func < (lhs: Self, rhs: Self) -> Bool {
    if lhs.numbers == rhs.numbers { return lhs.beta && !rhs.beta }
    return lhs.numbers.lexicographicallyPrecedes(rhs.numbers)
  }
}

struct GitHubRelease: Decodable {
  struct Asset: Decodable {
    let name: String
    let state: String
    let size: Int64
    let digest: String?
    let browserDownloadUrl: String
  }

  let tagName: String
  let draft: Bool
  let prerelease: Bool
  let assets: [Asset]

  static let latest = URL(string: "https://api.github.com/repos/machms/mackms/releases/latest")!
  static let site = URL(string: "https://github.com/machms/mackms/releases")!

  static var architecture: String {
    #if arch(arm64)
      return "arm64"
    #else
      var native: Int32 = 0
      var size = MemoryLayout.size(ofValue: native)
      sysctlbyname("hw.optional.arm64", &native, &size, nil, 0)
      return native == 1 ? "arm64" : "x86_64"
    #endif
  }

  struct Package: Equatable {
    let url: URL
    let size: Int64
    let sha256: String?
    var name: String { url.lastPathComponent }
  }

  struct Check: Equatable {
    let version: ReleaseVersion
    let page: URL
    let package: Package?
  }

  // Only the release that GitHub designates Latest is eligible, including a
  // release with a "-beta" tag. Never search the release list for a higher tag.
  static func parse(_ data: Data, architecture: String = architecture) throws -> Check {
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .convertFromSnakeCase
    guard let release = try? decoder.decode(Self.self, from: data),
      !release.draft, !release.prerelease,
      let version = ReleaseVersion(String(release.tagName.dropFirst(release.tagName.hasPrefix("v") ? 1 : 0)))
    else { throw Failure(L("无法识别 GitHub Latest 版本。", "Unrecognized GitHub Latest release.")) }
    let page = site.appendingPathComponent("tag").appendingPathComponent(release.tagName)
    let base = site.appendingPathComponent("download").appendingPathComponent(release.tagName)
    func uploaded(_ name: String) -> Asset? {
      release.assets.first {
        $0.name == name && $0.state == "uploaded"
          && $0.browserDownloadUrl == base.appendingPathComponent(name).absoluteString
      }
    }
    for arch in [architecture, "arm64-x86_64", "x86_64-arm64"] {
      let name = "MacKMS-\(version.label)-\(arch).dmg"
      guard let asset = uploaded(name), (1...536_870_912).contains(asset.size) else { continue }
      var hash: String?
      if let digest = asset.digest {
        guard digest.range(of: #"^sha256:[a-fA-F0-9]{64}\z"#, options: .regularExpression) != nil
        else { continue }
        hash = String(digest.dropFirst(7)).lowercased()
      } else {
        guard let checksum = uploaded(name + ".sha256"), (1...1024).contains(checksum.size)
        else { continue }
      }
      return Check(version: version, page: page, package: Package(
        url: base.appendingPathComponent(name), size: asset.size, sha256: hash))
    }
    return Check(version: version, page: page, package: nil)
  }

  static func check() async throws -> Check {
    let data = try await ReleaseTransfer.data(latest, limit: 2_097_152)
    return try parse(data)
  }

  static func download(_ package: Package, to directory: URL, team: String) async throws -> URL {
    let expected: String
    if let digest = package.sha256 {
      expected = digest
    } else {
      let data = try await ReleaseTransfer.data(package.url.appendingPathExtension("sha256"), limit: 1024)
      let parts = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isWhitespace)
      guard parts.count == 2, parts[1] == package.name, parts[0].count == 64 else {
        throw Failure(L("安装包校验文件无效。", "Invalid installer checksum file."))
      }
      expected = parts[0].lowercased()
    }
    let file = try await ReleaseTransfer.file(package.url, limit: package.size)
    defer { try? FileManager.default.removeItem(at: file) }
    try verify(file, bytes: package.size, digest: expected)
    try Task.checkCancellation()
    let image = directory.appendingPathComponent(package.name)
    try FileManager.default.moveItem(at: file, to: image)
    do {
      try UpdateInstaller.verifySignature(image, team: team, role: "gui.dmg")
      return image
    } catch {
      try? FileManager.default.removeItem(at: image)
      throw error
    }
  }

  static func verify(_ url: URL, bytes: Int64, digest: String) throws {
    let handle = try FileHandle(forReadingFrom: url)
    defer { try? handle.close() }
    var hasher = SHA256()
    var count: Int64 = 0
    while let chunk = try handle.read(upToCount: 1024 * 1024), !chunk.isEmpty {
      try Task.checkCancellation()
      count += Int64(chunk.count)
      if count > bytes { break }
      hasher.update(data: chunk)
    }
    guard count == bytes, hasher.finalize().map({ String(format: "%02x", $0) }).joined() == digest
    else { throw Failure(L("下载的 DMG 未通过 SHA-256 校验。", "DMG checksum verification failed.")) }
  }
}

private final class ReleaseTransfer: NSObject, URLSessionDownloadDelegate {
  let limit: Int64
  init(limit: Int64) { self.limit = limit }

  static func data(_ url: URL, limit: Int64) async throws -> Data {
    let path = try await file(url, limit: limit)
    defer { try? FileManager.default.removeItem(at: path) }
    return try Data(contentsOf: path)
  }

  static func file(_ url: URL, limit: Int64) async throws -> URL {
    let config = URLSessionConfiguration.ephemeral
    config.httpCookieStorage = nil
    config.urlCredentialStorage = nil
    config.urlCache = nil
    config.timeoutIntervalForRequest = 20
    config.timeoutIntervalForResource = 300
    let session = URLSession(configuration: config)
    defer { session.finishTasksAndInvalidate() }
    var request = URLRequest(url: url)
    request.setValue("MacKMS-Updater", forHTTPHeaderField: "User-Agent")
    if url == GitHubRelease.latest {
      request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
    }
    let (path, response) = try await session.download(for: request, delegate: ReleaseTransfer(limit: limit))
    do {
      let code = (response as? HTTPURLResponse)?.statusCode
      if code == 404 && url == GitHubRelease.latest {
        throw Failure(L("GitHub 尚未指定 Latest 版本。", "No GitHub release is marked Latest."))
      }
      if code == 403 || code == 429 {
        throw Failure(L("GitHub 暂时限制了访问，请稍后再试。", "GitHub limited access. Try again later."))
      }
      guard code == 200, let size = try path.resourceValues(forKeys: [.fileSizeKey]).fileSize,
        size > 0, size <= limit else {
        throw Failure(L("无法从 GitHub 获取更新，请稍后重试。", "Could not fetch the update from GitHub. Try again later."))
      }
      return path
    } catch {
      try? FileManager.default.removeItem(at: path)
      throw error
    }
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
  ) {
    let hosts = ["release-assets.githubusercontent.com", "objects.githubusercontent.com",
                 "github-releases.githubusercontent.com"]
    guard task.originalRequest?.url?.host == "github.com", let url = request.url,
      url.scheme == "https", hosts.contains(url.host ?? ""), url.port == nil,
      url.user == nil, url.password == nil
    else { return completionHandler(nil) }
    completionHandler(request)
  }

  func urlSession(
    _ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64,
    totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64
  ) {
    if totalBytesWritten > limit || totalBytesExpectedToWrite > limit { downloadTask.cancel() }
  }

  func urlSession(
    _ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL
  ) {}
}
