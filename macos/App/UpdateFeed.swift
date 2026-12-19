import CryptoKit
import Foundation
import os

struct DownloadProgress: Equatable, Sendable {
  let received: Int64
  let total: Int64

  init(received: Int64, total: Int64) {
    self.total = max(0, total)
    self.received = min(max(0, received), self.total)
  }

  var fraction: Double {
    total > 0 ? Double(received) / Double(total) : 0
  }

  var percent: Int {
    guard total > 0 else { return 0 }
    if received >= total { return 100 }
    return min(99, Int((Double(received) / Double(total) * 100).rounded(.down)))
  }
}

enum UpdateFeed {
  static let base = URL(string: "https://updates.machms.dev/mackms")!
  // Keep the deployed HTTP route. Both checks and installation request the same signed format.
  static let latest = base.appendingPathComponent("v1/latest.json")
    .appending(queryItems: [URLQueryItem(name: "schema", value: "2")])
  static let releases = URL(string: "https://github.com/machms/mackms/releases")!
  private static let history = URL.applicationSupportDirectory.appendingPathComponent("MacKMS/Updates", isDirectory: true)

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

  enum Purpose { case manual, installation }

  static func manifestRequest(
    _ purpose: Purpose, version: String = MacKMSVersion.current,
    system: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
  ) -> URLRequest {
    var request = ReleaseTransfer.request(latest)
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    if purpose == .manual {
      let os = "\(system.majorVersion).\(system.minorVersion).\(system.patchVersion)"
      request.setValue(version, forHTTPHeaderField: "X-MacKMS-Version")
      request.setValue(os, forHTTPHeaderField: "X-MacKMS-OS-Version")
      request.setValue(architecture, forHTTPHeaderField: "X-MacKMS-Arch")
    }
    return request
  }

  static func check(_ purpose: Purpose, directory: URL = history) async throws -> UpdateRelease {
    let data = try await ReleaseTransfer.manifest(manifestRequest(purpose))
    try Task.checkCancellation()
    return try UpdateManifest.verify(data).accept(in: directory)
  }

  static func download(
    _ package: UpdateRelease.Package, to directory: URL, team: String,
    onProgress: @escaping @Sendable (DownloadProgress) -> Void = { _ in },
    onVerifying: @escaping @Sendable () async -> Void = {},
    verifySignature: @escaping @Sendable (URL, String) throws -> Void = {
      try UpdateInstaller.verifySignature($0, team: $1, role: "gui.dmg")
    }
  ) async throws -> URL {
    let file = try await ReleaseTransfer.file(package.url, limit: package.size) { received in
      onProgress(DownloadProgress(received: received, total: package.size))
    }
    defer { try? FileManager.default.removeItem(at: file) }
    try Task.checkCancellation()
    await onVerifying()
    try Task.checkCancellation()
    try verify(file, bytes: package.size, digest: package.sha256)
    try Task.checkCancellation()
    let image = directory.appendingPathComponent(package.name)
    try? FileManager.default.removeItem(at: image)
    try FileManager.default.moveItem(at: file, to: image)
    do {
      try verifySignature(image, team)
      try Task.checkCancellation()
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

final class ReleaseTransfer: NSObject, URLSessionTaskDelegate {
  private let limit: Int64
  init(limit: Int64) { self.limit = limit }

  private final class DownloadSession: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private struct State {
      var task: URLSessionDownloadTask?
      var continuation: CheckedContinuation<(URL, URLResponse), Error>?
      var file: URL?
      var moveError: Error?
      var cancelled = false
    }

    private let limit: Int64
    private let onProgress: (@Sendable (Int64) -> Void)?
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(limit: Int64, onProgress: (@Sendable (Int64) -> Void)?) {
      self.limit = limit
      self.onProgress = onProgress
    }

    func start(request: URLRequest, in session: URLSession) async throws -> (URL, URLResponse) {
      try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
          let task = session.downloadTask(with: request)
          let shouldCancel = state.withLock { box -> Bool in
            box.task = task
            box.continuation = continuation
            return box.cancelled
          }
          if shouldCancel {
            task.cancel()
          } else {
            task.resume()
          }
        }
      } onCancel: {
        let task = state.withLock { box -> URLSessionDownloadTask? in
          box.cancelled = true
          return box.task
        }
        task?.cancel()
      }
    }

    func urlSession(
      _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
      newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
      completionHandler(nil)
    }

    func urlSession(
      _ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64,
      totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64
    ) {
      if totalBytesWritten > limit || totalBytesExpectedToWrite > limit {
        downloadTask.cancel()
        return
      }
      guard let response = downloadTask.response as? HTTPURLResponse,
        response.statusCode == 200, response.url == downloadTask.originalRequest?.url
      else { return }
      onProgress?(max(0, totalBytesWritten))
    }

    func urlSession(
      _ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL
    ) {
      let temp = FileManager.default.temporaryDirectory.appendingPathComponent("mackms-\(UUID().uuidString).dmg")
      do {
        try FileManager.default.moveItem(at: location, to: temp)
        state.withLock { $0.file = temp }
      } catch {
        state.withLock { $0.moveError = error }
      }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
      let (continuation, file, moveError) = state.withLock { box -> (
        CheckedContinuation<(URL, URLResponse), Error>?, URL?, Error?
      ) in
        defer {
          box.continuation = nil
          box.task = nil
          box.file = nil
          box.moveError = nil
        }
        return (box.continuation, box.file, box.moveError)
      }
      guard let continuation else {
        if let file { try? FileManager.default.removeItem(at: file) }
        return
      }
      if let error {
        if let file { try? FileManager.default.removeItem(at: file) }
        continuation.resume(throwing: error)
      } else if let moveError {
        continuation.resume(throwing: moveError)
      } else if let file, let response = task.response {
        continuation.resume(returning: (file, response))
      } else {
        continuation.resume(throwing: ReleaseTransfer.unavailable)
      }
    }
  }

  static func request(_ url: URL) -> URLRequest {
    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
    request.setValue("MacKMS-Updater", forHTTPHeaderField: "User-Agent")
    request.httpShouldHandleCookies = false
    return request
  }

  private static func configuration(timeout: TimeInterval) -> URLSessionConfiguration {
    let config = URLSessionConfiguration.ephemeral
    config.httpCookieStorage = nil
    config.urlCredentialStorage = nil
    config.urlCache = nil
    config.timeoutIntervalForRequest = min(20, timeout)
    config.timeoutIntervalForResource = timeout
    return config
  }

  private static var unavailable: Failure {
    Failure(L("无法连接更新服务，请稍后重试。", "Could not reach the update service. Try again later."))
  }

  static func manifest(_ request: URLRequest) async throws -> Data {
    let session = URLSession(configuration: configuration(timeout: 8))
    defer { session.invalidateAndCancel() }
    do {
      let limit = UpdateManifest.limit
      let (bytes, response) = try await session.bytes(for: request, delegate: ReleaseTransfer(limit: Int64(limit)))
      guard (response as? HTTPURLResponse)?.statusCode == 200, response.url == request.url,
        response.expectedContentLength <= limit else { throw unavailable }
      var data = Data()
      for try await byte in bytes {
        guard data.count < limit else { throw unavailable }
        data.append(byte)
      }
      return data
    } catch {
      try Task.checkCancellation()
      throw unavailable
    }
  }

  static func file(
    _ url: URL, limit: Int64, onProgress: (@Sendable (Int64) -> Void)? = nil
  ) async throws -> URL {
    let delegate = DownloadSession(limit: limit, onProgress: onProgress)
    let session = URLSession(configuration: configuration(timeout: 300), delegate: delegate, delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    let path: URL, response: URLResponse
    do {
      (path, response) = try await delegate.start(request: request(url), in: session)
    } catch {
      try Task.checkCancellation()
      throw unavailable
    }
    do {
      guard (response as? HTTPURLResponse)?.statusCode == 200, response.url == url,
        let size = try path.resourceValues(forKeys: [.fileSizeKey]).fileSize, size == limit
      else { throw Failure(L("安装包下载失败或大小不符，请重试。", "Installer download failed or has the wrong size. Try again.")) }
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
    completionHandler(nil)
  }
}
