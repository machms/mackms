import CryptoKit
import Darwin
import Foundation
import os
import ServiceManagement

private final class TestAgent: AgentRegistration {
  var status: SMAppService.Status
  var actions = [String]()
  init(_ status: SMAppService.Status) { self.status = status }
  func register() throws {
    actions.append("register")
    status = .enabled
  }
  func unregister() async throws {
    actions.append("unregister")
    status = .notRegistered
  }
}

@main @MainActor struct UpdateTests {
  private static func checkVersions() throws {
    let installed = ReleaseVersion("0.1.9-beta-dev", local: true)!
    precondition(ReleaseVersion("0.1.6-beta")! < installed)
    precondition(ReleaseVersion("0.1.9-beta") == installed)
    precondition(installed < ReleaseVersion("0.1.9")!)
    precondition(ReleaseVersion("0.1.9")! < ReleaseVersion("0.1.10-beta")!)
    precondition(ReleaseVersion("0.10.1")! > ReleaseVersion("0.9.99")!)
    for text in ["1.2", "-1.0.0", "01.0.2", "1.2.0-beta-dev", "2.1.0/other", "1.2.3\n"] {
      precondition(ReleaseVersion(text) == nil)
    }
  }

  private static func checkRequests() {
    let system = OperatingSystemVersion(majorVersion: 15, minorVersion: 4, patchVersion: 0)
    let manual = UpdateFeed.manifestRequest(.manual, version: "0.1.9-beta-dev", system: system)
    let recheck = UpdateFeed.manifestRequest(.installation)
    let download = ReleaseTransfer.request(UpdateFeed.base.appendingPathComponent("releases/example.dmg"))
    precondition(manual.url?.absoluteString == "https://updates.machms.dev/mackms/v1/latest.json?schema=2")
    precondition(recheck.url == manual.url)
    for request in [manual, recheck, download] {
      precondition(request.httpMethod == "GET" && request.httpBody == nil && !request.httpShouldHandleCookies)
      precondition(request.value(forHTTPHeaderField: "User-Agent") == "MacKMS-Updater")
      precondition(request.value(forHTTPHeaderField: "Authorization") == nil)
    }
    for (header, expected) in [
      ("X-MacKMS-Version", "0.1.9-beta-dev"), ("X-MacKMS-OS-Version", "15.4.0"),
      ("X-MacKMS-Arch", UpdateFeed.architecture),
    ] {
      precondition(manual.value(forHTTPHeaderField: header) == expected)
      precondition(recheck.value(forHTTPHeaderField: header) == nil)
      precondition(download.value(forHTTPHeaderField: header) == nil)
    }
  }

  private static func rejects<T>(_ operation: @autoclosure () throws -> T, line: UInt = #line) {
    do {
      _ = try operation()
      preconditionFailure("accepted invalid update at line \(line)")
    } catch is Failure {} catch { preconditionFailure("unexpected error at line \(line): \(error)") }
  }

  private static func checkManifests(_ root: URL) throws {
    let key = Curve25519.Signing.PrivateKey()
    func encode(_ data: Data) -> String {
      data.base64EncodedString().replacingOccurrences(of: "=", with: "")
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    }
    let keys = ["test": encode(key.publicKey.rawRepresentation)]
    let now = ISO8601DateFormatter().date(from: "2026-01-02T00:00:00Z")!
    let header = #"{"alg":"Ed25519","kid":"test","typ":"mackms-update+jws"}"#
    let unknown = header.replacingOccurrences(of: "test", with: "unknown")
    let digest = String(repeating: "a", count: 64)
    func asset(_ arch: String) -> String {
      #"{"arch":"\#(arch)","size":99,"sha256":"\#(digest)"}"#
    }
    let arm = asset("arm64")
    let payload = #"""
      {"schema":2,"product":"mackms","channel":"latest","serial":2,"state":"active",
       "issued_at":"2026-01-01T00:00:00Z",
       "release":{"version":"0.1.10-beta","tag":"v0.1.10-beta","build":11,
       "minimum_macos":"13.2.1","assets":[\#(arm)]}}
      """#

    func sign(_ body: String, headers: [String]? = nil) throws -> String {
      let content = encode(Data(body.utf8))
      let signatures = try (headers ?? [header]).map { value in
        let protected = encode(Data(value.utf8))
        let signature = try key.signature(for: Data("\(protected).\(content)".utf8))
        return #"{"protected":"\#(protected)","signature":"\#(encode(signature))"}"#
      }.joined(separator: ",")
      return #"{"code":0,"message":"success","data":{"payload":"\#(content)","signatures":[\#(signatures)]}}"#
    }
    func verify(_ text: String, arch: String = "arm64", at date: Date? = nil) throws -> UpdateManifest {
      try UpdateManifest.verify(Data(text.utf8), now: date ?? now, architecture: arch, keys: keys)
    }
    func release(_ body: String, arch: String = "arm64") throws -> UpdateRelease {
      try verify(sign(body), arch: arch).accept(in: root.appendingPathComponent(UUID().uuidString))
    }
    let envelope = try sign(payload)
    let directory = root.appendingPathComponent("record")
    let yearsLater = now.addingTimeInterval(10 * 365 * 86400)
    let legacy = payload.replacingOccurrences(of: #""schema":2"#, with: #""schema":1,"expires_at":"2026-01-31T00:00:00Z""#)
      .replacingOccurrences(of: #""serial":2"#, with: #""serial":1"#)
    let prior = try verify(sign(legacy)).accept(in: directory)
    rejects(try verify(sign(legacy), at: yearsLater))
    for end in ["2026-01-02T00:00:00Z", "2026-01-31T00:00:01Z", "2026-01-31T00:00:00+00:00"] {
      rejects(try verify(sign(legacy.replacingOccurrences(of: "2026-01-31T00:00:00Z", with: end))))
    }
    let first = try verify(envelope)
    let latest = try first.accept(in: directory)
    let longLived = try verify(envelope, at: yearsLater).accept(in: directory)
    precondition(prior == latest && longLived == latest)
    rejects(try verify(sign(legacy)).accept(in: directory))
    let repeated = try verify(sign(payload, headers: [unknown, header])).accept(in: directory)
    precondition(repeated == latest && latest.version == ReleaseVersion("0.1.10-beta")!)
    precondition(latest.build == 11 && latest.package?.sha256 == digest && latest.package?.size == 99)
    precondition(latest.package?.url.absoluteString ==
      "https://updates.machms.dev/mackms/releases/v0.1.10-beta/MacKMS-0.1.10-beta-arm64.dmg")
    precondition(latest.page.absoluteString == "https://github.com/machms/mackms/releases/tag/v0.1.10-beta")
    precondition(!latest.supports(.init(majorVersion: 13, minorVersion: 2, patchVersion: 0)))
    precondition(latest.supports(.init(majorVersion: 13, minorVersion: 2, patchVersion: 1)))
    precondition(latest.supports(.init(majorVersion: 13, minorVersion: 10, patchVersion: 0)))
    let other = try release(payload, arch: "x86_64")
    precondition(other.package == nil)
    let universal = [asset("x86_64-arm64"), asset("arm64-x86_64"), arm].joined(separator: ",")
    let multi = payload.replacingOccurrences(of: arm, with: universal)
    let native = try release(multi)
    let fallback = try release(multi, arch: "x86_64")
    precondition(native == latest && fallback.package?.name == "MacKMS-0.1.10-beta-arm64-x86_64.dmg")
    for (old, new) in [
      ("v0.1.10-beta", "0.1.10-beta"), ("13.2.1", "13.2"), ("99", "100"), (digest, String(repeating: "b", count: 64)),
      (#""build":11"#, #""build":12"#), (arm, asset("arm64-x86_64")),
    ] {
      let changed = try release(payload.replacingOccurrences(of: old, with: new))
      precondition(changed != latest)
    }

    // Sign with an ephemeral key. Production pins must never accept test keys.
    rejects(try UpdateManifest.verify(Data(envelope.utf8), now: now))
    rejects(try verify(sign(payload, headers: [])))
    rejects(try verify(sign(payload, headers: [unknown])))
    rejects(try verify(sign(payload, headers: [header, header, header])))
    for bad in [
      header.replacingOccurrences(of: "Ed25519", with: "EdDSA"),
      header.replacingOccurrences(of: "mackms-update+jws", with: "other"),
      header.replacingOccurrences(of: "{", with: #"{"kid":"test","#),
      header.replacingOccurrences(of: "{", with: #"{"jku":"https://example.com","#),
    ] {
      rejects(try verify(sign(payload, headers: [header, bad])))
    }
    for (old, new) in [
      (#""code":0"#, #""code":0,"c\u006fde":0"#), (#""code":0"#, #""code":false"#),
      ("success", "failure"), (#""signature":"#, #""header":{},"signature":"#),
      (#""protected":""#, #""protected":"="#), (#""signature":""#, #""signature":"!"#),
      (encode(Data(payload.utf8)), encode(Data((payload + " ").utf8))),
    ] {
      let invalid = envelope.replacingOccurrences(of: old, with: new)
      precondition(invalid != envelope)
      rejects(try verify(invalid))
    }
    rejects(try verify(#"{"code":1001,"message":"unavailable","data":null}"#))
    rejects(try verify("<html>challenge</html>"))
    rejects(try verify(envelope + String(repeating: " ", count: UpdateManifest.limit)))
    for (old, new) in [
      (#""schema":2"#, #""schema":1"#), (#""schema":2"#, #""schema":3"#),
      (#""schema":2"#, #""schema":2,"expires_at":null"#),
      (#""schema":2"#, #""schema":2,"expires_at":"2026-01-31T00:00:00Z""#),
      ("mackms", "other"), ("latest", "test"),
      (#""serial":2"#, #""serial":0"#), (#""serial":2"#, #""serial":2,"serial":2"#),
      ("active", "paused"), ("active", "unknown"), ("v0.1.10-beta", "../bad"),
      ("0.1.10-beta", "0.1.10-beta-dev"), ("13.2.1", "13"), ("13.2.1", "13.01"),
      ("2026-01-01T00:00:00Z", "2026-01-02T00:05:01Z"),
      ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00+00:00"),
      (#""build":11"#, #""build":0"#), ("99", "1.0"), ("99", "1e2"), ("99", "true"),
      ("99", "536870913"), ("99", "-1"), ("99", "0"), ("99", "9223372036854775808"),
      (arm, ""), (arm, arm + "," + arm), (arm, arm + "," + asset("other")), (digest, digest.uppercased()),
      (#""arch":"#, #""url":"https://example.com","arch":"#),
    ] {
      let invalid = payload.replacingOccurrences(of: old, with: new)
      precondition(invalid != payload)
      rejects(try verify(sign(invalid)))
    }

    // Signatures and issuance metadata can change without invalidating the selected package.
    rejects(try verify(sign(payload + " ")).accept(in: directory))
    let renewed = payload.replacingOccurrences(of: #""serial":2"#, with: #""serial":3"#)
    let renewal = try verify(sign(renewed)).accept(in: directory)
    precondition(renewal == latest)
    rejects(try first.accept(in: directory))
    let pause = #"""
      {"schema":2,"product":"mackms","channel":"latest","serial":4,"state":"paused",
       "issued_at":"2026-01-01T00:00:00Z","release":null}
      """#
    rejects(try verify(sign(pause.replacingOccurrences(of: #","release":null"#, with: ""))))
    let paused = try verify(sign(pause), at: yearsLater)
    rejects(try paused.accept(in: directory))
    rejects(try verify(sign(renewed)).accept(in: directory))
    let resumed = payload.replacingOccurrences(of: #""serial":2"#, with: #""serial":5"#)
    let result = try verify(sign(resumed)).accept(in: directory)
    precondition(result == latest)
  }

  private static func checkFiles(_ root: URL) async throws {
    let file = root.appendingPathComponent("test.dmg")
    try Data("abc".utf8).write(to: file)
    let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    try UpdateFeed.verify(file, bytes: 3, digest: digest)
    precondition((try? UpdateFeed.verify(file, bytes: 2, digest: digest)) == nil)
    precondition((try? UpdateFeed.verify(file, bytes: 3, digest: "different")) == nil)
    precondition((try? UpdateInstaller.verifySignature(file, team: "TEST123456", role: "gui.dmg")) == nil)
    let app = root.appendingPathComponent("MacKMS.app")
    let staged = root.appendingPathComponent("staged.app")
    for url in [app, staged] {
      try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
    }
    precondition(!UpdateInstaller.canInstall(at: app))
    try Data().write(to: app.appendingPathComponent("old"))
    try Data().write(to: staged.appendingPathComponent("new"))
    func has(_ url: URL, _ name: String) -> Bool {
      FileManager.default.fileExists(atPath: url.appendingPathComponent(name).path)
    }
    do {
      try await UpdateInstaller.replace(app: app, staged: staged) { url in
        precondition(url == app && has(app, "new") && has(staged, "old"))
        throw Failure("simulated launch error")
      }
      preconditionFailure("did not report launch failure")
    } catch is Failure {}
    precondition(has(app, "old") && has(staged, "new"))
    try await UpdateInstaller.replace(app: app, staged: staged) { _ in }
    precondition(has(app, "new") && has(staged, "old"))
  }

  private static func serveOnce(
    status: String = "200 OK", chunks: [Data], delayMicros: useconds_t = 15_000
  ) throws -> (URL, Task<Void, Never>) {
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    precondition(listener >= 0)
    var one: Int32 = 1
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    address.sin_port = 0
    let bound = withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    precondition(bound == 0 && listen(listener, 4) == 0)
    var assigned = sockaddr_in()
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let named = withUnsafeMutablePointer(to: &assigned) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        getsockname(listener, $0, &length)
      }
    }
    precondition(named == 0)
    let port = UInt16(bigEndian: assigned.sin_port)
    let done = Task.detached {
      defer { close(listener) }
      let client = accept(listener, nil, nil)
      guard client >= 0 else { return }
      defer { close(client) }
      var buffer = [UInt8](repeating: 0, count: 4096)
      _ = recv(client, &buffer, buffer.count, 0)
      let total = chunks.reduce(0) { $0 + $1.count }
      let header = "HTTP/1.1 \(status)\r\nContent-Length: \(total)\r\nConnection: close\r\n\r\n"
      func sendAll(_ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
          guard let base = raw.baseAddress else { return true }
          var offset = 0
          while offset < raw.count {
            let written = Darwin.send(client, base.advanced(by: offset), raw.count - offset, 0)
            if written <= 0 { return false }
            offset += written
          }
          return true
        }
      }
      guard sendAll(Data(header.utf8)) else { return }
      for chunk in chunks {
        guard sendAll(chunk) else { return }
        if delayMicros > 0 { usleep(delayMicros) }
      }
    }
    return (URL(string: "http://127.0.0.1:\(port)/MacKMS-0.1.10-beta-arm64.dmg")!, done)
  }

  private static func checkDownloadProgress(_ root: URL) async throws {
    let empty = DownloadProgress(received: 0, total: 100)
    precondition(empty.received == 0 && empty.fraction == 0 && empty.percent == 0)
    let negative = DownloadProgress(received: -10, total: 100)
    precondition(negative.received == 0 && negative.percent == 0)
    let tiny = DownloadProgress(received: 1, total: 1000)
    precondition(tiny.fraction > 0 && tiny.percent == 0)
    let almost = DownloadProgress(received: 999, total: 1000)
    precondition(almost.percent == 99)
    let complete = DownloadProgress(received: 1000, total: 1000)
    precondition(complete.fraction == 1 && complete.percent == 100)
    let clamped = DownloadProgress(received: 1500, total: 1000)
    precondition(clamped.received == 1000 && clamped.fraction == 1 && clamped.percent == 100)
    let zeroTotal = DownloadProgress(received: 10, total: 0)
    precondition(zeroTotal.received == 0 && zeroTotal.total == 0 && zeroTotal.fraction == 0 && zeroTotal.percent == 0)

    let chunks = [
      Data(repeating: 0x41, count: 32_768),
      Data(repeating: 0x42, count: 32_768),
      Data(repeating: 0x43, count: 32_768),
    ]
    let payload = chunks.reduce(into: Data()) { $0.append($1) }
    let digest = SHA256.hash(data: payload).map { String(format: "%02x", $0) }.joined()

    // 1. Successful chunked download reports byte progress, enters verification, then verifies signature.
    let (okURL, okDone) = try serveOnce(chunks: chunks)
    let okDir = root.appendingPathComponent("download-ok")
    try FileManager.default.createDirectory(at: okDir, withIntermediateDirectories: true)
    let events = OSAllocatedUnfairLock(initialState: [String]())
    let receivedBytes = OSAllocatedUnfairLock(initialState: [Int64]())
    let okPackage = UpdateRelease.Package(url: okURL, size: Int64(payload.count), sha256: digest)
    let image = try await UpdateFeed.download(
      okPackage, to: okDir, team: "TEST123456",
      onProgress: { progress in
        precondition(progress.total == Int64(payload.count))
        receivedBytes.withLock { $0.append(progress.received) }
        events.withLock { $0.append("progress") }
      },
      onVerifying: {
        events.withLock { $0.append("verifying") }
      },
      verifySignature: { file, team in
        precondition(file.lastPathComponent == okPackage.name && team == "TEST123456")
        events.withLock { $0.append("signature") }
      })
    await okDone.value
    let recordedEvents = events.withLock { $0 }
    let recordedBytes = receivedBytes.withLock { $0 }
    precondition(!recordedBytes.isEmpty && recordedBytes.last == Int64(payload.count))
    precondition(zip(recordedBytes, recordedBytes.dropFirst()).allSatisfy { $0 <= $1 })
    let verifyIndex = recordedEvents.firstIndex(of: "verifying")
    let signatureIndex = recordedEvents.firstIndex(of: "signature")
    let lastProgressIndex = recordedEvents.lastIndex(of: "progress")
    precondition(verifyIndex != nil && signatureIndex != nil && lastProgressIndex != nil)
    precondition(lastProgressIndex! < verifyIndex! && verifyIndex! < signatureIndex!)
    let savedPayload = try Data(contentsOf: image)
    precondition(savedPayload == payload)

    // 2. Checksum failure occurs after entering verifying stage and removes the temporary file.
    let (badHashURL, badHashDone) = try serveOnce(chunks: chunks, delayMicros: 0)
    let badHashDir = root.appendingPathComponent("download-bad-hash")
    try FileManager.default.createDirectory(at: badHashDir, withIntermediateDirectories: true)
    let badHashEvents = OSAllocatedUnfairLock(initialState: [String]())
    let badHashPackage = UpdateRelease.Package(
      url: badHashURL, size: Int64(payload.count), sha256: String(repeating: "0", count: 64))
    do {
      _ = try await UpdateFeed.download(
        badHashPackage, to: badHashDir, team: "TEST123456",
        onVerifying: { badHashEvents.withLock { $0.append("verifying") } },
        verifySignature: { _, _ in badHashEvents.withLock { $0.append("signature") } })
      preconditionFailure("accepted mismatched digest")
    } catch is Failure {}
    await badHashDone.value
    precondition(badHashEvents.withLock { $0 } == ["verifying"])
    precondition(!FileManager.default.fileExists(atPath: badHashDir.appendingPathComponent(badHashPackage.name).path))

    // 3. Signature failure cleans up the downloaded DMG.
    let (badSigURL, badSigDone) = try serveOnce(chunks: chunks, delayMicros: 0)
    let badSigDir = root.appendingPathComponent("download-bad-sig")
    try FileManager.default.createDirectory(at: badSigDir, withIntermediateDirectories: true)
    let badSigPackage = UpdateRelease.Package(url: badSigURL, size: Int64(payload.count), sha256: digest)
    do {
      _ = try await UpdateFeed.download(
        badSigPackage, to: badSigDir, team: "TEST123456",
        verifySignature: { _, _ in throw Failure("bad signature") })
      preconditionFailure("accepted invalid signature")
    } catch is Failure {}
    await badSigDone.value
    precondition(!FileManager.default.fileExists(atPath: badSigDir.appendingPathComponent(badSigPackage.name).path))

    // 4. Non-200 HTTP response never reports download progress or enters verification.
    let (notFoundURL, notFoundDone) = try serveOnce(status: "404 Not Found", chunks: [Data("missing".utf8)], delayMicros: 0)
    let notFoundDir = root.appendingPathComponent("download-404")
    try FileManager.default.createDirectory(at: notFoundDir, withIntermediateDirectories: true)
    let notFoundEvents = OSAllocatedUnfairLock(initialState: [String]())
    let notFoundPackage = UpdateRelease.Package(url: notFoundURL, size: 7, sha256: digest)
    do {
      _ = try await UpdateFeed.download(
        notFoundPackage, to: notFoundDir, team: "TEST123456",
        onProgress: { _ in notFoundEvents.withLock { $0.append("progress") } },
        onVerifying: { notFoundEvents.withLock { $0.append("verifying") } },
        verifySignature: { _, _ in notFoundEvents.withLock { $0.append("signature") } })
      preconditionFailure("accepted 404 download")
    } catch is Failure {}
    await notFoundDone.value
    precondition(notFoundEvents.withLock { $0 }.isEmpty)
  }

  private static func checkService() async throws {
    let suite = "dev.machms.tests." + UUID().uuidString
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let version = "1.1.0-beta"
    for initial in [SMAppService.Status.enabled, .notRegistered, .requiresApproval] {
      let agent = TestAgent(initial)
      let old = Manager(agent: agent, request: { _, _ in preconditionFailure("resumed polling during swap") })
      try await old.installApplication(version: version, defaults: defaults) {
        precondition(old.installingApplication && agent.status != .enabled)
        await old.refresh()
      }
      let new = Manager(agent: agent)
      await new.resumeAfterUpdate(version: "other", defaults: defaults)
      precondition(!agent.actions.contains("register"))
      await new.resumeAfterUpdate(version: version, defaults: defaults)
      precondition(agent.status == initial)
      agent.status = .notRegistered
      await new.resumeAfterUpdate(version: version, defaults: defaults)
      precondition(agent.actions == (initial == .enabled ? ["unregister", "register"] : []))
    }
    let agent = TestAgent(.enabled)
    let model = Manager(agent: agent, request: { _, _ in Reply(locked: false) })
    do {
      try await model.installApplication(version: version, defaults: defaults) { throw Failure("swap failed") }
      preconditionFailure("did not report swap failure")
    } catch is Failure {}
    precondition(!model.installingApplication && model.connected && agent.status == .enabled)
    model.screenLocked()
    do {
      try await model.installApplication(version: version, defaults: defaults) { preconditionFailure("locked") }
      preconditionFailure("accepted update while locked")
    } catch is Failure {}
    precondition(agent.actions == ["unregister", "register"])
  }

  static func main() async throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? fm.removeItem(at: root) }
    try checkVersions()
    checkRequests()
    try checkManifests(root)
    try await checkFiles(root)
    try await checkDownloadProgress(root)
    try await checkService()
    print("Signed updates, request privacy, rollback protection, version checks, download progress, package validation, atomic swap, rollback and service handoff OK")
  }
}
