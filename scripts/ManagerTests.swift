import Foundation
import ServiceManagement

// Drive the GUI state machine directly, without an XPC service or user data.
@main @MainActor struct ManagerTests {
  @MainActor private final class Fixture {
    var actions: [String] = []
    var delay = ""
    var pending: CheckedContinuation<Reply, Never>?

    func send(_ request: Request) async -> Reply {
      actions.append(request.action)
      if delay == request.action {
        delay = ""
        return await withCheckedContinuation { pending = $0 }
      }
      return Reply(locked: request.action == "lock")
    }
    func waitForRequest() async {
      for _ in 0..<1000 {
        if pending != nil { return }
        await Task.yield()
      }
      fatalError("request not received")
    }
    func resume(_ reply: Reply) {
      pending!.resume(returning: reply)
      pending = nil
    }
  }

  static func main() async {
    let fixture = Fixture()
    let model = Manager(serviceStatus: { .enabled }) { request, _ in
      await fixture.send(request)
    }
    let stale = Reply(
      profiles: [Profile(name: "old", kind: "env", values: ["key": "demo"]).summary],
      locked: false)
    await model.refresh()
    precondition(model.connected && !model.locked)

    // Neither confirmations nor explicit locks may be lost to background polling.
    fixture.delay = "status"
    let poll = Task { await model.refresh() }
    await fixture.waitForRequest()
    precondition(!model.busy)
    let stopped = await model.perform(Request(action: "stop-all"))
    precondition(stopped && fixture.actions.suffix(2) == ["stop-all", "status"])
    fixture.resume(stale)
    await poll.value
    precondition(model.profiles.isEmpty)

    fixture.delay = "status"
    let next = Task { await model.refresh() }
    await fixture.waitForRequest()
    let locked = await model.perform(Request(action: "lock"))
    precondition(locked && model.locked && fixture.actions.last == "lock")
    fixture.resume(stale)
    await next.value
    precondition(model.locked && model.profiles.isEmpty && !model.busy)

    let unlocked = await model.perform(Request(action: "unlock"))
    precondition(unlocked && !model.locked)
    fixture.delay = "save"
    let pending = Task { await model.perform(Request(action: "save")) }
    await fixture.waitForRequest()
    precondition(model.busy)
    let conflicting = await model.perform(Request(action: "remove"))
    precondition(!conflicting && model.failure != nil)
    let interrupted = await model.perform(Request(action: "lock"))
    precondition(interrupted && model.locked && !model.busy)
    fixture.resume(Reply(error: "old error"))
    let saved = await pending.value
    precondition(!saved && model.failure == nil && model.locked)
    for (language, message) in [
      (AppLanguage.chinese, "MacKMS 已锁定，请先解锁。"),
      (AppLanguage.english, "Unlock MacKMS to continue."),
    ] {
      let edited = await AppLanguage.$current.withValue(language) {
        await model.perform(Request(action: "save"))
      }
      precondition(!edited && model.failure == message)
    }
    print("Manager polling, locking and stale reply handling OK")
  }
}
