// SPDX-License-Identifier: GPL-3.0-or-later
import SwiftUI
import WatchConnectivity
#if HEALTH_STATUS
  import HealthKit
#endif

final class Peer: NSObject, WCSessionDelegate, ObservableObject {
  @Published var lines = [String]()
  #if HEALTH_STATUS
    // Check the prompt requirement only. No authorization request or sample query.
    private lazy var health = HKHealthStore()
    private func checkHealth() {
      guard HKHealthStore.isHealthDataAvailable() else {
        show("Health unavailable")
        return
      }
      let types: [(String, HKObjectType)] = [
        ("Steps", HKQuantityType(.stepCount)),
        ("Pulse", HKQuantityType(.heartRate)),
        ("Workouts", HKObjectType.workoutType()),
      ]
      for (name, type) in types {
        health.getRequestStatusForAuthorization(toShare: [], read: [type]) { status, error in
          if let error = error as NSError? {
            self.show("\(name) \(error.domain) \(error.code)")
            return
          }
          switch status {
          case .shouldRequest: self.show("\(name) needs prompt")
          case .unnecessary: self.show("\(name) no prompt")
          default: self.show("\(name) unknown")
          }
        }
      }
    }
  #endif
  func show(_ text: String) {
    DispatchQueue.main.async {
      self.lines.append(text)
    }
  }
  private var started = false
  func start() {
    guard !started else { return }
    started = true
    #if HEALTH_STATUS
      checkHealth()
    #endif
    guard WCSession.isSupported() else {
      show("Unsupported")
      return
    }
    let s = WCSession.default
    guard s.delegate == nil else { return }
    s.delegate = self
    show("Starting")
    s.activate()
    DispatchQueue.main.asyncAfter(deadline: .now() + 15) {
      self.show("15s state \(s.activationState.rawValue)")
    }
  }
  func session(
    _ s: WCSession, activationDidCompleteWith state: WCSessionActivationState, error: Error?
  ) {
    show("State \(state.rawValue) error \((error as NSError?)?.code ?? 0)")
    guard state == .activated else { return }
    #if os(iOS)
      show("Paired \(s.isPaired)")
      show("Installed \(s.isWatchAppInstalled)")
    #else
      show("Phone app \(s.isCompanionAppInstalled)")
    #endif
    sessionReachabilityDidChange(s)
  }
  func sessionReachabilityDidChange(_ s: WCSession) { show("Reachable \(s.isReachable)") }
  func ping() {
    let s = WCSession.default
    guard s.activationState == .activated && s.isReachable else {
      show("Offline")
      return
    }
    s.sendMessage(
      ["probe": "ping"],
      replyHandler: { reply in
        if reply["probe"] as? String == "pong" { self.show("Got pong") }
      }, errorHandler: { err in self.show("Error \((err as NSError).code)") })
  }
  func session(
    _ s: WCSession, didReceiveMessage message: [String: Any],
    replyHandler: @escaping ([String: Any]) -> Void
  ) {
    if message["probe"] as? String == "ping" {
      show("Got ping")
      replyHandler(["probe": "pong"])
    } else {
      replyHandler([:])
    }
  }
  #if os(iOS)
    func sessionDidBecomeInactive(_ s: WCSession) {}
    func sessionDidDeactivate(_ s: WCSession) {}
  #endif
}
@main struct PairCheck: App {
  @StateObject var peer = Peer()
  var body: some Scene {
    WindowGroup {
      ScrollView {
        VStack {
          Text("Link Pair").bold().foregroundStyle(.mint)
          Text(peer.lines.joined(separator: "\n")).font(.footnote)
          Button("Ping") { peer.ping() }
        }
      }.onAppear { peer.start() }
    }
  }
}
