import SwiftUI
import UIKit

final class TelrioAppDelegate: NSObject, UIApplicationDelegate {
    private var bgTaskId: UIBackgroundTaskIdentifier = .invalid

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let store = TelrioStore.shared
        store.setAppForeground(application.applicationState == .active)
        SystemCallCoordinator.shared.bootstrap()
        if let hex = SystemCallCoordinator.shared.currentVoipTokenHex() {
            store.updatePushTokens(voipToken: hex)
        }
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onDidEnterBackground),
            name: UIApplication.didEnterBackgroundNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onWillEnterForeground),
            name: UIApplication.willEnterForegroundNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
        return true
    }

    @objc private func onDidEnterBackground() {
        endBackgroundGraceTask()
        bgTaskId = UIApplication.shared.beginBackgroundTask(withName: "telrio-ws-grace") { [weak self] in
            self?.endBackgroundGraceTask()
        }
        TelrioStore.shared.setAppForeground(false)
    }

    @objc private func onWillEnterForeground() {
        endBackgroundGraceTask()
        TelrioStore.shared.setAppForeground(true)
        Task { @MainActor in
            TelrioStore.shared.notifyAppResumed()
        }
    }

    @objc private func onDidBecomeActive() {
        TelrioStore.shared.setAppForeground(true)
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 150_000_000)
            SystemCallCoordinator.shared.handOffRingingCallsToForegroundApp()
        }
    }

    private func endBackgroundGraceTask() {
        if bgTaskId != .invalid {
            UIApplication.shared.endBackgroundTask(bgTaskId)
            bgTaskId = .invalid
        }
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        Task { @MainActor in
            TelrioStore.shared.updatePushTokens(alertToken: hex)
        }
    }
}

@main
struct TelrioApp: App {
    @UIApplicationDelegateAdaptor(TelrioAppDelegate.self) var appDelegate
    @StateObject private var store = TelrioStore.shared
    @State private var selectedTab: Int = 0
    @State private var messagesPath: [ConversationRoute] = []

    var body: some Scene {
        WindowGroup {
            ZStack(alignment: .top) {
                TabView(selection: $selectedTab) {
                    MessagesTabView(navPath: $messagesPath)
                        .tabItem {
                            Label(T.tab_messages, systemImage: "message.fill")
                        }
                        .badge(store.unreadTotal)
                        .tag(0)

                    PhoneTabView { threadKey in
                        store.prepareThread(threadKey, highlightSeq: nil)
                        messagesPath = [ConversationRoute(threadKey: threadKey, highlightSeq: nil)]
                        selectedTab = 0
                    }
                        .tabItem {
                            Label(T.tab_phone, systemImage: "phone.fill")
                        }
                        .tag(1)

                    DeviceTabView(openSettings: { selectedTab = 3 })
                        .tabItem {
                            Label(T.tab_devices, systemImage: "simcard.2.fill")
                        }
                        .badge(store.deviceProjections.values.contains { $0.software.newer != nil } ? T.update_badge : nil)
                        .tag(2)

                    SettingsTabView()
                        .tabItem {
                            Label(T.tab_settings, systemImage: "gearshape.fill")
                        }
                        .badge(store.connectionView.software?.newer != nil ? T.update_badge : nil)
                        .tag(3)
                }
                .safeAreaInset(edge: .top) {
                    if let call = store.callStage.localStageCall, store.isCallOverlayMinimized {
                        TimelineView(.periodic(from: .now, by: 1.0)) { context in
                            let nowSec = UInt64(context.date.timeIntervalSince1970)
                            let dur = nowSec > call.started_unix_sec ? (nowSec - call.started_unix_sec) : 0
                            let phaseStr: String = {
                                switch call.phase {
                                case "active": return String(format: "%02d:%02d", dur / 60, dur % 60)
                                case "ringing": return call.direction == "inbound" ? T.badge_incoming : T.call_ringing
                                default: return T.call_dialing
                                }
                            }()
                            HStack(spacing: 10) {
                                Image(systemName: "phone.fill")
                                    .font(.footnote.weight(.bold))
                                    .foregroundStyle(.white)
                                Text("\(call.peer_number) · \(phaseStr)\(call.voicelessNote)")
                                    .font(.footnote.weight(.semibold))
                                    .monospacedDigit()
                                    .foregroundStyle(.white)
                                    .lineLimit(1)
                                Spacer(minLength: 6)
                                Button(T.return_to_call) {
                                    store.isCallOverlayMinimized = false
                                }
                                .font(.caption.weight(.bold))
                                .padding(.horizontal, 11)
                                .padding(.vertical, 5)
                                .background(Color.white, in: Capsule())
                                .foregroundStyle(Color.green)

                                Button(T.hang_up) {
                                    store.hangup(deviceId: call.device_id, callId: call.call_id)
                                }
                                .font(.caption.weight(.bold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(Color.red, in: Capsule())
                                .foregroundStyle(.white)
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .modifier(FloatingCapsuleGlass(tint: .green))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 4)
                            .onTapGesture {
                                store.isCallOverlayMinimized = false
                            }
                        }
                    } else if let call = store.activeCall,
                              case .remoteHandoff(let ownerName) = call.presentation {
                        TimelineView(.periodic(from: .now, by: 1.0)) { context in
                            let nowSec = UInt64(context.date.timeIntervalSince1970)
                            let dur = nowSec > call.started_unix_sec ? (nowSec - call.started_unix_sec) : 0
                            let durStr = String(format: "%02d:%02d", dur / 60, dur % 60)
                            let state = ownerName.map { T.call_on.fill(["owner": $0]) } ?? T.call_held
                            let titleStr = "\(state) · \(call.peer_number) · \(durStr)"

                            HStack(spacing: 10) {
                                Image(systemName: "phone.arrow.right.fill")
                                    .font(.footnote.weight(.bold))
                                    .foregroundStyle(.white)
                                Text(titleStr)
                                    .font(.footnote.weight(.semibold))
                                    .monospacedDigit()
                                    .foregroundStyle(.white)
                                    .lineLimit(1)
                                Spacer(minLength: 6)
                                Button(T.take_over) {
                                    store.takeoverCall(deviceId: call.device_id, callId: call.call_id)
                                }
                                .font(.caption.weight(.bold))
                                .padding(.horizontal, 11)
                                .padding(.vertical, 5)
                                .background(Color.white, in: Capsule())
                                .foregroundStyle(ownerName != nil ? Color.green : Color.orange)

                                if ownerName == nil {
                                    Button(T.hang_up) {
                                        store.hangup(deviceId: call.device_id, callId: call.call_id)
                                    }
                                    .font(.caption.weight(.bold))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(Color.red, in: Capsule())
                                    .foregroundStyle(.white)
                                }
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .modifier(FloatingCapsuleGlass(tint: ownerName != nil ? .green : .orange))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 4)
                        }
                    }
                }
                .fullScreenCover(
                    isPresented: Binding(
                        get: {
                            store.callStage.localStageCall != nil && !store.isCallOverlayMinimized
                        },
                        set: { presented in
                            if !presented {
                                store.isCallOverlayMinimized = true
                            }
                        }
                    )
                ) {
                    InCallOverlayView()
                }

                if store.isDialerPresented {
                    FullScreenDialerView()
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                        .zIndex(1)
                }

                if let toast = store.toastMessage {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle.fill")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(toast)
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .modifier(FloatingCapsuleGlass(tint: nil))
                    .padding(.top, 8)
                    .zIndex(2)
                    .onTapGesture {
                        store.toastMessage = nil
                    }
                    .onAppear {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.6) {
                            if store.toastMessage == toast {
                                store.toastMessage = nil
                            }
                        }
                    }
                }
            }
            .onChange(of: store.activeCall?.id) { _, nextId in
                if nextId != nil && store.isDialerPresented {
                    store.isDialerPresented = false
                }
            }
        }
    }
}

private struct FloatingCapsuleGlass: ViewModifier {
    let tint: Color?
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func body(content: Content) -> some View {
        Group {
            if #available(iOS 26, *), !reduceTransparency {
                if let tint {
                    content
                        .background(tint.opacity(0.75), in: Capsule())
                        .glassEffect(.regular.tint(tint).interactive(), in: .capsule)
                } else {
                    content.glassEffect(.regular, in: .capsule)
                }
            } else if let tint {
                content.background(tint.opacity(0.94), in: Capsule())
            } else {
                content.background(.regularMaterial, in: Capsule())
            }
        }
        .shadow(color: .black.opacity(0.12), radius: 8, y: 3)
    }
}
