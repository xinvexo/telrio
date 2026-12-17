import AVFoundation
import Foundation
import LiveCommunicationKit
import PushKit
import UIKit
import UserNotifications

/// Coordinates Apple `PushKit (.voIP)`, `LiveCommunicationKit` (`ConversationManager`), and
/// lock-screen SMS quick reply / OTP copy notifications.
final class SystemCallCoordinator: NSObject {
    static let shared = SystemCallCoordinator()

    private struct CallKey: Hashable {
        let deviceId: String
        let callId: String
    }

    private var voipRegistry: PKPushRegistry?
    private var pushEnabled = false
    private var notificationAuthGranted = false
    private var uuidByCallKey: [CallKey: UUID] = [:]
    private var metaByUuid: [UUID: CallKey] = [:]
    /// Calls actively managed by iOS `callservicesd` (`LiveCommunicationKit`).
    private var systemSessionUuids: Set<UUID> = []
    /// Calls already transitioned to joined/answered so in-app <-> system delegate sync is idempotent.
    private var answeredUuids: Set<UUID> = []
    /// Calls whose teardown was initiated locally so system end-action callbacks do not double-hangup.
    private var endingUuids: Set<UUID> = []
    private var voipWakeTaskId: UIBackgroundTaskIdentifier = .invalid
    private var voipWakeGeneration: UInt64 = 0

    private static let callTemplateIconData: Data? = {
        guard let url = Bundle.main.url(forResource: "telrio_call_template", withExtension: "png") else {
            return nil
        }
        return try? Data(contentsOf: url)
    }()

    private lazy var liveManager: ConversationManager = {
        let config = ConversationManager.Configuration(
            ringtoneName: nil,
            iconTemplateImageData: Self.callTemplateIconData,
            maximumConversationGroups: 2,
            maximumConversationsPerConversationGroup: 1,
            includesConversationInRecents: false,
            supportsVideo: false,
            supportedHandleTypes: [.phoneNumber, .generic]
        )
        let mgr = ConversationManager(configuration: config)
        mgr.delegate = self
        return mgr
    }()

    private override init() {
        super.init()
    }

    func bootstrap() {
        configureNotificationCategories()
        _ = liveManager

        let registry = PKPushRegistry(queue: .main)
        registry.delegate = self
        registry.desiredPushTypes = [.voIP]
        self.voipRegistry = registry
    }

    func currentVoipTokenHex() -> String? {
        guard let existing = voipRegistry?.pushToken(for: .voIP), !existing.isEmpty else {
            return nil
        }
        return existing.map { String(format: "%02x", $0) }.joined()
    }

    func isManagingCall(deviceId: String, callId: String) -> Bool {
        uuidByCallKey[CallKey(deviceId: deviceId, callId: callId)] != nil
    }

    func hasActiveSystemSession(deviceId: String, callId: String) -> Bool {
        guard let uuid = uuidByCallKey[CallKey(deviceId: deviceId, callId: callId)] else {
            return false
        }
        return systemSessionUuids.contains(uuid)
    }

    @MainActor
    @discardableResult
    func setPushEnabled(_ enabled: Bool) -> String? {
        if pushEnabled != enabled {
            pushEnabled = enabled
            if enabled {
                if notificationAuthGranted {
                    UIApplication.shared.registerForRemoteNotifications()
                }
            } else {
                UIApplication.shared.unregisterForRemoteNotifications()
                endAllSystemCalls()
            }
        }
        return enabled ? currentVoipTokenHex() : nil
    }

    func endAllSystemCalls() {
        uuidByCallKey.removeAll()
        metaByUuid.removeAll()
        systemSessionUuids.removeAll()
        answeredUuids.removeAll()
        endingUuids.removeAll()

        for conv in liveManager.conversations {
            liveManager.reportConversationEvent(.conversationEnded(Date(), .remoteEnded), for: conv)
        }
    }

    private func configureNotificationCategories() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self

        let replyAction = UNTextInputNotificationAction(
            identifier: "ACTION_SMS_REPLY",
            title: T.reply,
            options: [],
            textInputButtonTitle: T.send,
            textInputPlaceholder: T.reply_hint
        )
        let copyAction = UNNotificationAction(
            identifier: "ACTION_COPY_OTP",
            title: T.copy_code,
            options: [.foreground]
        )
        let smsCategory = UNNotificationCategory(
            identifier: "SMS_REPLY",
            actions: [replyAction, copyAction],
            intentIdentifiers: [],
            options: []
        )

        center.setNotificationCategories([smsCategory])
        center.requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] granted, _ in
            guard granted else { return }
            DispatchQueue.main.async {
                self?.notificationAuthGranted = true
                if self?.pushEnabled == true {
                    UIApplication.shared.registerForRemoteNotifications()
                }
            }
        }
    }

    func presentIncomingCall(
        deviceId: String,
        callId: String,
        peerNumber: String,
        lineLabel: String,
        fromVoipPush: Bool = false,
        completion: @escaping () -> Void = {}
    ) {
        let cleanLine = lineLabel.isEmpty ? "SIM" : lineLabel
        let displayCaller = "[\(cleanLine)] \(peerNumber)"

        // Single-UI invariant: while Telrio is open in the foreground, `InCallOverlayView` owns
        // incoming-call presentation exclusively; never stack a system banner on top of it.
        if UIApplication.shared.applicationState == .active {
            if fromVoipPush {
                consumeAndDiscardVoipPush(peer: peerNumber, line: cleanLine, completion: completion)
            } else {
                completion()
            }
            return
        }

        let callKey = CallKey(deviceId: deviceId, callId: callId)
        if !fromVoipPush && uuidByCallKey[callKey] != nil {
            completion()
            return
        }
        let uuid = uuidByCallKey[callKey] ?? UUID()
        uuidByCallKey[callKey] = uuid
        metaByUuid[uuid] = callKey

        Task { @MainActor in
            if UIApplication.shared.applicationState == .active {
                self.forgetCallUuid(uuid, key: callKey)
                if fromVoipPush {
                    self.consumeAndDiscardVoipPush(peer: peerNumber, line: cleanLine, completion: completion)
                } else {
                    completion()
                }
                return
            }

            let mgr = self.liveManager
            if mgr.conversations.contains(where: { $0.uuid == uuid }) {
                self.systemSessionUuids.insert(uuid)
                completion()
                return
            }
            let isNumericPhone = !peerNumber.isEmpty
                && peerNumber.allSatisfy { $0.isNumber || $0 == "+" }
            let remoteHandle = Handle(
                type: isNumericPhone ? .phoneNumber : .generic,
                value: isNumericPhone ? peerNumber : displayCaller
            )
            let localHandle = Handle(type: .generic, value: cleanLine)
            let update = Conversation.Update(
                localMember: localHandle,
                members: [remoteHandle],
                activeRemoteMembers: [remoteHandle],
                capabilities: [.playingTones]
            )
            do {
                try await mgr.reportNewIncomingConversation(uuid: uuid, update: update)
                self.systemSessionUuids.insert(uuid)
                if UIApplication.shared.applicationState == .active {
                    self.handOffRingingCallsToForegroundApp()
                } else {
                    self.reconcileLiveCalls(TelrioStore.shared.liveCalls)
                }
            } catch {
                self.forgetCallUuid(uuid, key: callKey)
            }
            completion()
        }
    }

    func postIncomingSmsNotification(_ sms: SmsMessageModel) {
        let content = UNMutableNotificationContent()
        let lineTag = sms.line_label.isEmpty ? sms.line_number : sms.line_label
        content.title = lineTag.isEmpty ? sms.peer_number : "[\(lineTag)] \(sms.peer_number)"
        content.body = sms.text
        content.categoryIdentifier = "SMS_REPLY"
        content.sound = .default
        var info: [String: Any] = [
            "device_id": sms.device_id,
            "line_iccid": sms.line_iccid,
            "peer_number": sms.peer_number,
        ]
        if let otp = sms.otp_code, !otp.isEmpty {
            info["otp_code"] = otp
        }
        content.userInfo = info
        let req = UNNotificationRequest(
            identifier: "sms-\(sms.device_id)-\(sms.seq)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req)
    }

    /// Hand off any unanswered (`conv.state == .idle`) background system ringing banner to the
    /// foreground `InCallOverlayView` once Telrio is active, while leaving any call that the user
    /// is actively answering via `[✓ Accept]` (`joining` / `joined`) undisturbed.
    @MainActor
    func handOffRingingCallsToForegroundApp() {
        guard UIApplication.shared.applicationState == .active else { return }
        let entries = Array(uuidByCallKey)
        var handedOff = false
        for (key, uuid) in entries where !answeredUuids.contains(uuid) {
            let mgr = liveManager
            if let conv = mgr.conversations.first(where: { $0.uuid == uuid }) {
                if conv.state != .idle
                    || !mgr.pendingConversationActions(of: JoinConversationAction.self, for: conv).isEmpty {
                    continue
                }
                forgetCallUuid(uuid, key: key)
                handedOff = true
                mgr.reportConversationEvent(.conversationEnded(Date(), .joinedElsewhere), for: conv)
                continue
            }
            forgetCallUuid(uuid, key: key)
            handedOff = true
        }
        if handedOff {
            TelrioStore.shared.refreshAudioMode()
        }
    }

    /// Cleanly silence any system ringing surface when the call is answered inside the app UI.
    /// (Calls answered directly from the Lock Screen / system banner already mark `answeredUuids`
    /// inside the system action delegate before calling `TelrioStore.shared.answer`.)
    func notifyLocalAnswered(deviceId: String, callId: String, fromSystemUi: Bool = false) {
        let key = CallKey(deviceId: deviceId, callId: callId)
        guard let uuid = uuidByCallKey[key] else { return }
        if fromSystemUi {
            answeredUuids.insert(uuid)
            return
        }
        guard !answeredUuids.contains(uuid) else { return }
        forgetCallUuid(uuid, key: key)
        let mgr = liveManager
        if let conv = mgr.conversations.first(where: { $0.uuid == uuid }) {
            mgr.reportConversationEvent(.conversationEnded(Date(), .joinedElsewhere), for: conv)
        }
    }

    private func forgetCallUuid(_ uuid: UUID, key: CallKey) {
        uuidByCallKey.removeValue(forKey: key)
        metaByUuid.removeValue(forKey: uuid)
        systemSessionUuids.remove(uuid)
        answeredUuids.remove(uuid)
    }

    func notifyLocalHangup(deviceId: String, callId: String) {
        let key = CallKey(deviceId: deviceId, callId: callId)
        guard let uuid = uuidByCallKey[key] else { return }
        forgetCallUuid(uuid, key: key)
        endingUuids.insert(uuid)

        let mgr = liveManager
        if mgr.conversations.contains(where: { $0.uuid == uuid }) {
            Task { @MainActor in
                do {
                    try await mgr.perform([EndConversationAction(conversationUUID: uuid)])
                } catch {
                    if let conv = mgr.conversations.first(where: { $0.uuid == uuid }) {
                        mgr.reportConversationEvent(.conversationEnded(Date(), .remoteEnded), for: conv)
                    }
                }
                self.endingUuids.remove(uuid)
            }
        } else {
            endingUuids.remove(uuid)
        }
    }

    /// Reconcile `SystemCallCoordinator` against authoritative `live_calls` from `TelrioCore`
    /// so no system ringtone can ever outlive an answered, forked, or ended call.
    @MainActor
    func reconcileLiveCalls(_ calls: [ActiveCallModel]) {
        for call in calls {
            if let other = call.claimed_by_other, !other.isEmpty {
                dismissCallAnsweredElsewhere(deviceId: call.device_id, callId: call.call_id)
            } else if call.phase == "ended" {
                reportCallEnded(deviceId: call.device_id, callId: call.call_id)
            } else if call.phase == "active" && call.isLocalStage {
                notifyLocalAnswered(deviceId: call.device_id, callId: call.call_id)
            }
        }
        let trackedKeys = Array(uuidByCallKey.keys)
        for key in trackedKeys {
            let stillPresent = calls.contains { $0.device_id == key.deviceId && $0.call_id == key.callId }
            if !stillPresent {
                reportCallEnded(deviceId: key.deviceId, callId: key.callId)
            }
        }
    }

    /// Call Forking: stop ringing immediately when answered on Mac or another phone!
    func dismissCallAnsweredElsewhere(deviceId: String, callId: String) {
        let key = CallKey(deviceId: deviceId, callId: callId)
        guard let uuid = uuidByCallKey[key] else { return }
        forgetCallUuid(uuid, key: key)

        let mgr = liveManager
        if let conv = mgr.conversations.first(where: { $0.uuid == uuid }) {
            mgr.reportConversationEvent(.conversationEnded(Date(), .joinedElsewhere), for: conv)
        }
    }

    func reportCallEnded(deviceId: String, callId: String) {
        let key = CallKey(deviceId: deviceId, callId: callId)
        guard let uuid = uuidByCallKey[key] else { return }
        forgetCallUuid(uuid, key: key)

        let mgr = liveManager
        if let conv = mgr.conversations.first(where: { $0.uuid == uuid }) {
            mgr.reportConversationEvent(.conversationEnded(Date(), .remoteEnded), for: conv)
        }
    }
}

// MARK: - PushKit Delegate

extension SystemCallCoordinator: PKPushRegistryDelegate {
    func pushRegistry(
        _ registry: PKPushRegistry,
        didUpdate pushCredentials: PKPushCredentials,
        for type: PKPushType
    ) {
        guard type == .voIP else { return }
        let hex = pushCredentials.token.map { String(format: "%02x", $0) }.joined()
        Task { @MainActor in
            TelrioStore.shared.updatePushTokens(voipToken: hex)
        }
    }

    private func endVoipWakeGraceTask(generation: UInt64) {
        guard generation == voipWakeGeneration, voipWakeTaskId != .invalid else { return }
        UIApplication.shared.endBackgroundTask(voipWakeTaskId)
        voipWakeTaskId = .invalid
    }

    private func beginVoipWakeGraceTask() -> UInt64 {
        endVoipWakeGraceTask(generation: voipWakeGeneration)
        voipWakeGeneration &+= 1
        let generation = voipWakeGeneration
        voipWakeTaskId = UIApplication.shared.beginBackgroundTask(withName: "telrio-voip-push-wake") { [weak self] in
            self?.endVoipWakeGraceTask(generation: generation)
        }
        return generation
    }

    /// Satisfy iOS 13+ `callservicesd`'s mandatory PushKit report contract while ending the
    /// transient conversation in the exact same turn so stale, logged-out, or already-terminated
    /// VoIP pushes produce zero ringing UI, zero sound, and zero missed-call entries.
    private func consumeAndDiscardVoipPush(
        peer: String,
        line: String,
        completion: @escaping () -> Void
    ) {
        let uuid = UUID()
        let mgr = liveManager
        Task { @MainActor in
            let h = Handle(type: .generic, value: peer)
            let upd = Conversation.Update(
                localMember: Handle(type: .generic, value: line),
                members: [h],
                activeRemoteMembers: [h],
                capabilities: []
            )
            if (try? await mgr.reportNewIncomingConversation(uuid: uuid, update: upd)) != nil,
               let conv = mgr.conversations.first(where: { $0.uuid == uuid }) {
                mgr.reportConversationEvent(.conversationEnded(Date(), .joinedElsewhere), for: conv)
            }
            completion()
        }
    }

    func pushRegistry(
        _ registry: PKPushRegistry,
        didReceiveIncomingPushWith payload: PKPushPayload,
        for type: PKPushType,
        completion: @escaping () -> Void
    ) {
        let dict = payload.dictionaryPayload
        let (decoded, admitted) = MainActor.assumeIsolated { () -> (DecodedCallPushModel?, Bool) in
            guard pushEnabled else { return (nil, false) }
            return TelrioStore.shared.openAndAdmitIncomingCallPush(payloadDict: dict)
        }
        // A call is announced sealed under the hub token; what the core could not open says
        // nothing about any call, and is reported to the system only to be ended at once.
        let deviceId = decoded?.device_id ?? ""
        let callId = decoded?.call_id ?? UUID().uuidString
        let peer = decoded?.peer_number ?? T.unknown_number
        let line = decoded?.line_label ?? "SIM"

        if admitted {
            Task { @MainActor in
                TelrioStore.shared.pumpFromCore()
            }
        }
        if !admitted || UIApplication.shared.applicationState == .active {
            consumeAndDiscardVoipPush(peer: peer, line: line, completion: completion)
            return
        }

        let wakeGeneration = beginVoipWakeGraceTask()
        presentIncomingCall(
            deviceId: deviceId,
            callId: callId,
            peerNumber: peer,
            lineLabel: line,
            fromVoipPush: true,
            completion: {
                self.endVoipWakeGraceTask(generation: wakeGeneration)
                completion()
            }
        )
    }
}

// MARK: - LiveCommunicationKit Delegate

extension SystemCallCoordinator: ConversationManagerDelegate {
    func conversationManager(_ manager: ConversationManager, conversationChanged conversation: Conversation) {}

    func conversationManagerDidBegin(_ manager: ConversationManager) {}

    func conversationManagerDidReset(_ manager: ConversationManager) {
        uuidByCallKey.removeAll()
        metaByUuid.removeAll()
        systemSessionUuids.removeAll()
        answeredUuids.removeAll()
        endingUuids.removeAll()
    }

    func conversationManager(_ manager: ConversationManager, perform action: ConversationAction) {
        if let join = action as? JoinConversationAction {
            VoiceAudioEngine.shared.prepareAudioSessionForSystemCall()
            let now = Date()
            let alreadyAnswered = !answeredUuids.insert(join.conversationUUID).inserted
            if let meta = metaByUuid[join.conversationUUID], !alreadyAnswered {
                Task { @MainActor in
                    TelrioStore.shared.answer(
                        deviceId: meta.deviceId,
                        callId: meta.callId,
                        fromSystemUi: true
                    )
                }
            }
            join.fulfill(dateConnected: now)
            if let conv = manager.conversations.first(where: { $0.uuid == join.conversationUUID }) {
                manager.reportConversationEvent(.conversationConnected(now), for: conv)
            }
        } else if let end = action as? EndConversationAction {
            let initiatedLocally = endingUuids.remove(end.conversationUUID) != nil
            if let meta = metaByUuid[end.conversationUUID] {
                forgetCallUuid(end.conversationUUID, key: meta)
                if !initiatedLocally {
                    Task { @MainActor in
                        TelrioStore.shared.hangup(deviceId: meta.deviceId, callId: meta.callId)
                    }
                }
            }
            end.fulfill(dateEnded: Date())
        } else if let mute = action as? MuteConversationAction {
            Task { @MainActor in
                TelrioStore.shared.setMuted(mute.isMuted)
            }
            mute.fulfill()
        } else if let dtmf = action as? PlayToneAction {
            if let ch = dtmf.digits.first {
                Task { @MainActor in
                    TelrioStore.shared.sendDtmf(ch)
                }
            }
            dtmf.fulfill()
        } else {
            action.fulfill()
        }
    }

    func conversationManager(_ manager: ConversationManager, timedOutPerforming action: ConversationAction) {}

    func conversationManager(_ manager: ConversationManager, didActivate audioSession: AVAudioSession) {
        Task { @MainActor in
            VoiceAudioEngine.shared.handleSystemAudioSessionActivated()
        }
    }

    func conversationManager(_ manager: ConversationManager, didDeactivate audioSession: AVAudioSession) {
        Task { @MainActor in
            VoiceAudioEngine.shared.handleSystemAudioSessionDeactivated()
        }
    }
}

// MARK: - Lock-Screen SMS Quick Reply & OTP Copy Actions

extension SystemCallCoordinator: UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in
            if UIApplication.shared.applicationState == .active {
                completionHandler([])
            } else {
                completionHandler([.banner, .sound, .list])
            }
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let info = response.notification.request.content.userInfo
        let lineIccid = info["line_iccid"] as? String
        let peer = (info["peer_number"] as? String) ?? ""

        switch response.actionIdentifier {
        case "ACTION_SMS_REPLY":
            if let textResp = response as? UNTextInputNotificationResponse,
               !textResp.userText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               !peer.isEmpty {
                let text = textResp.userText
                Task { @MainActor in
                    TelrioStore.shared.sendSms(to: peer, text: text, lineIccid: lineIccid)
                }
            }
        case "ACTION_COPY_OTP":
            if let otp = info["otp_code"] as? String, !otp.isEmpty {
                UIPasteboard.general.string = otp
            }
        default:
            break
        }
        completionHandler()
    }
}
