import CoreTelephony
import DeviceCheck
import Foundation
import UIKit
import Vision
import TelrioFFI

// MARK: - Domain Models & Incremental Patch Payloads (1:1 mirror of `telrio-core` JSON schema)

struct SimLineModel: Codable, Identifiable, Equatable, Hashable {
    var id: String { iccid.isEmpty ? "\(slot_index)" : iccid }
    let slot_index: UInt8
    let iccid: String
    let imsi: String
    let number: String
    let label: String
    let carrier: String
    let registered: Bool
    let last_error: String
}

struct EsimProfileModel: Codable, Identifiable, Equatable {
    var id: String { iccid }
    let iccid: String
    let name: String
    let nickname: String
    let default_name: String
    let provider: String
    let number: String
    let enabled: Bool
}

struct ProjectedEsimInstallModel: Codable, Equatable {
    let smdp: String
    let iccid: String
    let status: String
    let step_done: UInt16
    let step_total: UInt16
}

struct ProjectedEsimPreviewModel: Codable, Equatable {
    let smdp: String
    let provider: String
    let profile_name: String
    let iccid: String
    let confirmation_code_required: Bool
    let confirmation_hint: String
}

struct ProjectedEsimAddModel: Codable, Equatable {
    let device_id: String
    let stage: String
    let smdp: String
    let matching_code: String
    let preview: ProjectedEsimPreviewModel?
    let install: ProjectedEsimInstallModel?
    let can_submit: Bool
    let can_cancel: Bool
}

struct BatteryModel: Codable, Equatable {
    let percent: UInt8
    let charging: Bool
    let temp_c: Int16
    let voltage_mv: UInt16
}

struct ProjectedCardRowModel: Codable, Identifiable, Equatable {
    var id: String { iccid.isEmpty ? name : iccid }
    let iccid: String
    let name: String
    let nickname: String
    let default_name: String
    let provider: String
    let number: String
    let is_esim: Bool
    let is_current: Bool
    let mode: String
    let can_volte: Bool
    let can_switch_profile: Bool
    /// Localized line status label ("VoWiFi ready", ...).
    let status: String
    /// "off", "ready", "pending" or "failed".
    let tone: String
    /// Optional progress or error detail string.
    let detail: String

    var modeCode: UInt8 {
        switch mode {
        case "off": return 0
        case "volte": return 2
        default: return 1
        }
    }
}

/// The release a program can become, and what the user is asked before it does.
struct ReleaseModel: Codable, Equatable {
    let version: String
    let confirm_title: String
    let confirm_body: String
}

/// A program's version and where it stands with the releases: a row among what else is
/// known of the program. `action` is the one thing that can be done about it as things
/// stand: `check` (look at the releases again), `upgrade` (become `newer`), or nothing.
struct SoftwareModel: Codable, Equatable {
    let version: String
    let status: String
    let tone: String
    let progress_percent: UInt8?
    let newer: ReleaseModel?
    let action: String?
}

struct DeviceCardProjectionModel: Codable, Equatable {
    let current_card_label: String
    let current_card_with_tail: String
    let baseband_label: String
    /// The node's.
    let software: SoftwareModel
    let is_euicc: Bool
    let euicc_eid: String?
    let esim_install: ProjectedEsimInstallModel?
    let esim_add: ProjectedEsimAddModel?
    let is_slot_fault: Bool
    let temporarily_borrowing_card: Bool
    let active_line_count: Int
    let ready_line_count: Int
    let cards: [ProjectedCardRowModel]
    let empty_notice: String?
    let empty_is_error: Bool
}

struct DeviceModel: Codable, Identifiable, Equatable {
    var id: String { device_id }
    let device_id: String
    let device_name: String
    let device_model: String
    let online: Bool
    let last_seen_unix_sec: UInt64
    let flight_mode: Bool
    let cellular_service: Bool
    let has_cellular: Bool
    let battery: BatteryModel?
    let lines: [SimLineModel]

    var onlineLineCount: Int {
        guard online else { return 0 }
        return lines.filter(\.registered).count
    }
}

struct ProjectedLineModel: Codable, Identifiable, Equatable, Hashable {
    var id: String { "\(device_id):\(slot_selector)" }
    let device_id: String
    let iccid: String
    let number: String
    let slot_selector: String
    let thread_line_key: String
    let pill: String
    let dialer_pill: String
    let menu_title: String
    let menu_subtitle: String
    let is_default: Bool

    func threadKey(peer: String) -> SmsThreadKeyModel {
        SmsThreadKeyModel(line_iccid: thread_line_key, peer_number: peer)
    }
}

struct SmsThreadKeyModel: Codable, Hashable {
    let line_iccid: String
    let peer_number: String
}

struct SmsThreadModel: Codable, Identifiable, Equatable {
    var id: String { "\(line_iccid):\(peer_number)" }
    var key: SmsThreadKeyModel {
        SmsThreadKeyModel(
            line_iccid: line_iccid,
            peer_number: peer_number
        )
    }
    let line_iccid: String
    let line_number: String
    let line_label: String
    let peer_number: String
    let last_text: String
    let last_timestamp_sec: UInt64
    let last_seq: UInt64
    let unread_count: Int
    let latest_otp: String?
}

struct SmsMessageModel: Codable, Identifiable, Equatable {
    var id: UInt64 { seq }
    let seq: UInt64
    let device_id: String
    let remote_id: String
    let line_iccid: String
    let line_number: String
    let line_label: String
    let direction: String
    let peer_number: String
    let text: String
    let otp_code: String?
    let timestamp_sec: UInt64
}

enum CallKindModel: String, Codable {
    case outbound, inbound, missed
}

struct CallItemModel: Codable, Identifiable, Equatable {
    var id: UInt64 { seq }
    let seq: UInt64
    let kind: CallKindModel
    let timestamp_sec: UInt64
    /// Localized call outcome and duration summary.
    let status: String
}

/// A row of the call history: calls that follow one another between one card and one number,
/// newest first.
struct CallGroupModel: Codable, Identifiable, Equatable {
    /// Its oldest call's: a call that joins the row leaves it the row it was.
    var id: UInt64 { calls.last?.seq ?? 0 }
    let line_key: String
    let line_label: String
    let peer_number: String
    let calls: [CallItemModel]

    /// The card and the number, as the conversation between them is known.
    var threadKey: SmsThreadKeyModel {
        SmsThreadKeyModel(line_iccid: line_key, peer_number: peer_number)
    }
}

/// The call history in rows: all of it, and the missed calls by themselves.
struct CallGroupsModel: Codable, Equatable {
    var all: [CallGroupModel] = []
    var missed: [CallGroupModel] = []
}

struct ActiveCallModel: Codable, Identifiable, Equatable {
    /// The core's own name for the call. A dial is on show before the node has named it:
    /// `call_id` changes when it does, this does not.
    var id: UInt64 { view_id }
    let view_id: UInt64
    let device_id: String
    let call_id: String
    let line_iccid: String
    let line_number: String
    let line_label: String
    let peer_number: String
    let direction: String
    let phase: String
    let sample_rate: String
    let started_unix_sec: UInt64
    let muted: Bool
    let speakerphone: Bool
    let claimed_by_other: String?
    let unclaimed_active: Bool
    /// How the call's voice travels, while this client is the one that carries it.
    let path: CallPathModel?

    /// Kept while it has no way for its voice: the link is being brought up again.
    var isVoiceless: Bool { path?.via == "down" }

    /// That it is, to follow the call's status wherever that is said.
    var voicelessNote: String { isVoiceless ? " · \(T.call_reconnecting)" : "" }

    /// Media transport badge (reconnecting warning or direct P2P RTT; empty when relayed via hub).
    var pathNote: String {
        voicelessNote + (path?.rtt_ms.map { " · P2P \($0)ms" } ?? "")
    }

    enum PresentationMode: Equatable {
        case localStage
        case remoteHandoff(ownerName: String?)
        case hidden
    }

    var presentation: PresentationMode {
        if phase == "ended" {
            return .hidden
        }
        if let other = claimed_by_other, !other.isEmpty {
            return phase == "active" ? .remoteHandoff(ownerName: other) : .hidden
        }
        if unclaimed_active {
            return phase == "active" ? .remoteHandoff(ownerName: nil) : .hidden
        }
        return .localStage
    }

    var isLocalStage: Bool {
        if case .localStage = presentation { return true }
        return false
    }
}

/// The way of a call's voice: `direct` (with its round trip), `hub`, or `down` (none at
/// present).
struct CallPathModel: Codable, Equatable {
    let via: String
    let rtt_ms: UInt32?
}

/// Atomic foreground & concurrent call stage snapshot so `localStageCall` and
/// `secondaryLocalCalls` never diverge across SwiftUI / UIKit modal transitions.
struct CallStageState: Equatable {
    var activeCall: ActiveCallModel?
    var liveCalls: [ActiveCallModel] = []

    var localStageCall: ActiveCallModel? {
        if let active = activeCall, active.isLocalStage {
            return active
        }
        return liveCalls.first(where: \.isLocalStage)
    }

    var secondaryLocalCalls: [ActiveCallModel] {
        guard let primary = localStageCall else { return [] }
        return liveCalls.filter { $0.isLocalStage && $0.id != primary.id }
    }
}

struct ConnectionViewModel: Codable, Equatable {
    let is_session_active: Bool
    let apns_enabled: Bool
    let badge_text: String
    let status_notice: String?
    /// The hub's, for as long as the hub says so.
    let software: SoftwareModel?

    static let unconfigured = ConnectionViewModel(
        is_session_active: false,
        apns_enabled: false,
        badge_text: T.conn_unconfigured,
        status_notice: nil,
        software: nil
    )
}

struct DecodedCallPushModel: Decodable {
    let device_id: String
    let call_id: String
    let peer_number: String
    let line_label: String
}

enum ConnectionStateModel: Equatable, Decodable {
    case unconfigured
    case disconnected
    case kicked(String)
    case connecting
    case connected(demoMode: Bool)
    case authFailed(String)
    case reconnecting(attempt: UInt32, lastError: String)

    private enum CodingKeys: String, CodingKey {
        case Kicked, Connected, AuthFailed, Reconnecting
    }
    private struct KickedBody: Decodable { let by_client_name: String }
    private struct ConnectedBody: Decodable { let demo_mode: Bool }
    private struct ReconnectingBody: Decodable { let attempt: UInt32; let last_error: String }

    init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let str = try? single.decode(String.self) {
            switch str {
            case "Unconfigured": self = .unconfigured; return
            case "Disconnected": self = .disconnected; return
            case "Connecting": self = .connecting; return
            default: break
            }
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let k = try c.decodeIfPresent(KickedBody.self, forKey: .Kicked) {
            self = .kicked(k.by_client_name)
        } else if let ok = try c.decodeIfPresent(ConnectedBody.self, forKey: .Connected) {
            self = .connected(demoMode: ok.demo_mode)
        } else if let err = try c.decodeIfPresent(String.self, forKey: .AuthFailed) {
            self = .authFailed(err)
        } else if let r = try c.decodeIfPresent(ReconnectingBody.self, forKey: .Reconnecting) {
            self = .reconnecting(attempt: r.attempt, lastError: r.last_error)
        } else {
            self = .disconnected
        }
    }
}

struct ClientPrefsModel: Codable, Equatable {
    let hub_host: String
    let hub_port: UInt16
    let hub_tls: Bool
    let token: String
    let client_id: String
    let client_name: String
    let auto_connect: Bool
    let collapse_otp_body: Bool
    let enable_p2p_media: Bool
    let selected_device_id: String
    let selected_line_iccid: String
}

struct DevicesPatchPayload: Codable {
    let replace_all: Bool
    let upserted: [DeviceModel]
    let removed_device_ids: [String]
}

struct LiveCallsPatchPayload: Codable {
    let active_call: ActiveCallModel?
    let live_calls: [ActiveCallModel]
}

struct SmsPatchPayload: Codable {
    let reset: Bool
    let upserted_messages: [SmsMessageModel]
    let removed_seqs: [UInt64]
    let upserted_threads: [SmsThreadModel]
    let removed_threads: [SmsThreadKeyModel]
    let unread_total: Int
}

struct PendingOpsPatchPayload: Codable {
    let pending_sms: [PendingOutboundSmsModel]
    let pending_card_op: PendingCardOpModel?
}

struct FailedSmsDraftPayload: Codable {
    let req_id: UInt64
    let peer_number: String
    let text: String
}

struct UiStatePatchPayload: Decodable {
    let connection: ConnectionStateModel?
    let prefs: ClientPrefsModel?
    let devices: DevicesPatchPayload?
    let live_calls: LiveCallsPatchPayload?
    let sms: SmsPatchPayload?
    let calls: CallGroupsModel?
    let pending_ops: PendingOpsPatchPayload?
}

struct ThreadSmsPagePayload: Codable, Equatable {
    let line_iccid: String
    let peer_number: String
    var messages: [SmsMessageModel]
    var has_older: Bool
}

struct SmsSearchHitModel: Codable, Identifiable, Equatable {
    var id: String {
        if let seq = matched_seq {
            return "hit-msg-\(seq)"
        }
        return "hit-th-\(thread_key.line_iccid)|\(thread_key.peer_number)"
    }
    let thread_key: SmsThreadKeyModel
    let matched_seq: UInt64?
    let line_number: String
    let line_label: String
    let snippet: String
    let timestamp_sec: UInt64
    let unread_count: Int
}

struct IncomingCallEventBody: Decodable {
    let call_id: String
    let line_iccid: String
    let line_number: String
    let line_label: String
    let peer_number: String
}

struct CoreEventPayload: Decodable {
    let event: String
    let device_id: String?
    let call_id: String?
    let call: IncomingCallEventBody?
    let sms: SmsMessageModel?
    let claimed_by_name: String?
}

struct FfiFeedbackPayload: Decodable {
    let req_id: UInt64
    let ok: Bool
    let toast: String?
    let failed_sms: FailedSmsDraftPayload?
}

struct FfiUpdatePayload: Decodable {
    let patch: UiStatePatchPayload
    let connection: ConnectionViewModel?
    let cards: [String: DeviceCardProjectionModel]
    let lines: [ProjectedLineModel]?
    let feedback: [FfiFeedbackPayload]
    let events: [CoreEventPayload]
    let push_attest_client_data_hash: String?
    let audio_mode: UInt8
}

struct PendingOutboundSmsModel: Codable, Identifiable, Equatable {
    var id: UInt64 { req_id }
    let req_id: UInt64
    let device_id: String
    let line_iccid: String
    let line_label: String
    let peer_number: String
    let text: String
    let baseline_seq: UInt64
    let timestamp_sec: UInt64
}

struct PendingCardOpModel: Codable, Equatable {
    let req_id: UInt64
    let device_id: String
    let iccid: String
    let status_label: String
}

// MARK: - Domain-Partitioned Event-Driven Store Bridging `telrio-ffi`

@MainActor
final class TelrioStore: ObservableObject {
    static let shared = TelrioStore()
    static let threadPageSize: Int = 200

    nonisolated(unsafe) private(set) var rawHandle: OpaquePointer?

    @Published private(set) var connection: ConnectionStateModel = .unconfigured
    @Published private(set) var connectionView: ConnectionViewModel = .unconfigured
    @Published private(set) var prefs: ClientPrefsModel?
    @Published private(set) var devices: [DeviceModel] = []
    @Published private(set) var deviceProjections: [String: DeviceCardProjectionModel] = [:]
    @Published private(set) var readyLines: [ProjectedLineModel] = []
    @Published private(set) var threads: [SmsThreadModel] = []
    @Published private(set) var threadPages: [SmsThreadKeyModel: ThreadSmsPagePayload] = [:]
    @Published private(set) var callGroups = CallGroupsModel()
    @Published private(set) var unreadTotal: Int = 0
    @Published private(set) var callStage = CallStageState()
    var activeCall: ActiveCallModel? { callStage.activeCall }
    var liveCalls: [ActiveCallModel] { callStage.liveCalls }
    @Published private(set) var pendingOutboundSms: [PendingOutboundSmsModel] = []
    @Published private(set) var pendingCardOp: PendingCardOpModel?
    @Published var failedSmsDraft: (peer: String, text: String)?
    @Published var isDialerPresented: Bool = false
    @Published var isCallOverlayMinimized: Bool = false
    @Published var speakerphoneEnabled: Bool = false
    @Published var toastMessage: String?

    private var cachedVoipToken: String?
    private var cachedAlertToken: String?
    private var lastAudioMode: UInt8 = 0
    private var attestInFlight = false
    /// A key Apple could not be reached to attest: the one to try again with.
    private var unattestedKeyId: String?
    private var didProbeWirelessPermission = false
    private let cellularData = CTCellularData()
    private var openThreadCounts: [SmsThreadKeyModel: Int] = [:]

    var isConnected: Bool {
        if case .connected = connection { return true }
        return false
    }

    private init() {
        // The core speaks the app's language from its first answer on.
        _ = T
        let supportDir = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first!
            .appendingPathComponent("Telrio", isDirectory: true)
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)

        self.rawHandle = supportDir.path.withCString { dirPtr in
            telrio_client_create(dirPtr, 1) // 1 = iOS
        }
        telrio_client_set_foreground(
            self.rawHandle,
            UIApplication.shared.applicationState == .active
        )

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        telrio_client_set_wakeup(self.rawHandle, { userdata in
            guard let userdata else { return }
            let store = Unmanaged<TelrioStore>.fromOpaque(userdata).takeUnretainedValue()
            DispatchQueue.main.async {
                store.pumpFromCore()
            }
        }, selfPtr)

        pumpFromCore()
        configureWirelessDataWakeup()
    }

    var defaultLine: ProjectedLineModel? {
        readyLines.first(where: \.is_default) ?? readyLines.first
    }

    var primaryDevice: DeviceModel? {
        if let sel = prefs?.selected_device_id, !sel.isEmpty,
           let match = devices.first(where: { $0.device_id == sel }) {
            return match
        }
        return devices.first(where: { $0.online && !$0.lines.isEmpty })
            ?? devices.first(where: \.online)
            ?? devices.first
    }

    func resolveLine(lineIccid: String?) -> ProjectedLineModel? {
        guard let l = lineIccid, !l.isEmpty else {
            return defaultLine
        }
        return readyLines.first(where: {
            $0.iccid == l
                || $0.slot_selector == l
                || $0.thread_line_key == l
                || $0.pill == l
                || (!$0.number.isEmpty && $0.number == l)
        })
    }

    var isSessionActiveForPush: Bool {
        connectionView.is_session_active || (prefs?.auto_connect == true && !(prefs?.token.isEmpty ?? true))
    }

    private func effectiveAudioModeCode() -> UInt8 {
        // When iOS `LiveCommunicationKit` is already ringing a background-delivered
        // call via system `callservicesd`, suppress in-app output so the two never double-ring.
        if lastAudioMode == 1 && liveCalls.contains(where: {
            SystemCallCoordinator.shared.isManagingCall(deviceId: $0.device_id, callId: $0.call_id)
        }) {
            return 0
        }
        return lastAudioMode
    }

    func refreshAudioMode() {
        if let handle = rawHandle {
            lastAudioMode = telrio_client_audio_mode(handle)
        }
        VoiceAudioEngine.shared.syncMode(
            effectiveAudioModeCode(),
            speakerphone: speakerphoneEnabled,
            ffiHandle: rawHandle
        )
    }

    private func syncAudioAndPushLifecycle() {
        if let voipHex = SystemCallCoordinator.shared.setPushEnabled(isSessionActiveForPush),
           cachedVoipToken != voipHex {
            updatePushTokens(voipToken: voipHex)
        }
        VoiceAudioEngine.shared.syncMode(
            effectiveAudioModeCode(),
            speakerphone: speakerphoneEnabled,
            ffiHandle: rawHandle
        )
    }

    func openAndAdmitIncomingCallPush(
        payloadDict: [AnyHashable: Any]
    ) -> (payload: DecodedCallPushModel?, admitted: Bool) {
        guard let handle = rawHandle else { return (nil, false) }
        var clean: [String: Any] = [:]
        clean.reserveCapacity(payloadDict.count)
        for (k, v) in payloadDict {
            if let key = k as? String {
                clean[key] = v
            }
        }
        guard JSONSerialization.isValidJSONObject(clean),
              let data = try? JSONSerialization.data(withJSONObject: clean),
              let jsonStr = String(data: data, encoding: .utf8) else {
            return (nil, false)
        }
        var admitted = false
        let rawPtr: UnsafeMutablePointer<CChar>? = jsonStr.withCString { ptr in
            telrio_client_open_call_push_json(handle, ptr, &admitted)
        }
        guard let rawPtr else { return (nil, false) }
        defer { telrio_string_free(rawPtr) }
        let decodedData = Data(String(cString: rawPtr).utf8)
        let model = try? JSONDecoder().decode(DecodedCallPushModel.self, from: decodedData)
        return (model, admitted)
    }

    func pumpFromCore() {
        guard let handle = rawHandle,
              let rawPtr = telrio_client_pull_json(handle) else { return }
        defer { telrio_string_free(rawPtr) }

        let data = Data(String(cString: rawPtr).utf8)
        guard let update = try? JSONDecoder().decode(FfiUpdatePayload.self, from: data) else {
            return
        }

        lastAudioMode = update.audio_mode
        let patch = update.patch

        var shouldResyncPush = false
        if let conn = patch.connection {
            if self.connection != conn {
                self.connection = conn
            }
            if let view = update.connection, self.connectionView != view {
                let prevApns = self.connectionView.apns_enabled
                self.connectionView = view
                if view.apns_enabled && !prevApns {
                    shouldResyncPush = true
                }
            }
        }

        if let p = patch.prefs, self.prefs != p {
            self.prefs = p
        }

        if shouldResyncPush {
            syncPushTokensToHub()
        }
        if let clientDataHash = update.push_attest_client_data_hash {
            attestPushTokens(clientDataHash)
        }
        probeWirelessPermissionIfRestricted()

        for ev in update.events {
            handleCoreEvent(ev)
        }
        for fb in update.feedback {
            if let draft = fb.failed_sms {
                self.failedSmsDraft = (draft.peer_number, draft.text)
            }
            if let toast = fb.toast {
                self.toastMessage = toast
            }
        }

        if let d = patch.devices {
            var next: [DeviceModel]
            if d.replace_all {
                next = d.upserted
            } else {
                next = self.devices
                if !d.removed_device_ids.isEmpty {
                    let removed = Set(d.removed_device_ids)
                    next.removeAll { removed.contains($0.device_id) }
                }
                for dev in d.upserted {
                    if let idx = next.firstIndex(where: { $0.device_id == dev.device_id }) {
                        next[idx] = dev
                    } else {
                        next.append(dev)
                    }
                }
            }
            next.sort { $0.device_id < $1.device_id }
            var nextProj = d.replace_all ? [:] : deviceProjections
            for id in d.removed_device_ids {
                nextProj.removeValue(forKey: id)
            }
            for (id, proj) in update.cards {
                nextProj[id] = proj
            }
            if self.deviceProjections != nextProj {
                self.deviceProjections = nextProj
            }
            if self.devices != next {
                self.devices = next
            }
        }
        if let lines = update.lines, self.readyLines != lines {
            self.readyLines = lines
        }
        if let calls = patch.calls, self.callGroups != calls {
            self.callGroups = calls
        }

        if let lc = patch.live_calls {
            let prevLocalIds = Set(self.callStage.liveCalls.filter(\.isLocalStage).map(\.id))
            let nextLocal = lc.live_calls.filter(\.isLocalStage)
            let hasNewLocalCall = nextLocal.contains { !prevLocalIds.contains($0.id) }
            let nextStage = CallStageState(
                activeCall: lc.active_call,
                liveCalls: lc.live_calls
            )
            if self.callStage != nextStage {
                self.callStage = nextStage
            }
            if (hasNewLocalCall || nextLocal.isEmpty) && self.isCallOverlayMinimized {
                self.isCallOverlayMinimized = false
            }
            SystemCallCoordinator.shared.reconcileLiveCalls(lc.live_calls)
        }

        if let s = patch.sms {
            if self.unreadTotal != s.unread_total {
                self.unreadTotal = s.unread_total
            }

            if s.reset {
                if threads != s.upserted_threads {
                    threads = s.upserted_threads
                }
            } else if !s.upserted_threads.isEmpty || !s.removed_threads.isEmpty {
                let replaced = Set(s.removed_threads).union(s.upserted_threads.map(\.key))
                var nextThreads = threads.filter { !replaced.contains($0.key) }
                nextThreads.append(contentsOf: s.upserted_threads)
                nextThreads.sort {
                    if $0.last_timestamp_sec != $1.last_timestamp_sec {
                        return $0.last_timestamp_sec > $1.last_timestamp_sec
                    }
                    return $0.last_seq > $1.last_seq
                }
                if threads != nextThreads {
                    threads = nextThreads
                }
            }

            if s.reset {
                // Reload only conversations currently cached/open in UI
                let activeKeys = Array(self.threadPages.keys)
                for key in activeKeys {
                    if let fresh = fetchThreadPage(key: key, beforeSeq: 0, limit: Self.threadPageSize) {
                        self.threadPages[key] = fresh
                    } else {
                        self.threadPages.removeValue(forKey: key)
                    }
                }
            } else {
                let replaced = Set(s.removed_seqs).union(s.upserted_messages.map(\.seq))
                for (key, current) in threadPages where !replaced.isEmpty {
                    let updated = s.upserted_messages.filter { message in
                        let line = [message.line_iccid, message.line_number, message.line_label, message.device_id]
                            .first(where: { !$0.isEmpty }) ?? ""
                        return line == key.line_iccid && message.peer_number == key.peer_number
                    }
                    guard !updated.isEmpty || current.messages.contains(where: { replaced.contains($0.seq) }) else {
                        continue
                    }
                    var page = current
                    page.messages.removeAll { replaced.contains($0.seq) }
                    page.messages.append(contentsOf: updated)
                    page.messages.sort { $0.seq < $1.seq }
                    if page.messages.isEmpty && page.has_older {
                        threadPages[key] = fetchThreadPage(key: key, beforeSeq: 0, limit: Self.threadPageSize)
                    } else if page != current {
                        threadPages[key] = page
                    }
                }
            }
        }

        if let po = patch.pending_ops {
            if self.pendingOutboundSms != po.pending_sms {
                self.pendingOutboundSms = po.pending_sms
            }
            if self.pendingCardOp != po.pending_card_op {
                self.pendingCardOp = po.pending_card_op
            }
        }

        syncAudioAndPushLifecycle()
    }

    // MARK: - On-Demand Thread Message Pagination

    func messages(for key: SmsThreadKeyModel) -> [SmsMessageModel] {
        threadPages[key]?.messages ?? []
    }

    func hasOlderMessages(for key: SmsThreadKeyModel) -> Bool {
        threadPages[key]?.has_older ?? false
    }

    func ensureThreadLoaded(_ key: SmsThreadKeyModel) {
        if threadPages[key] != nil {
            return
        }
        if let page = fetchThreadPage(key: key, beforeSeq: 0, limit: Self.threadPageSize) {
            threadPages[key] = page
        }
    }

    func prepareThread(_ key: SmsThreadKeyModel, highlightSeq: UInt64? = nil) {
        if let targetSeq = highlightSeq {
            ensureMessageLoaded(for: key, targetSeq: targetSeq)
        } else {
            ensureThreadLoaded(key)
        }
    }

    func openThread(_ key: SmsThreadKeyModel, highlightSeq: UInt64? = nil) {
        openThreadCounts[key, default: 0] += 1
        prepareThread(key, highlightSeq: highlightSeq)
        viewThread(key)
    }

    func closeThread(_ key: SmsThreadKeyModel) {
        if let count = openThreadCounts[key], count > 1 {
            openThreadCounts[key] = count - 1
        } else {
            openThreadCounts.removeValue(forKey: key)
            threadPages.removeValue(forKey: key)
        }
        // A conversation that takes another's place is open before that one closes.
        viewThread(openThreadCounts.keys.first)
    }

    func pruneUnretainedThreads(keeping activeKeys: Set<SmsThreadKeyModel>) {
        for key in Array(threadPages.keys) where openThreadCounts[key] == nil && !activeKeys.contains(key) {
            threadPages.removeValue(forKey: key)
        }
    }

    func loadOlderMessages(for key: SmsThreadKeyModel) {
        guard var current = threadPages[key],
              current.has_older,
              let oldestSeq = current.messages.first?.seq else { return }
        guard let older = fetchThreadPage(key: key, beforeSeq: oldestSeq, limit: Self.threadPageSize) else {
            return
        }
        current.messages.insert(contentsOf: older.messages, at: 0)
        current.has_older = older.has_older
        threadPages[key] = current
    }

    func ensureMessageLoaded(for key: SmsThreadKeyModel, targetSeq: UInt64) {
        ensureThreadLoaded(key)
        guard var page = threadPages[key] else { return }
        var earlier: [[SmsMessageModel]] = []
        var oldest = page.messages.first?.seq
        while page.has_older, let before = oldest, before > targetSeq {
            guard let older = fetchThreadPage(key: key, beforeSeq: before, limit: 2_000),
                  let first = older.messages.first?.seq, first < before else { break }
            earlier.append(older.messages)
            oldest = first
            page.has_older = older.has_older
        }
        if !earlier.isEmpty {
            page.messages.insert(contentsOf: earlier.reversed().joined(), at: 0)
            threadPages[key] = page
        }
    }

    func searchSms(query: String, limit: Int = 200) -> [SmsSearchHitModel] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let handle = rawHandle else { return [] }
        let rawPtr: UnsafeMutablePointer<CChar>? = trimmed.withCString { qPtr in
            telrio_client_search_sms_json(handle, qPtr, limit)
        }
        guard let rawPtr else { return [] }
        defer { telrio_string_free(rawPtr) }
        let data = Data(String(cString: rawPtr).utf8)
        return (try? JSONDecoder().decode([SmsSearchHitModel].self, from: data)) ?? []
    }

    private func fetchThreadPage(
        key: SmsThreadKeyModel,
        beforeSeq: UInt64,
        limit: Int
    ) -> ThreadSmsPagePayload? {
        guard let handle = rawHandle else { return nil }
        let rawPtr: UnsafeMutablePointer<CChar>? = key.line_iccid.withCString { linePtr in
            key.peer_number.withCString { peerPtr in
                telrio_client_thread_sms_json(handle, linePtr, peerPtr, beforeSeq, limit)
            }
        }
        guard let rawPtr else { return nil }
        defer { telrio_string_free(rawPtr) }
        let data = Data(String(cString: rawPtr).utf8)
        return try? JSONDecoder().decode(ThreadSmsPagePayload.self, from: data)
    }

    private func handleCoreEvent(_ ev: CoreEventPayload) {
        switch ev.event {
        case "incoming_call_ringing":
            if let devId = ev.device_id, let c = ev.call {
                let isForeground = UIApplication.shared.applicationState == .active
                let remoteVoipPushActive = connectionView.apns_enabled
                    && isSessionActiveForPush
                    && cachedVoipToken != nil
                if !isForeground && !remoteVoipPushActive {
                    let lineLbl = c.line_label.isEmpty ? c.line_number : c.line_label
                    SystemCallCoordinator.shared.presentIncomingCall(
                        deviceId: devId,
                        callId: c.call_id,
                        peerNumber: c.peer_number,
                        lineLabel: lineLbl
                    )
                }
            }
        case "new_inbound_sms":
            if let sms = ev.sms, UIApplication.shared.applicationState != .active {
                let remoteAlertPushActive = connectionView.apns_enabled
                    && isSessionActiveForPush
                    && cachedAlertToken != nil
                if !remoteAlertPushActive {
                    SystemCallCoordinator.shared.postIncomingSmsNotification(sms)
                }
            }
        case "call_claimed_elsewhere":
            if let devId = ev.device_id, let cid = ev.call_id {
                toastMessage = T.answered_on.fill(["name": ev.claimed_by_name ?? T.another_device])
                SystemCallCoordinator.shared.dismissCallAnsweredElsewhere(deviceId: devId, callId: cid)
            }
        case "call_ended":
            if let devId = ev.device_id, let cid = ev.call_id {
                SystemCallCoordinator.shared.reportCallEnded(deviceId: devId, callId: cid)
            }
        default:
            break
        }
    }

    // MARK: - User Intents & Boundary Validators

    nonisolated static func validateServerInputs(
        host: String,
        port: String,
        token: String
    ) -> (canConnect: Bool, hint: String?) {
        var canConnect = false
        let hintPtr: UnsafeMutablePointer<CChar>? = host.withCString { hPtr in
            port.withCString { pPtr in
                token.withCString { tPtr in
                    telrio_validate_server_inputs(hPtr, pPtr, tPtr, &canConnect)
                }
            }
        }
        guard let hintPtr else {
            return (canConnect, nil)
        }
        defer { telrio_string_free(hintPtr) }
        return (canConnect, String(cString: hintPtr))
    }

    nonisolated static func sanitizeDialInput(_ raw: String) -> String {
        let ptr: UnsafeMutablePointer<CChar>? = raw.withCString { rPtr in
            telrio_sanitize_dial_input(rPtr)
        }
        guard let ptr else { return "" }
        defer { telrio_string_free(ptr) }
        return String(cString: ptr)
    }

    nonisolated static func sanitizePhoneRecipient(_ raw: String) -> String? {
        let ptr: UnsafeMutablePointer<CChar>? = raw.withCString { rPtr in
            telrio_sanitize_phone_recipient(rPtr)
        }
        guard let ptr else { return nil }
        defer { telrio_string_free(ptr) }
        return String(cString: ptr)
    }

    func connectServer(host: String, port: UInt16, tls: Bool, token: String, clientName: String) {
        guard let handle = rawHandle else { return }
        host.withCString { hPtr in
            token.withCString { tPtr in
                clientName.withCString { nPtr in
                    telrio_client_connect_server(handle, hPtr, port, tls, tPtr, nPtr)
                }
            }
        }
        pumpFromCore()
        syncAudioAndPushLifecycle()
        syncPushTokensToHub()
    }

    func disconnectServer() {
        guard let handle = rawHandle else { return }
        telrio_client_disconnect(handle)
        pumpFromCore()
        syncAudioAndPushLifecycle()
    }

    nonisolated func setAppForeground(_ foreground: Bool) {
        guard let handle = rawHandle else { return }
        telrio_client_set_foreground(handle, foreground)
    }

    func notifyAppResumed() {
        guard let handle = rawHandle else { return }
        telrio_client_notify_resumed(handle)
        pumpFromCore()
    }

    func updatePushTokens(voipToken: String? = nil, alertToken: String? = nil) {
        if let v = voipToken, !v.isEmpty { cachedVoipToken = v }
        if let a = alertToken, !a.isEmpty { cachedAlertToken = a }
        syncPushTokensToHub()
    }

    private static func detectApnsSandbox() -> Bool {
        if let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
           let raw = try? Data(contentsOf: url),
           let latin = String(data: raw, encoding: .isoLatin1),
           let keyRange = latin.range(of: "<key>aps-environment</key>") {
            let tail = latin[keyRange.upperBound...]
            if let openStr = tail.range(of: "<string>"),
               let closeStr = tail.range(of: "</string>"),
               openStr.upperBound < closeStr.lowerBound {
                let env = tail[openStr.upperBound..<closeStr.lowerBound]
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                return env == "development"
            }
        }
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    private func configureWirelessDataWakeup() {
        cellularData.cellularDataRestrictionDidUpdateNotifier = { [weak self] state in
            guard state != .restricted else { return }
            Task { @MainActor [weak self] in
                self?.notifyAppResumed()
            }
        }
        probeWirelessPermissionIfRestricted()
    }

    /// On Mainland China (`CH/A`) iPhones, raw POSIX/Rust `connect()` is silently blocked by NECP
    /// on fresh installs without surfacing the system "Allow wireless data" dialog; a single `URLSession`
    /// connection attempt to the configured Hub triggers `CFNetwork`'s system authorization prompt.
    private func probeWirelessPermissionIfRestricted() {
        guard !didProbeWirelessPermission,
              cellularData.restrictedState != .notRestricted,
              let p = prefs, p.auto_connect, !p.hub_host.isEmpty, p.hub_port > 0 else { return }
        let hostFmt = p.hub_host.contains(":") ? "[\(p.hub_host)]" : p.hub_host
        guard let url = URL(string: "\(p.hub_tls ? "https" : "http")://\(hostFmt):\(p.hub_port)/") else { return }
        didProbeWirelessPermission = true
        var req = URLRequest(url: url, timeoutInterval: 3)
        req.httpMethod = "HEAD"
        URLSession.shared.dataTask(with: req) { _, _, _ in }.resume()
    }

    /// The hub's push relay wants proof that this is the app and holds its push tokens: Apple's
    /// attestation of a key made for the purpose, with `clientDataHash` (the core's digest of
    /// this app's own tokens, Base64) sealed in. The core keeps it, and asks for another when
    /// the tokens change or a day has passed.
    private func attestPushTokens(_ clientDataHash: String) {
        let service = DCAppAttestService.shared
        guard !attestInFlight, service.isSupported,
              let hash = Data(base64Encoded: clientDataHash) else { return }
        attestInFlight = true
        Task { [weak self] in
            defer { self?.attestInFlight = false }
            let keyId: String
            if let kept = self?.unattestedKeyId {
                keyId = kept
            } else if let made = try? await service.generateKey() {
                keyId = made
            } else {
                return
            }
            do {
                let attestation = try await service.attestKey(keyId, clientDataHash: hash).base64EncodedString()
                self?.unattestedKeyId = nil
                guard let handle = self?.rawHandle else { return }
                clientDataHash.withCString { hashPtr in
                    attestation.withCString { attestationPtr in
                        telrio_client_submit_push_attest(handle, hashPtr, attestationPtr)
                    }
                }
            } catch {
                // Apple was not reached: the key is good for the next try. Anything else, and
                // the key is of no use.
                let unreachable = (error as? DCError)?.code == .serverUnavailable
                self?.unattestedKeyId = unreachable ? keyId : nil
            }
        }
    }

    private func syncPushTokensToHub() {
        guard let handle = rawHandle else { return }
        guard isSessionActiveForPush,
              cachedVoipToken != nil || cachedAlertToken != nil,
              let bundleId = Bundle.main.bundleIdentifier else { return }
        let isSandbox = Self.detectApnsSandbox()
        let vStr = cachedVoipToken ?? ""
        let aStr = cachedAlertToken ?? ""
        bundleId.withCString { bPtr in
            vStr.withCString { vPtr in
                aStr.withCString { aPtr in
                    telrio_client_register_ios_push(
                        handle,
                        bPtr,
                        vStr.isEmpty ? nil : vPtr,
                        aStr.isEmpty ? nil : aPtr,
                        isSandbox
                    )
                }
            }
        }
    }

    func selectDefaultLine(lineIccid: String) {
        guard let handle = rawHandle else { return }
        let devId = resolveLine(lineIccid: lineIccid)?.device_id ?? ""
        devId.withCString { dPtr in
            lineIccid.withCString { lPtr in
                telrio_client_select_line(handle, dPtr, lPtr)
            }
        }
        pumpFromCore()
    }

    func setEnableP2pMedia(_ enabled: Bool) {
        guard let handle = rawHandle else { return }
        telrio_client_set_p2p_media(handle, enabled)
        pumpFromCore()
    }

    func setCollapseOtpBody(_ collapse: Bool) {
        guard let handle = rawHandle else { return }
        telrio_client_set_collapse_otp(handle, collapse)
        pumpFromCore()
    }

    func dial(number: String, lineIccid: String? = nil) {
        guard let handle = rawHandle else { return }
        guard isConnected else {
            toastMessage = T.failed(T.fail_dial, T.err_not_connected)
            return
        }
        guard let resolved = resolveLine(lineIccid: lineIccid) else {
            toastMessage = T.failed(T.fail_dial, T.err_no_ready_line)
            return
        }
        let target = resolved.device_id
        let slotSel = resolved.slot_selector
        speakerphoneEnabled = false
        isCallOverlayMinimized = false
        target.withCString { dPtr in
            slotSel.withCString { sPtr in
                number.withCString { nPtr in
                    _ = telrio_client_dial(handle, dPtr, sPtr, nPtr)
                }
            }
        }
        pumpFromCore()
    }

    func answer(deviceId: String, callId: String, fromSystemUi: Bool = false) {
        guard let handle = rawHandle else { return }
        SystemCallCoordinator.shared.notifyLocalAnswered(
            deviceId: deviceId,
            callId: callId,
            fromSystemUi: fromSystemUi
        )
        deviceId.withCString { dPtr in
            callId.withCString { cPtr in
                _ = telrio_client_answer(handle, dPtr, cPtr)
            }
        }
        pumpFromCore()
    }

    func takeoverCall(deviceId: String, callId: String) {
        guard let handle = rawHandle else { return }
        deviceId.withCString { dPtr in
            callId.withCString { cPtr in
                _ = telrio_client_takeover_call(handle, dPtr, cPtr)
            }
        }
        pumpFromCore()
    }

    func hangup(deviceId: String, callId: String) {
        guard let handle = rawHandle else { return }
        SystemCallCoordinator.shared.notifyLocalHangup(deviceId: deviceId, callId: callId)
        deviceId.withCString { dPtr in
            callId.withCString { cPtr in
                _ = telrio_client_hangup(handle, dPtr, cPtr)
            }
        }
        pumpFromCore()
    }

    func focusCall(deviceId: String, callId: String) {
        guard let handle = rawHandle else { return }
        deviceId.withCString { dPtr in
            callId.withCString { cPtr in
                telrio_client_focus_call(handle, dPtr, cPtr)
            }
        }
        pumpFromCore()
    }

    func endAndAnswer(
        endDeviceId: String,
        endCallId: String,
        answerDeviceId: String,
        answerCallId: String
    ) {
        hangup(deviceId: endDeviceId, callId: endCallId)
        answer(deviceId: answerDeviceId, callId: answerCallId)
    }

    func sendDtmf(_ digit: Character) {
        guard let handle = rawHandle, let call = activeCall,
              let ascii = digit.asciiValue else { return }
        call.device_id.withCString { dPtr in
            call.call_id.withCString { cPtr in
                _ = telrio_client_send_dtmf(handle, dPtr, cPtr, ascii)
            }
        }
    }

    func setMuted(_ muted: Bool) {
        guard let handle = rawHandle else { return }
        telrio_client_set_muted(handle, muted)
    }

    func toggleSpeakerphone() {
        speakerphoneEnabled.toggle()
        VoiceAudioEngine.shared.syncMode(
            effectiveAudioModeCode(),
            speakerphone: speakerphoneEnabled,
            ffiHandle: rawHandle
        )
    }

    @discardableResult
    func sendSms(
        to: String,
        text: String,
        lineIccid: String? = nil
    ) -> SmsThreadKeyModel? {
        guard let handle = rawHandle else { return nil }
        guard let cleanTo = Self.sanitizePhoneRecipient(to) else {
            toastMessage = T.failed(T.fail_send_sms, T.err_invalid_number)
            return nil
        }
        guard let resolved = resolveLine(lineIccid: lineIccid) else {
            toastMessage = T.failed(T.fail_send_sms, T.err_no_ready_line)
            return nil
        }
        let devId = resolved.device_id
        let slotSel = resolved.slot_selector

        let reqId: UInt64 = devId.withCString { dPtr in
            slotSel.withCString { sPtr in
                cleanTo.withCString { toPtr in
                    text.withCString { txtPtr in
                        telrio_client_send_sms(handle, dPtr, sPtr, toPtr, txtPtr)
                    }
                }
            }
        }
        pumpFromCore()
        guard isConnected && reqId > 0 else { return nil }
        return resolved.threadKey(peer: cleanTo)
    }

    func pendingSms(for key: SmsThreadKeyModel) -> [PendingOutboundSmsModel] {
        pendingOutboundSms.filter {
            ($0.line_iccid.isEmpty || key.line_iccid.isEmpty || $0.line_iccid == key.line_iccid)
                && $0.peer_number == key.peer_number
        }
    }

    @discardableResult
    func deleteSms(seqs: [UInt64]) -> Bool {
        guard let handle = rawHandle, !seqs.isEmpty else { return false }
        let online = isConnected
        let reqId: UInt64 = seqs.withUnsafeBufferPointer { buf in
            telrio_client_delete_sms(handle, buf.baseAddress, buf.count)
        }
        pumpFromCore()
        return online && reqId > 0
    }

    @discardableResult
    func deleteThread(key: SmsThreadKeyModel) -> Bool {
        deleteThreads([key])
    }

    @discardableResult
    func deleteThreads(_ keys: [SmsThreadKeyModel]) -> Bool {
        guard let handle = rawHandle, !keys.isEmpty else { return false }
        let online = isConnected
        var reqId: UInt64 = 0
        if let jsonData = try? JSONEncoder().encode(keys),
           let jsonStr = String(data: jsonData, encoding: .utf8) {
            reqId = jsonStr.withCString { ptr in
                telrio_client_delete_sms_threads_json(handle, ptr)
            }
        }
        pumpFromCore()
        return online && reqId > 0
    }

    @discardableResult
    func deleteCalls(seqs: [UInt64]) -> Bool {
        guard let handle = rawHandle, !seqs.isEmpty else { return false }
        let online = isConnected
        let reqId: UInt64 = seqs.withUnsafeBufferPointer { buf in
            telrio_client_delete_calls(handle, buf.baseAddress, buf.count)
        }
        pumpFromCore()
        return online && reqId > 0
    }

    /// Tell the core which conversation is on screen (`nil`: none): it is read there while
    /// the app is in the foreground, and no other is.
    private func viewThread(_ key: SmsThreadKeyModel?) {
        guard let handle = rawHandle else { return }
        (key?.line_iccid ?? "").withCString { linePtr in
            (key?.peer_number ?? "").withCString { peerPtr in
                telrio_client_view_thread(handle, linePtr, peerPtr)
            }
        }
        pumpFromCore()
    }

    private func esim(_ op: UInt8, _ deviceId: String, _ a: String = "", _ b: String = "") {
        guard let handle = rawHandle else { return }
        deviceId.withCString { dPtr in
            a.withCString { aPtr in
                b.withCString { bPtr in
                    telrio_client_esim(handle, op, dPtr, aPtr, bPtr)
                }
            }
        }
        pumpFromCore()
    }

    func switchEsim(deviceId: String, iccid: String) { esim(0, deviceId, iccid) }
    func startAddEsim(deviceId: String) { esim(1, deviceId) }
    func cancelAddEsim(deviceId: String) { esim(2, deviceId) }
    func previewEsimManual(deviceId: String, smdp: String, matchingCode: String) {
        esim(3, deviceId, smdp, matchingCode)
    }
    func installEsim(deviceId: String, confirmationCode: String) { esim(4, deviceId, confirmationCode) }
    func renameEsim(deviceId: String, iccid: String, nickname: String) { esim(5, deviceId, iccid, nickname) }
    func deleteEsim(deviceId: String, iccid: String) { esim(6, deviceId, iccid) }

    nonisolated static func splitEsimLpa(_ raw: String) -> (smdp: String, code: String)? {
        guard raw.contains("$"),
              let ptr = raw.withCString({ telrio_split_esim_lpa($0) }) else {
            return nil
        }
        defer { telrio_string_free(ptr) }
        let combined = String(cString: ptr)
        guard let nl = combined.firstIndex(of: "\n") else { return nil }
        return (String(combined[..<nl]), String(combined[combined.index(after: nl)...]))
    }

    @discardableResult
    func scanEsimQrPayload(deviceId: String, payload: String) -> Bool {
        guard let handle = rawHandle else { return false }
        let matched = deviceId.withCString { dPtr in
            payload.withCString { pPtr in
                telrio_client_scan_esim_qr_text(handle, dPtr, pPtr)
            }
        }
        if matched {
            pumpFromCore()
        }
        return matched
    }

    nonisolated func previewEsimImageData(deviceId: String, data: Data?) async {
        guard let handle = rawHandle, !Task.isCancelled else { return }
        let joined: String = {
            guard let data else { return "" }
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            let handler = VNImageRequestHandler(data: data, options: [:])
            guard (try? handler.perform([request])) != nil,
                  let results = request.results else {
                return ""
            }
            return results
                .compactMap { $0.payloadStringValue?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: "\n")
        }()
        guard !Task.isCancelled else { return }
        deviceId.withCString { dPtr in
            joined.withCString { pPtr in
                "".withCString { emptyPtr in
                    telrio_client_esim(handle, 7, dPtr, pPtr, emptyPtr)
                }
            }
        }
    }

    func setLineMode(deviceId: String, iccid: String, modeCode: UInt8) {
        guard let handle = rawHandle else { return }
        deviceId.withCString { dPtr in
            iccid.withCString { iPtr in
                _ = telrio_client_set_line_mode(handle, dPtr, iPtr, modeCode)
            }
        }
        pumpFromCore()
    }

    func setFlightMode(deviceId: String, flightMode: Bool) {
        guard let handle = rawHandle else { return }
        deviceId.withCString { dPtr in
            _ = telrio_client_set_flight_mode(handle, dPtr, flightMode)
        }
        pumpFromCore()
    }

    func renameDevice(deviceId: String, name: String) {
        guard let handle = rawHandle else { return }
        deviceId.withCString { dPtr in
            name.withCString { nPtr in
                _ = telrio_client_rename_device(handle, dPtr, nPtr)
            }
        }
        pumpFromCore()
    }

    // Hub and node upgrade states stream back via `HubStatus` / `DeviceStatus` snapshots;
    // the iOS app itself is updated through the App Store.

    func checkHubUpdates() {
        guard let handle = rawHandle else { return }
        telrio_client_check_hub_updates(handle)
    }

    func upgradeHub() {
        guard let handle = rawHandle else { return }
        telrio_client_upgrade_hub(handle)
    }

    func upgradeNode(deviceId: String) {
        guard let handle = rawHandle else { return }
        deviceId.withCString { telrio_client_upgrade_node(handle, $0) }
    }
}
