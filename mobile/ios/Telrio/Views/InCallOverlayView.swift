import Combine
import SwiftUI
import UIKit

struct InCallOverlayView: View {
    @ObservedObject private var store = TelrioStore.shared
    /// The last call that was on the stage. The cover goes on showing it as it was while it
    /// slides away: the call may have ended, or may have been answered on another device.
    @State private var retainedCall: ActiveCallModel?
    @State private var showDtmfPad = false
    @State private var nowUnixSec: UInt64 = UInt64(Date().timeIntervalSince1970)

    private let timer = Timer.publish(every: 1.0, on: .main, in: .common).autoconnect()
    private let dtmfKeys: [[Character]] = [
        ["1", "2", "3"],
        ["4", "5", "6"],
        ["7", "8", "9"],
        ["*", "0", "#"],
    ]

    private var liveCall: ActiveCallModel? {
        store.callStage.localStageCall
    }

    private var secondaryLocalCalls: [ActiveCallModel] {
        store.callStage.secondaryLocalCalls
    }

    private var ownNumbers: Set<String> {
        Set(store.devices.flatMap(\.lines).map(\.number).filter { !$0.isEmpty })
    }

    private func statusTitle(for call: ActiveCallModel) -> String {
        switch call.phase {
        case "ringing":
            return (call.direction == "outbound" ? T.call_ringing : T.call_incoming) + call.voicelessNote
        case "dialing":
            return T.call_dialing + call.voicelessNote
        case "active":
            let dur = nowUnixSec > call.started_unix_sec ? (nowUnixSec - call.started_unix_sec) : 0
            let base = String(format: "%02d:%02d", dur / 60, dur % 60)
            let hd = call.sample_rate.contains("16000") ? " · HD" : ""
            return "\(base)\(hd)\(call.pathNote)"
        default:
            return T.call_ended
        }
    }

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(red: 0.07, green: 0.10, blue: 0.16), Color(red: 0.04, green: 0.05, blue: 0.09)],
                startPoint: .top,
                endPoint: .bottom
            )
            .ignoresSafeArea()

            if let call = liveCall ?? retainedCall {
                VStack(spacing: 16) {
                    // Top bar: minimize button (collapse overlay to browse app/SMS) + active SIM badge
                    HStack {
                        Button {
                            store.isCallOverlayMinimized = true
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "chevron.down")
                                    .font(.system(size: 13, weight: .bold))
                                Text(T.minimize)
                                    .font(.subheadline.weight(.medium))
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(Color.white.opacity(0.14), in: Capsule())
                            .foregroundStyle(.white)
                        }

                        Spacer()

                        Text(call.line_label)
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Color.white.opacity(0.14), in: Capsule())
                            .foregroundStyle(.white)
                    }
                    .padding(.top, 8)

                    // Concurrent incoming / held call cards (Call Waiting & Cross-SIM self-calls!)
                    ForEach(secondaryLocalCalls) { sec in
                        secondaryCallBanner(sec, primary: call)
                    }

                    Spacer(minLength: 8)

                    VStack(spacing: 10) {
                        Text(call.peer_number)
                            .font(.system(size: 34, weight: .semibold, design: .rounded))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                            .minimumScaleFactor(0.6)

                        Text(statusTitle(for: call))
                            .font(.headline)
                            .monospacedDigit()
                            .contentTransition(.numericText())
                            .foregroundStyle(.green)
                    }

                    Spacer()

                    if showDtmfPad {
                        VStack(spacing: 12) {
                            ForEach(0..<dtmfKeys.count, id: \.self) { r in
                                HStack(spacing: 20) {
                                    ForEach(dtmfKeys[r], id: \.self) { ch in
                                        Button {
                                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                            store.sendDtmf(ch)
                                        } label: {
                                            Text(String(ch))
                                                .font(.title2.weight(.medium))
                                                .foregroundStyle(.white)
                                                .frame(width: 64, height: 64)
                                                .background(Color.white.opacity(0.15), in: Circle())
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        HStack(spacing: 34) {
                            callToggleButton(
                                icon: call.muted ? "mic.slash.fill" : "mic.fill",
                                title: T.mute,
                                active: call.muted
                            ) {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                store.setMuted(!call.muted)
                            }

                            callToggleButton(
                                icon: "circle.grid.3x3.fill",
                                title: T.keypad,
                                active: showDtmfPad
                            ) {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                showDtmfPad.toggle()
                            }

                            callToggleButton(
                                icon: store.speakerphoneEnabled ? "speaker.wave.3.fill" : "speaker.wave.1.fill",
                                title: store.speakerphoneEnabled ? T.speaker : T.earpiece,
                                active: store.speakerphoneEnabled
                            ) {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                store.toggleSpeakerphone()
                            }
                        }
                    }

                    if showDtmfPad {
                        Button(T.hide_keypad) {
                            showDtmfPad = false
                        }
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.8))
                    }

                    HStack(spacing: 56) {
                        if call.direction == "inbound" && call.phase == "ringing" {
                            Button {
                                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                                store.answer(deviceId: call.device_id, callId: call.call_id)
                            } label: {
                                Image(systemName: "phone.fill")
                                    .font(.system(size: 28, weight: .bold))
                                    .foregroundStyle(.white)
                                    .frame(width: 74, height: 74)
                                    .background(Color.green, in: Circle())
                            }
                        }

                        Button {
                            UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                            store.hangup(deviceId: call.device_id, callId: call.call_id)
                        } label: {
                            Image(systemName: "phone.down.fill")
                                .font(.system(size: 28, weight: .bold))
                                .foregroundStyle(.white)
                                .frame(width: 74, height: 74)
                                .background(Color.red, in: Circle())
                        }
                    }
                    .padding(.bottom, 36)
                }
                .padding(.horizontal, 22)
            }
        }
        .onChange(of: liveCall, initial: true) { _, next in
            if let next {
                retainedCall = next
            }
        }
        .onReceive(timer) { date in
            nowUnixSec = UInt64(date.timeIntervalSince1970)
        }
    }

    @ViewBuilder
    private func secondaryCallBanner(_ sec: ActiveCallModel, primary call: ActiveCallModel) -> some View {
        let isIncomingRinging = sec.direction == "inbound" && sec.phase == "ringing"
        let isCrossSelf = ownNumbers.contains(sec.peer_number)
            || ownNumbers.contains(call.peer_number)
            || (!call.line_number.isEmpty && call.line_number == sec.peer_number)
            || (!sec.line_number.isEmpty && sec.line_number == call.peer_number)

        if isIncomingRinging {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Label(T.incoming_on.fill(["line": sec.line_label]), systemImage: "phone.arrow.down.left.fill")
                        .font(.caption.weight(.bold))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(Color.green, in: Capsule())
                        .foregroundStyle(.white)
                    Spacer()
                    Text(isCrossSelf ? T.call_between_own_lines : T.call_waiting)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.8))
                }

                Text(sec.peer_number)
                    .font(.title3.weight(.bold))
                    .foregroundStyle(.white)

                HStack(spacing: 10) {
                    Button {
                        store.hangup(deviceId: sec.device_id, callId: sec.call_id)
                    } label: {
                        Text(T.decline)
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(Color.red, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .foregroundStyle(.white)
                    }

                    if !isCrossSelf {
                        Button {
                            store.endAndAnswer(
                                endDeviceId: call.device_id,
                                endCallId: call.call_id,
                                answerDeviceId: sec.device_id,
                                answerCallId: sec.call_id
                            )
                        } label: {
                            Text(T.end_and_answer)
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 9)
                                .background(Color.white.opacity(0.2), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                .foregroundStyle(.white)
                        }
                    }

                    Button {
                        store.answer(deviceId: sec.device_id, callId: sec.call_id)
                    } label: {
                        Text(isCrossSelf ? T.answer : T.hold_and_answer)
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(Color.green, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .foregroundStyle(.white)
                    }
                }
            }
            .padding(14)
            .background(Color.white.opacity(0.14), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(Color.green.opacity(0.65), lineWidth: 1.2)
            )
        } else {
            let secDur = nowUnixSec > sec.started_unix_sec ? (nowUnixSec - sec.started_unix_sec) : 0
            let secState = sec.phase == "active"
                ? T.on_hold_for.fill(["time": String(format: "%02d:%02d", secDur / 60, secDur % 60)])
                : T.on_hold
            HStack(spacing: 8) {
                Text(sec.line_label)
                    .font(.caption2.weight(.bold))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(Color.white.opacity(0.18), in: Capsule())
                    .foregroundStyle(.white)
                VStack(alignment: .leading, spacing: 2) {
                    Text(sec.peer_number)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Text(secState)
                        .font(.caption2)
                        .monospacedDigit()
                        .foregroundStyle(.orange)
                }
                Spacer()
                Button(T.switch_to) {
                    store.focusCall(deviceId: sec.device_id, callId: sec.call_id)
                }
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color.white.opacity(0.2), in: Capsule())
                .foregroundStyle(.white)

                Button(T.hang_up) {
                    store.hangup(deviceId: sec.device_id, callId: sec.call_id)
                }
                .font(.caption.weight(.semibold))
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color.red, in: Capsule())
                .foregroundStyle(.white)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(Color.white.opacity(0.11), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
    }

    private func callToggleButton(
        icon: String,
        title: String,
        active: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 24))
                    .contentTransition(.symbolEffect(.replace))
                    .foregroundStyle(active ? .black : .white)
                    .frame(width: 64, height: 64)
                    .background(active ? Color.white : Color.white.opacity(0.15), in: Circle())
                Text(title)
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.85))
            }
        }
    }
}
