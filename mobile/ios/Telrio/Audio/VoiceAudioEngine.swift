import AVFoundation
import AudioToolbox
import UIKit
import TelrioFFI

/// Thin iOS CoreAudio `AudioUnit` binding driven directly by `telrio_client_audio_mode()` (`0` =
/// Idle, `1` = Ringing output-only pulling `telrio_audio_render`, `2` = full-duplex VoiceCall
/// `kAudioUnitSubType_VoiceProcessingIO`). Zero platform-duplicate audio state machines or files.
final class VoiceAudioEngine {
    static let shared = VoiceAudioEngine()

    private let sampleRate: Double = 16_000.0
    fileprivate static let maxScratchFrames: Int = 4096
    fileprivate let inputScratch = UnsafeMutablePointer<Int16>.allocate(capacity: 4096)
    fileprivate var audioUnit: AudioComponentInstance?
    fileprivate var realtimeAudio: OpaquePointer?
    private var vibrateTimer: Timer?
    private var runningMode: UInt8 = 0
    private var desiredMode: UInt8 = 0
    private var wantedSpeakerphone = false
    private var isRequestingPermission = false
    private var systemManagedAudioSession = false
    nonisolated(unsafe) fileprivate var ffiHandle: OpaquePointer?

    private init() {
        inputScratch.initialize(repeating: 0, count: Self.maxScratchFrames)
    }

    deinit {
        inputScratch.deinitialize(count: Self.maxScratchFrames)
        inputScratch.deallocate()
    }

    /// Pre-configure `AVAudioSession` category/mode before fulfilling `JoinConversationAction`
    /// per Apple's `LiveCommunicationKit` audio contract (without calling `setActive(true)`,
    /// which `callservicesd` performs right before `didActivate`).
    func prepareAudioSessionForSystemCall() {
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(.playAndRecord, mode: .voiceChat, options: [.allowBluetoothHFP])
        try? session.setPreferredSampleRate(sampleRate)
        try? session.setPreferredIOBufferDuration(0.020)
    }

    @MainActor
    func handleSystemAudioSessionActivated() {
        systemManagedAudioSession = true
        if desiredMode == 2 {
            // Restart VoiceProcessingIO on the newly activated system call session if needed.
            if runningMode != 0 {
                stopVoiceUnit()
            }
            startUnit(mode: 2, speakerphone: wantedSpeakerphone)
        }
    }

    @MainActor
    func handleSystemAudioSessionDeactivated() {
        systemManagedAudioSession = false
        if desiredMode == 0 && runningMode != 0 {
            stopVoiceUnit()
        }
    }

    /// `modeCode`: `telrio_client_audio_mode` (`0` = Idle, `1` = Ringing output-only, `2` = VoiceCall).
    @MainActor
    func syncMode(_ modeCode: UInt8, speakerphone: Bool, ffiHandle: OpaquePointer?) {
        self.ffiHandle = ffiHandle
        self.desiredMode = modeCode
        self.wantedSpeakerphone = speakerphone

        switch modeCode {
        case 1:
            UIDevice.current.isProximityMonitoringEnabled = false
            if runningMode != 1 {
                stopVoiceUnit()
                startUnit(mode: 1, speakerphone: true)
            }
            startVibrateLoopIfNeeded()

        case 2:
            stopVibrateLoop()
            UIDevice.current.isProximityMonitoringEnabled = !speakerphone
            if runningMode == 2 {
                applyAudioRoute(speakerphone: speakerphone)
                return
            }
            stopVoiceUnit()
            // When `LiveCommunicationKit` owns the call, `callservicesd` is still tearing down its ringtone session until `didActivate audioSession` fires; wait for
            // `handleSystemAudioSessionActivated()` instead of racing `session.setActive(true)`.
            let awaitingSystemActivation = !systemManagedAudioSession
                && TelrioStore.shared.liveCalls.contains {
                    $0.isLocalStage
                        && SystemCallCoordinator.shared.hasActiveSystemSession(
                            deviceId: $0.device_id,
                            callId: $0.call_id
                        )
                }
            switch AVAudioApplication.shared.recordPermission {
            case .granted:
                if awaitingSystemActivation {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
                        guard let self, self.desiredMode == 2, self.runningMode != 2 else { return }
                        self.startUnit(mode: 2, speakerphone: self.wantedSpeakerphone)
                    }
                } else {
                    startUnit(mode: 2, speakerphone: speakerphone)
                }
            case .undetermined:
                guard !isRequestingPermission else { return }
                isRequestingPermission = true
                Task { @MainActor in
                    let granted = await AVAudioApplication.requestRecordPermission()
                    self.isRequestingPermission = false
                    guard self.desiredMode == 2 else { return }
                    if granted {
                        if self.runningMode != 2 {
                            self.startUnit(mode: 2, speakerphone: self.wantedSpeakerphone)
                        }
                    } else {
                        TelrioStore.shared.toastMessage = T.mic_denied
                    }
                }
            case .denied:
                TelrioStore.shared.toastMessage = T.mic_open_settings
            @unknown default:
                startUnit(mode: 2, speakerphone: speakerphone)
            }

        default:
            stopVibrateLoop()
            if runningMode != 0 {
                stopVoiceUnit()
            }
            UIDevice.current.isProximityMonitoringEnabled = false
        }
    }

    private func startVibrateLoopIfNeeded() {
        guard vibrateTimer == nil else { return }
        AudioServicesPlaySystemSound(kSystemSoundID_Vibrate)
        vibrateTimer = Timer.scheduledTimer(withTimeInterval: 2.4, repeats: true) { [weak self] t in
            guard let self, self.desiredMode == 1 else {
                t.invalidate()
                return
            }
            AudioServicesPlaySystemSound(kSystemSoundID_Vibrate)
        }
    }

    private func stopVibrateLoop() {
        vibrateTimer?.invalidate()
        vibrateTimer = nil
    }

    private func applyAudioRoute(speakerphone: Bool) {
        let session = AVAudioSession.sharedInstance()
        try? session.overrideOutputAudioPort(speakerphone ? .speaker : .none)
    }

    private func startUnit(mode: UInt8, speakerphone: Bool) {
        let fullDuplex = (mode == 2)
        let session = AVAudioSession.sharedInstance()
        var activatedHere = false
        do {
            if fullDuplex {
                try session.setCategory(.playAndRecord, mode: .voiceChat, options: [.allowBluetoothHFP])
            } else {
                // `.soloAmbient` honors the physical iPhone Silent/Mute switch during foreground ringing.
                try session.setCategory(.soloAmbient, mode: .default, options: [])
            }
            try session.setPreferredSampleRate(sampleRate)
            try session.setPreferredIOBufferDuration(0.020) // 20 ms
            if !systemManagedAudioSession {
                try session.setActive(true)
                activatedHere = true
            }
            if fullDuplex {
                try session.overrideOutputAudioPort(speakerphone ? .speaker : .none)
            }
        } catch {
            if activatedHere {
                try? session.setActive(false, options: .notifyOthersOnDeactivation)
            }
            return
        }

        var audioUnit: AudioComponentInstance?
        var bridge: OpaquePointer?
        var initialized = false
        var resourcesTransferred = false
        defer {
            if !resourcesTransferred {
                if initialized, let audioUnit {
                    AudioUnitUninitialize(audioUnit)
                }
                if let audioUnit {
                    AudioComponentInstanceDispose(audioUnit)
                }
                if let bridge {
                    telrio_audio_destroy(bridge)
                }
                if activatedHere {
                    try? session.setActive(false, options: .notifyOthersOnDeactivation)
                }
            }
        }

        var desc = AudioComponentDescription(
            componentType: kAudioUnitType_Output,
            componentSubType: fullDuplex ? kAudioUnitSubType_VoiceProcessingIO : kAudioUnitSubType_RemoteIO,
            componentManufacturer: kAudioUnitManufacturer_Apple,
            componentFlags: 0,
            componentFlagsMask: 0
        )
        guard let comp = AudioComponentFindNext(nil, &desc) else { return }
        guard AudioComponentInstanceNew(comp, &audioUnit) == noErr, let audioUnit else { return }

        var one: UInt32 = 1
        if fullDuplex {
            guard AudioUnitSetProperty(
                audioUnit,
                kAudioOutputUnitProperty_EnableIO,
                kAudioUnitScope_Input,
                1,
                &one,
                UInt32(MemoryLayout<UInt32>.size)
            ) == noErr else { return }
        }
        guard AudioUnitSetProperty(
            audioUnit,
            kAudioOutputUnitProperty_EnableIO,
            kAudioUnitScope_Output,
            0,
            &one,
            UInt32(MemoryLayout<UInt32>.size)
        ) == noErr else { return }

        var asbd = AudioStreamBasicDescription(
            mSampleRate: sampleRate,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
            mBytesPerPacket: 2,
            mFramesPerPacket: 1,
            mBytesPerFrame: 2,
            mChannelsPerFrame: 1,
            mBitsPerChannel: 16,
            mReserved: 0
        )

        if fullDuplex {
            guard AudioUnitSetProperty(
                audioUnit,
                kAudioUnitProperty_StreamFormat,
                kAudioUnitScope_Output,
                1,
                &asbd,
                UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
            ) == noErr else { return }
        }
        guard AudioUnitSetProperty(
            audioUnit,
            kAudioUnitProperty_StreamFormat,
            kAudioUnitScope_Input,
            0,
            &asbd,
            UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        ) == noErr else { return }

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        if fullDuplex {
            var inputCb = AURenderCallbackStruct(
                inputProc: voiceInputCallback,
                inputProcRefCon: selfPtr
            )
            guard AudioUnitSetProperty(
                audioUnit,
                kAudioOutputUnitProperty_SetInputCallback,
                kAudioUnitScope_Global,
                1,
                &inputCb,
                UInt32(MemoryLayout<AURenderCallbackStruct>.size)
            ) == noErr else { return }
        }

        var renderCb = AURenderCallbackStruct(
            inputProc: voiceRenderCallback,
            inputProcRefCon: selfPtr
        )
        guard AudioUnitSetProperty(
            audioUnit,
            kAudioUnitProperty_SetRenderCallback,
            kAudioUnitScope_Input,
            0,
            &renderCb,
            UInt32(MemoryLayout<AURenderCallbackStruct>.size)
        ) == noErr else { return }

        guard let handle = ffiHandle, let newBridge = telrio_audio_create(handle) else { return }
        bridge = newBridge
        guard AudioUnitInitialize(audioUnit) == noErr else { return }
        initialized = true

        self.realtimeAudio = bridge
        self.audioUnit = audioUnit
        resourcesTransferred = true
        if AudioOutputUnitStart(audioUnit) == noErr {
            self.runningMode = mode
        } else {
            stopVoiceUnit()
        }
    }

    private func stopVoiceUnit() {
        if let unit = audioUnit {
            AudioOutputUnitStop(unit)
            AudioUnitUninitialize(unit)
            AudioComponentInstanceDispose(unit)
            audioUnit = nil
        }
        if let bridge = realtimeAudio {
            telrio_audio_destroy(bridge)
            realtimeAudio = nil
        }
        runningMode = 0
        if !systemManagedAudioSession {
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }
}

private func voiceInputCallback(
    inRefCon: UnsafeMutableRawPointer,
    ioActionFlags: UnsafeMutablePointer<AudioUnitRenderActionFlags>,
    inTimeStamp: UnsafePointer<AudioTimeStamp>,
    inBusNumber: UInt32,
    inNumberFrames: UInt32,
    ioData: UnsafeMutablePointer<AudioBufferList>?
) -> OSStatus {
    let engine = Unmanaged<VoiceAudioEngine>.fromOpaque(inRefCon).takeUnretainedValue()
    guard let unit = engine.audioUnit, let bridge = engine.realtimeAudio else { return noErr }
    let frames = Int(inNumberFrames)
    guard frames > 0 && frames <= VoiceAudioEngine.maxScratchFrames else { return noErr }

    var abl = AudioBufferList(
        mNumberBuffers: 1,
        mBuffers: AudioBuffer(
            mNumberChannels: 1,
            mDataByteSize: UInt32(frames * 2),
            mData: UnsafeMutableRawPointer(engine.inputScratch)
        )
    )
    let status = AudioUnitRender(unit, ioActionFlags, inTimeStamp, inBusNumber, inNumberFrames, &abl)
    if status == noErr {
        telrio_audio_capture(bridge, engine.inputScratch, frames)
    }
    return noErr
}

private func voiceRenderCallback(
    inRefCon: UnsafeMutableRawPointer,
    ioActionFlags: UnsafeMutablePointer<AudioUnitRenderActionFlags>,
    inTimeStamp: UnsafePointer<AudioTimeStamp>,
    inBusNumber: UInt32,
    inNumberFrames: UInt32,
    ioData: UnsafeMutablePointer<AudioBufferList>?
) -> OSStatus {
    guard let ioData else { return noErr }
    let engine = Unmanaged<VoiceAudioEngine>.fromOpaque(inRefCon).takeUnretainedValue()
    let abl = UnsafeMutableAudioBufferListPointer(ioData)
    guard let first = abl.first, let dataPtr = first.mData else { return noErr }

    let samplePtr = dataPtr.assumingMemoryBound(to: Int16.self)
    let frames = min(Int(inNumberFrames), Int(first.mDataByteSize) / 2)
    telrio_audio_render(engine.realtimeAudio, samplePtr, frames)
    return noErr
}
