//! Low-latency macOS CoreAudio `VoiceProcessingIO` (`AudioToolbox` AudioUnit) 16 kHz bidirectional
//! voice engine with hardware/DSP Acoustic Echo Cancellation (AEC), Noise Suppression, and AGC.
//!
//! Design invariants:
//! - Full-duplex calls run on a single coupled `kAudioUnitSubType_VoiceProcessingIO` AudioUnit at
//!   16 kHz signed 16-bit mono PCM so CoreAudio's voice DSP cancels loudspeaker echo before
//!   delivering microphone samples to `TelrioClient::push_mic_pcm`.
//! - If macOS TCC microphone permission is denied (or while the first-time TCC prompt is awaiting
//!   user response, or on headless/mic-less hardware where `VoiceProcessingIO` cannot bind an
//!   input device), playback degrades gracefully to output-only `kAudioUnitSubType_DefaultOutput`
//!   so incoming caller audio is never muted or blocked.
//! - Real-time CoreAudio I/O callbacks perform zero heap allocations, reusing a fixed pre-allocated
//!   scratch slice inside `VoiceUnitContext`.
//! - Outside an active call, zero AudioUnits exist (`AudioOutputUnitStop`, `AudioUnitUninitialize`,
//!   and `AudioComponentInstanceDispose`), keeping idle CPU at zero and macOS's orange microphone
//!   privacy indicator completely off.

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use telrio_core::{AudioMode, RealtimeAudio, TelrioClient};

const VOICE_HZ: u32 = 16_000;
const MAX_SCRATCH_FRAMES: usize = 4_096;

type OSStatus = i32;
type AudioComponent = *mut c_void;
type AudioComponentInstance = *mut c_void;
type AudioUnitPropertyID = u32;
type AudioUnitScope = u32;
type AudioUnitElement = u32;
type AudioUnitRenderActionFlags = u32;

const K_AUDIO_UNIT_TYPE_OUTPUT: u32 = u32::from_be_bytes(*b"auou");
const K_AUDIO_UNIT_SUBTYPE_VOICE_PROCESSING_IO: u32 = u32::from_be_bytes(*b"vpio");
const K_AUDIO_UNIT_SUBTYPE_DEFAULT_OUTPUT: u32 = u32::from_be_bytes(*b"def ");
const K_AUDIO_UNIT_MANUFACTURER_APPLE: u32 = u32::from_be_bytes(*b"appl");

const K_AUDIO_UNIT_SCOPE_GLOBAL: AudioUnitScope = 0;
const K_AUDIO_UNIT_SCOPE_INPUT: AudioUnitScope = 1;
const K_AUDIO_UNIT_SCOPE_OUTPUT: AudioUnitScope = 2;

const OUTPUT_BUS: AudioUnitElement = 0;
const INPUT_BUS: AudioUnitElement = 1;

const K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT: AudioUnitPropertyID = 8;
const K_AUDIO_UNIT_PROPERTY_MAXIMUM_FRAMES_PER_SLICE: AudioUnitPropertyID = 14;
const K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK: AudioUnitPropertyID = 23;
const K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO: AudioUnitPropertyID = 2003;
const K_AUDIO_OUTPUT_UNIT_PROPERTY_SET_INPUT_CALLBACK: AudioUnitPropertyID = 2005;
const K_AU_VOICE_IO_PROPERTY_BYPASS_VOICE_PROCESSING: AudioUnitPropertyID = 2100;
const K_AU_VOICE_IO_PROPERTY_VOICE_PROCESSING_ENABLE_AGC: AudioUnitPropertyID = 2101;

const K_AUDIO_FORMAT_LINEAR_PCM: u32 = u32::from_be_bytes(*b"lpcm");
// kLinearPCMFormatFlagIsSignedInteger (1 << 2) | kLinearPCMFormatFlagIsPacked (1 << 3)
const K_PCM_SIGNED_PACKED: u32 = (1 << 2) | (1 << 3);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveAudioBackend {
    Inactive = 0,
    VoiceProcessingIo = 1,
    OutputOnlyFallback = 2,
}

impl ActiveAudioBackend {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::VoiceProcessingIo,
            2 => Self::OutputOnlyFallback,
            _ => Self::Inactive,
        }
    }
}

#[repr(C)]
struct AudioComponentDescription {
    component_type: u32,
    component_sub_type: u32,
    component_manufacturer: u32,
    component_flags: u32,
    component_flags_mask: u32,
}

#[repr(C)]
struct AudioStreamBasicDescription {
    sample_rate: f64,
    format_id: u32,
    format_flags: u32,
    bytes_per_packet: u32,
    frames_per_packet: u32,
    bytes_per_frame: u32,
    channels_per_frame: u32,
    bits_per_channel: u32,
    reserved: u32,
}

#[repr(C)]
struct AudioBuffer {
    number_channels: u32,
    data_byte_size: u32,
    data: *mut c_void,
}

#[repr(C)]
struct AudioBufferList {
    number_buffers: u32,
    buffers: [AudioBuffer; 1],
}

type AURenderCallback = unsafe extern "C" fn(
    in_ref_con: *mut c_void,
    io_action_flags: *mut AudioUnitRenderActionFlags,
    in_time_stamp: *const c_void,
    in_bus_number: u32,
    in_number_frames: u32,
    io_data: *mut AudioBufferList,
) -> OSStatus;

#[repr(C)]
struct AURenderCallbackStruct {
    input_proc: AURenderCallback,
    input_proc_ref_con: *mut c_void,
}

#[link(name = "AudioToolbox", kind = "framework")]
extern "C" {
    fn AudioComponentFindNext(
        in_component: AudioComponent,
        in_desc: *const AudioComponentDescription,
    ) -> AudioComponent;
    fn AudioComponentInstanceNew(
        in_component: AudioComponent,
        out_instance: *mut AudioComponentInstance,
    ) -> OSStatus;
    fn AudioComponentInstanceDispose(in_instance: AudioComponentInstance) -> OSStatus;

    fn AudioUnitSetProperty(
        in_unit: AudioComponentInstance,
        in_id: AudioUnitPropertyID,
        in_scope: AudioUnitScope,
        in_element: AudioUnitElement,
        in_data: *const c_void,
        in_data_size: u32,
    ) -> OSStatus;
    fn AudioUnitInitialize(in_unit: AudioComponentInstance) -> OSStatus;
    fn AudioUnitUninitialize(in_unit: AudioComponentInstance) -> OSStatus;
    fn AudioOutputUnitStart(in_unit: AudioComponentInstance) -> OSStatus;
    fn AudioOutputUnitStop(in_unit: AudioComponentInstance) -> OSStatus;
    fn AudioUnitRender(
        in_unit: AudioComponentInstance,
        io_action_flags: *mut AudioUnitRenderActionFlags,
        in_time_stamp: *const c_void,
        in_output_bus_number: u32,
        in_number_frames: u32,
        io_data: *mut AudioBufferList,
    ) -> OSStatus;
}

#[link(name = "AVFoundation", kind = "framework")]
extern "C" {}

fn pcm16_16khz_asbd() -> AudioStreamBasicDescription {
    AudioStreamBasicDescription {
        sample_rate: VOICE_HZ as f64,
        format_id: K_AUDIO_FORMAT_LINEAR_PCM,
        format_flags: K_PCM_SIGNED_PACKED,
        bytes_per_packet: 2,
        frames_per_packet: 1,
        bytes_per_frame: 2,
        channels_per_frame: 1,
        bits_per_channel: 16,
        reserved: 0,
    }
}

/// Heap-pinned context shared exclusively with a single running CoreAudio `AudioComponentInstance`.
/// Disposed only after `AudioOutputUnitStop` + `AudioUnitUninitialize` + `AudioComponentInstanceDispose`
/// have synchronously drained all real-time audio callbacks.
struct VoiceUnitContext {
    audio: RealtimeAudio,
    unit: AudioComponentInstance,
    rendered_frames: Arc<AtomicU64>,
    captured_frames: Arc<AtomicU64>,
    input_scratch: UnsafeCell<[i16; MAX_SCRATCH_FRAMES]>,
}

// Safety: `input_scratch` is accessed exclusively inside CoreAudio's serialized Bus-1 input callback.
unsafe impl Sync for VoiceUnitContext {}

unsafe extern "C" fn voice_input_callback(
    in_ref_con: *mut c_void,
    io_action_flags: *mut AudioUnitRenderActionFlags,
    in_time_stamp: *const c_void,
    in_bus_number: u32,
    in_number_frames: u32,
    _io_data: *mut AudioBufferList,
) -> OSStatus {
    if in_ref_con.is_null() {
        return 0;
    }
    let frames = in_number_frames as usize;
    if frames == 0 || frames > MAX_SCRATCH_FRAMES {
        return 0;
    }
    let ctx = unsafe { &*(in_ref_con as *const VoiceUnitContext) };
    if ctx.unit.is_null() {
        return 0;
    }
    let scratch_ptr = ctx.input_scratch.get() as *mut i16;
    let mut abl = AudioBufferList {
        number_buffers: 1,
        buffers: [AudioBuffer {
            number_channels: 1,
            data_byte_size: (frames * 2) as u32,
            data: scratch_ptr as *mut c_void,
        }],
    };
    let status = unsafe {
        AudioUnitRender(
            ctx.unit,
            io_action_flags,
            in_time_stamp,
            in_bus_number,
            in_number_frames,
            &mut abl,
        )
    };
    if status == 0 {
        ctx.captured_frames
            .fetch_add(frames as u64, Ordering::Relaxed);
        let pcm = unsafe { slice::from_raw_parts(scratch_ptr as *const i16, frames) };
        ctx.audio.capture(pcm);
    }
    0
}

unsafe extern "C" fn voice_render_callback(
    in_ref_con: *mut c_void,
    _io_action_flags: *mut AudioUnitRenderActionFlags,
    _in_time_stamp: *const c_void,
    _in_bus_number: u32,
    in_number_frames: u32,
    io_data: *mut AudioBufferList,
) -> OSStatus {
    if io_data.is_null() {
        return 0;
    }
    let abl = unsafe { &mut *io_data };
    if abl.number_buffers == 0 {
        return 0;
    }
    let first = &mut abl.buffers[0];
    let frames = in_number_frames as usize;
    let byte_cap = first.data_byte_size as usize;
    if first.data.is_null() || frames == 0 || byte_cap < 2 {
        return 0;
    }
    let count = frames.min(byte_cap / 2);
    let out = unsafe { slice::from_raw_parts_mut(first.data as *mut i16, count) };
    if in_ref_con.is_null() {
        out.fill(0);
    } else {
        let ctx = unsafe { &*(in_ref_con as *const VoiceUnitContext) };
        ctx.rendered_frames
            .fetch_add(count as u64, Ordering::Relaxed);
        ctx.audio.render(out);
    }
    first.data_byte_size = (count * 2) as u32;
    0
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MicAuthState {
    Authorized,
    NotDetermined,
    Denied,
}

fn query_macos_microphone_auth() -> MicAuthState {
    use objc2::msg_send;
    use objc2::runtime::AnyClass;
    use objc2_foundation::NSString;

    let Some(cls) = AnyClass::get(c"AVCaptureDevice") else {
        return MicAuthState::Authorized;
    };
    let media_audio = NSString::from_str("soun");
    let status: isize = unsafe { msg_send![cls, authorizationStatusForMediaType: &*media_audio] };
    match status {
        3 => MicAuthState::Authorized,
        0 => MicAuthState::NotDetermined,
        _ => MicAuthState::Denied,
    }
}

fn request_macos_microphone_access_async(tx: Sender<AudioCmd>) {
    use block2::RcBlock;
    use objc2::msg_send;
    use objc2::runtime::{AnyClass, Bool};
    use objc2_foundation::NSString;

    let Some(cls) = AnyClass::get(c"AVCaptureDevice") else {
        let _ = tx.send(AudioCmd::MicPermissionGranted);
        return;
    };
    let media_audio = NSString::from_str("soun");
    let handler = RcBlock::new(move |granted: Bool| {
        if granted.as_bool() {
            let _ = tx.send(AudioCmd::MicPermissionGranted);
        }
    });
    unsafe {
        let _: () = msg_send![
            cls,
            requestAccessForMediaType: &*media_audio,
            completionHandler: &*handler
        ];
    }
}

struct RunningUnit {
    ctx_ptr: *mut VoiceUnitContext,
    backend: ActiveAudioBackend,
}

impl RunningUnit {
    /// Attempt to open full-duplex `kAudioUnitSubType_VoiceProcessingIO` (hardware AEC + NS + AGC).
    fn open_voice_processing_io(
        client: Arc<TelrioClient>,
        rendered_frames: Arc<AtomicU64>,
        captured_frames: Arc<AtomicU64>,
    ) -> Option<Self> {
        let desc = AudioComponentDescription {
            component_type: K_AUDIO_UNIT_TYPE_OUTPUT,
            component_sub_type: K_AUDIO_UNIT_SUBTYPE_VOICE_PROCESSING_IO,
            component_manufacturer: K_AUDIO_UNIT_MANUFACTURER_APPLE,
            component_flags: 0,
            component_flags_mask: 0,
        };
        let comp = unsafe { AudioComponentFindNext(ptr::null_mut(), &desc) };
        if comp.is_null() {
            return None;
        }
        let mut unit: AudioComponentInstance = ptr::null_mut();
        if unsafe { AudioComponentInstanceNew(comp, &mut unit) } != 0 || unit.is_null() {
            return None;
        }

        let one: u32 = 1;
        let zero: u32 = 0;
        let max_frames: u32 = MAX_SCRATCH_FRAMES as u32;
        let fmt = pcm16_16khz_asbd();

        let ok_io = unsafe {
            AudioUnitSetProperty(
                unit,
                K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO,
                K_AUDIO_UNIT_SCOPE_INPUT,
                INPUT_BUS,
                &one as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            ) == 0
                && AudioUnitSetProperty(
                    unit,
                    K_AUDIO_OUTPUT_UNIT_PROPERTY_ENABLE_IO,
                    K_AUDIO_UNIT_SCOPE_OUTPUT,
                    OUTPUT_BUS,
                    &one as *const u32 as *const c_void,
                    size_of::<u32>() as u32,
                ) == 0
        };
        if !ok_io {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
            }
            return None;
        }

        // Explicitly ensure voice processing DSP (AEC + NS) is un-bypassed and AGC is enabled.
        unsafe {
            let _ = AudioUnitSetProperty(
                unit,
                K_AU_VOICE_IO_PROPERTY_BYPASS_VOICE_PROCESSING,
                K_AUDIO_UNIT_SCOPE_GLOBAL,
                OUTPUT_BUS,
                &zero as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
            let _ = AudioUnitSetProperty(
                unit,
                K_AU_VOICE_IO_PROPERTY_VOICE_PROCESSING_ENABLE_AGC,
                K_AUDIO_UNIT_SCOPE_GLOBAL,
                OUTPUT_BUS,
                &one as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
            let _ = AudioUnitSetProperty(
                unit,
                K_AUDIO_UNIT_PROPERTY_MAXIMUM_FRAMES_PER_SLICE,
                K_AUDIO_UNIT_SCOPE_GLOBAL,
                OUTPUT_BUS,
                &max_frames as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
        }

        let ok_fmt = unsafe {
            AudioUnitSetProperty(
                unit,
                K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT,
                K_AUDIO_UNIT_SCOPE_OUTPUT,
                INPUT_BUS,
                &fmt as *const AudioStreamBasicDescription as *const c_void,
                size_of::<AudioStreamBasicDescription>() as u32,
            ) == 0
                && AudioUnitSetProperty(
                    unit,
                    K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    OUTPUT_BUS,
                    &fmt as *const AudioStreamBasicDescription as *const c_void,
                    size_of::<AudioStreamBasicDescription>() as u32,
                ) == 0
        };
        if !ok_fmt {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
            }
            return None;
        }

        let ctx_ptr = Box::into_raw(Box::new(VoiceUnitContext {
            audio: RealtimeAudio::start(client),
            unit,
            rendered_frames,
            captured_frames,
            input_scratch: UnsafeCell::new([0i16; MAX_SCRATCH_FRAMES]),
        }));

        let in_cb = AURenderCallbackStruct {
            input_proc: voice_input_callback,
            input_proc_ref_con: ctx_ptr as *mut c_void,
        };
        let out_cb = AURenderCallbackStruct {
            input_proc: voice_render_callback,
            input_proc_ref_con: ctx_ptr as *mut c_void,
        };

        let ok_cb = unsafe {
            AudioUnitSetProperty(
                unit,
                K_AUDIO_OUTPUT_UNIT_PROPERTY_SET_INPUT_CALLBACK,
                K_AUDIO_UNIT_SCOPE_GLOBAL,
                INPUT_BUS,
                &in_cb as *const AURenderCallbackStruct as *const c_void,
                size_of::<AURenderCallbackStruct>() as u32,
            ) == 0
                && AudioUnitSetProperty(
                    unit,
                    K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK,
                    K_AUDIO_UNIT_SCOPE_INPUT,
                    OUTPUT_BUS,
                    &out_cb as *const AURenderCallbackStruct as *const c_void,
                    size_of::<AURenderCallbackStruct>() as u32,
                ) == 0
        };

        if !ok_cb {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
                let _ = Box::from_raw(ctx_ptr);
            }
            return None;
        }

        if unsafe { AudioUnitInitialize(unit) } != 0 {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
                let _ = Box::from_raw(ctx_ptr);
            }
            return None;
        }

        if unsafe { AudioOutputUnitStart(unit) } != 0 {
            unsafe {
                let _ = AudioUnitUninitialize(unit);
                let _ = AudioComponentInstanceDispose(unit);
                let _ = Box::from_raw(ctx_ptr);
            }
            return None;
        }

        Some(Self {
            ctx_ptr,
            backend: ActiveAudioBackend::VoiceProcessingIo,
        })
    }

    /// Output-only fallback (`kAudioUnitSubType_DefaultOutput`) when microphone permission is
    /// denied, awaiting user consent, or on mic-less desktop hosts.
    fn open_output_only_fallback(
        client: Arc<TelrioClient>,
        rendered_frames: Arc<AtomicU64>,
        captured_frames: Arc<AtomicU64>,
    ) -> Option<Self> {
        let desc = AudioComponentDescription {
            component_type: K_AUDIO_UNIT_TYPE_OUTPUT,
            component_sub_type: K_AUDIO_UNIT_SUBTYPE_DEFAULT_OUTPUT,
            component_manufacturer: K_AUDIO_UNIT_MANUFACTURER_APPLE,
            component_flags: 0,
            component_flags_mask: 0,
        };
        let comp = unsafe { AudioComponentFindNext(ptr::null_mut(), &desc) };
        if comp.is_null() {
            return None;
        }
        let mut unit: AudioComponentInstance = ptr::null_mut();
        if unsafe { AudioComponentInstanceNew(comp, &mut unit) } != 0 || unit.is_null() {
            return None;
        }

        let fmt = pcm16_16khz_asbd();
        let max_frames: u32 = MAX_SCRATCH_FRAMES as u32;
        unsafe {
            let _ = AudioUnitSetProperty(
                unit,
                K_AUDIO_UNIT_PROPERTY_MAXIMUM_FRAMES_PER_SLICE,
                K_AUDIO_UNIT_SCOPE_GLOBAL,
                OUTPUT_BUS,
                &max_frames as *const u32 as *const c_void,
                size_of::<u32>() as u32,
            );
        }
        let ok_fmt = unsafe {
            AudioUnitSetProperty(
                unit,
                K_AUDIO_UNIT_PROPERTY_STREAM_FORMAT,
                K_AUDIO_UNIT_SCOPE_INPUT,
                OUTPUT_BUS,
                &fmt as *const AudioStreamBasicDescription as *const c_void,
                size_of::<AudioStreamBasicDescription>() as u32,
            ) == 0
        };
        if !ok_fmt {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
            }
            return None;
        }

        let ctx_ptr = Box::into_raw(Box::new(VoiceUnitContext {
            audio: RealtimeAudio::start(client),
            unit,
            rendered_frames,
            captured_frames,
            input_scratch: UnsafeCell::new([0i16; MAX_SCRATCH_FRAMES]),
        }));

        let out_cb = AURenderCallbackStruct {
            input_proc: voice_render_callback,
            input_proc_ref_con: ctx_ptr as *mut c_void,
        };
        let ok_cb = unsafe {
            AudioUnitSetProperty(
                unit,
                K_AUDIO_UNIT_PROPERTY_SET_RENDER_CALLBACK,
                K_AUDIO_UNIT_SCOPE_INPUT,
                OUTPUT_BUS,
                &out_cb as *const AURenderCallbackStruct as *const c_void,
                size_of::<AURenderCallbackStruct>() as u32,
            ) == 0
        };
        if !ok_cb {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
                let _ = Box::from_raw(ctx_ptr);
            }
            return None;
        }

        if unsafe { AudioUnitInitialize(unit) } != 0 {
            unsafe {
                let _ = AudioComponentInstanceDispose(unit);
                let _ = Box::from_raw(ctx_ptr);
            }
            return None;
        }

        if unsafe { AudioOutputUnitStart(unit) } != 0 {
            unsafe {
                let _ = AudioUnitUninitialize(unit);
                let _ = AudioComponentInstanceDispose(unit);
                let _ = Box::from_raw(ctx_ptr);
            }
            return None;
        }

        Some(Self {
            ctx_ptr,
            backend: ActiveAudioBackend::OutputOnlyFallback,
        })
    }

    fn stop_and_dispose(self) {
        if !self.ctx_ptr.is_null() {
            unsafe {
                let unit = (*self.ctx_ptr).unit;
                if !unit.is_null() {
                    let _ = AudioOutputUnitStop(unit);
                    let _ = AudioUnitUninitialize(unit);
                    let _ = AudioComponentInstanceDispose(unit);
                }
                let _ = Box::from_raw(self.ctx_ptr);
            }
        }
    }
}

enum AudioCmd {
    SetMode(AudioMode),
    MicPermissionGranted,
    Shutdown,
}

struct UnitWorker {
    client: Arc<TelrioClient>,
    running: Option<RunningUnit>,
    mode: AudioMode,
    prompt_tcc: bool,
    tcc_prompted: bool,
    cmd_tx: Sender<AudioCmd>,
    backend_state: Arc<AtomicU8>,
    rendered_frames: Arc<AtomicU64>,
    captured_frames: Arc<AtomicU64>,
}

impl UnitWorker {
    fn new(
        client: Arc<TelrioClient>,
        backend_state: Arc<AtomicU8>,
        rendered_frames: Arc<AtomicU64>,
        captured_frames: Arc<AtomicU64>,
        cmd_tx: Sender<AudioCmd>,
        prompt_tcc: bool,
    ) -> Self {
        Self {
            client,
            running: None,
            mode: AudioMode::Idle,
            prompt_tcc,
            tcc_prompted: false,
            cmd_tx,
            backend_state,
            rendered_frames,
            captured_frames,
        }
    }

    fn open_preferred_full_duplex(&self) -> Option<RunningUnit> {
        RunningUnit::open_voice_processing_io(
            Arc::clone(&self.client),
            Arc::clone(&self.rendered_frames),
            Arc::clone(&self.captured_frames),
        )
        .or_else(|| self.open_fallback_output())
    }

    fn open_fallback_output(&self) -> Option<RunningUnit> {
        RunningUnit::open_output_only_fallback(
            Arc::clone(&self.client),
            Arc::clone(&self.rendered_frames),
            Arc::clone(&self.captured_frames),
        )
    }

    fn apply(&mut self, next: AudioMode) {
        let prev = std::mem::replace(&mut self.mode, next);
        match next {
            AudioMode::Idle => self.stop(),
            AudioMode::Ringing => {
                // Output-only (`DefaultOutput` pulling `telrio-core`'s `RealtimeAudio` ringtone):
                // zero microphone access and zero TCC prompt!
                if self
                    .running
                    .as_ref()
                    .is_some_and(|u| u.backend == ActiveAudioBackend::OutputOnlyFallback)
                {
                    return;
                }
                self.stop();
                let out_only = self.open_fallback_output();
                let state = out_only
                    .as_ref()
                    .map(|u| u.backend as u8)
                    .unwrap_or(ActiveAudioBackend::Inactive as u8);
                self.backend_state.store(state, Ordering::Release);
                self.running = out_only;
            }
            AudioMode::VoiceCall => {
                if prev == AudioMode::VoiceCall && self.running.is_some() {
                    return;
                }
                self.stop();
                self.start_voice();
            }
        }
    }

    fn upgrade_to_voice_processing(&mut self) {
        if self.mode != AudioMode::VoiceCall {
            return;
        }
        if self
            .running
            .as_ref()
            .is_some_and(|u| u.backend == ActiveAudioBackend::VoiceProcessingIo)
        {
            return;
        }
        if let Some(prev) = self.running.take() {
            prev.stop_and_dispose();
        }
        let upgraded = self.open_preferred_full_duplex();
        let state = upgraded
            .as_ref()
            .map(|u| u.backend as u8)
            .unwrap_or(ActiveAudioBackend::Inactive as u8);
        self.backend_state.store(state, Ordering::Release);
        self.running = upgraded;
    }

    fn start_voice(&mut self) {
        match query_macos_microphone_auth() {
            MicAuthState::Authorized => {
                let unit = self.open_preferred_full_duplex();
                let state = unit
                    .as_ref()
                    .map(|u| u.backend as u8)
                    .unwrap_or(ActiveAudioBackend::Inactive as u8);
                self.backend_state.store(state, Ordering::Release);
                self.running = unit;
            }
            MicAuthState::NotDetermined if !self.prompt_tcc => {
                // Non-interactive automated self-test: exercise VoiceProcessingIO directly without
                // popping a modal macOS TCC dialog; fall back to DefaultOutput if restricted.
                let unit = self.open_preferred_full_duplex();
                let state = unit
                    .as_ref()
                    .map(|u| u.backend as u8)
                    .unwrap_or(ActiveAudioBackend::Inactive as u8);
                self.backend_state.store(state, Ordering::Release);
                self.running = unit;
            }
            MicAuthState::NotDetermined => {
                // Start speaker output immediately while macOS TCC consent dialog is up, and
                // upgrade asynchronously via `AudioCmd::MicPermissionGranted` without blocking hangup!
                let temp_out = self.open_fallback_output();
                let state = temp_out
                    .as_ref()
                    .map(|u| u.backend as u8)
                    .unwrap_or(ActiveAudioBackend::Inactive as u8);
                self.backend_state.store(state, Ordering::Release);
                self.running = temp_out;

                if !self.tcc_prompted {
                    self.tcc_prompted = true;
                    request_macos_microphone_access_async(self.cmd_tx.clone());
                }
            }
            MicAuthState::Denied => {
                let out_only = self.open_fallback_output();
                let state = out_only
                    .as_ref()
                    .map(|u| u.backend as u8)
                    .unwrap_or(ActiveAudioBackend::Inactive as u8);
                self.backend_state.store(state, Ordering::Release);
                self.running = out_only;
            }
        }
    }

    fn stop(&mut self) {
        if let Some(unit) = self.running.take() {
            unit.stop_and_dispose();
        }
        self.backend_state
            .store(ActiveAudioBackend::Inactive as u8, Ordering::Release);
    }
}

pub struct MacAudioEngine {
    desired: AudioMode,
    tx: Option<Sender<AudioCmd>>,
    worker: Option<JoinHandle<()>>,
    backend_state: Arc<AtomicU8>,
    rendered_frames: Arc<AtomicU64>,
    captured_frames: Arc<AtomicU64>,
}

impl MacAudioEngine {
    pub fn new(client: Arc<TelrioClient>, prompt_tcc: bool) -> Self {
        let (tx, rx) = mpsc::channel::<AudioCmd>();
        let backend_state = Arc::new(AtomicU8::new(ActiveAudioBackend::Inactive as u8));
        let rendered_frames = Arc::new(AtomicU64::new(0));
        let captured_frames = Arc::new(AtomicU64::new(0));
        let worker_state = Arc::clone(&backend_state);
        let worker_rendered = Arc::clone(&rendered_frames);
        let worker_captured = Arc::clone(&captured_frames);
        let worker_tx = tx.clone();

        let worker = std::thread::Builder::new()
            .name("telrio-coreaudio-ctl".into())
            .spawn(move || {
                let mut w = UnitWorker::new(
                    client,
                    worker_state,
                    worker_rendered,
                    worker_captured,
                    worker_tx,
                    prompt_tcc,
                );
                while let Ok(first) = rx.recv() {
                    let mut latest_mode: Option<AudioMode> = None;
                    let mut mic_granted = false;
                    let mut quit = false;

                    match first {
                        AudioCmd::SetMode(m) => latest_mode = Some(m),
                        AudioCmd::MicPermissionGranted => mic_granted = true,
                        AudioCmd::Shutdown => break,
                    }
                    while let Ok(next) = rx.try_recv() {
                        match next {
                            AudioCmd::SetMode(m) => latest_mode = Some(m),
                            AudioCmd::MicPermissionGranted => mic_granted = true,
                            AudioCmd::Shutdown => {
                                quit = true;
                                break;
                            }
                        }
                    }
                    if quit {
                        break;
                    }
                    if let Some(mode) = latest_mode {
                        w.apply(mode);
                    }
                    if mic_granted {
                        w.upgrade_to_voice_processing();
                    }
                }
                w.stop();
            })
            .ok();

        Self {
            desired: AudioMode::Idle,
            tx: Some(tx),
            worker,
            backend_state,
            rendered_frames,
            captured_frames,
        }
    }

    #[inline]
    pub fn io_frame_counts(&self) -> (u64, u64) {
        (
            self.rendered_frames.load(Ordering::Relaxed),
            self.captured_frames.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub fn set_mode(&mut self, mode: AudioMode) {
        if mode == self.desired {
            return;
        }
        self.desired = mode;
        if let Some(tx) = &self.tx {
            let _ = tx.send(AudioCmd::SetMode(mode));
        }
    }

    #[inline]
    pub fn active_backend(&self) -> ActiveAudioBackend {
        ActiveAudioBackend::from_u8(self.backend_state.load(Ordering::Acquire))
    }
}

impl Drop for MacAudioEngine {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(AudioCmd::Shutdown);
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}
