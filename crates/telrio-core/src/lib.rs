#![forbid(unsafe_code)]

pub mod audio;
pub mod client;
mod jitter;
pub mod state;
pub mod text;
mod realtime_audio;
pub use realtime_audio::RealtimeAudio;
pub use text::{t, Lang, Text};

pub use client::{
    format_command_feedback, humanize_command_error, ClientEvent, CommandKind, TelrioClient,
};
pub use state::{
    flatten_ready_lines, flatten_single_line, format_local_datetime_pair, format_record_line_tag,
    humanize_link_error, project_cards, project_ready_lines, resolve_dial_line, resolve_sms_line,
    search_sms_history, validate_server_inputs, AudioMode, CallGroups, CallKind, CallPath,
    CallPresentation,
    ClientCallView, ClientPreferences, ClientState, ConnectionState, ConnectionView,
    DeviceCardProjection, DevicesPatch, FailedSmsDraft, HubEndpoint, LineTone, LiveCallsPatch,
    LocalCalendarDateTime, PendingCardOp, PendingOpsPatch, PendingOutboundSms, ProjectedCall,
    ProjectedCallGroup, ProjectedCardRow, ProjectedLine, ProjectedRelease, ProjectedSoftware,
    ReadyLine, SmsPatch, SmsSearchHit, SmsThreadKey, SmsThreadSummary, SoftwareAction,
    SoftwareTone, ThreadSmsPage, UiSnapshot, UiStatePatch, UiSubscriptionId, DEFAULT_HUB_PORT,
};
