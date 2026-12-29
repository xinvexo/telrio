#ifndef TELRIO_FFI_H
#define TELRIO_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct TelrioFfiHandle TelrioFfiHandle;
typedef void (*TelrioWakeupFn)(void *userdata);

/* Platform codes: 0 = macOS, 1 = iOS, 2 = Android, 3 = Windows, 4 = Linux */
TelrioFfiHandle *telrio_client_create(const char *data_dir_utf8, uint8_t platform_code);
void telrio_client_destroy(TelrioFfiHandle *handle);

/* Pass NULL to unregister. The callback must return promptly and must not destroy this handle. */
void telrio_client_set_wakeup(TelrioFfiHandle *handle, TelrioWakeupFn cb, void *userdata);

/*
 * The language of everything the core says, as the platform runs the app in it: a tag that
 * starts with "zh" is Simplified Chinese, any other English. Returns every sentence of that
 * language by name, as a JSON object, for the pages the platform draws itself. Call it before
 * the first telrio_client_pull_json(): what a pull holds in words is in the language set then.
 */
char *telrio_use_language(const char *language_tag_utf8);

/*
 * When a message or a call was, for a row of a list, in that language: the time alone for
 * today, the day or the date before it for earlier. Each moment comes with what the time zone
 * puts local time ahead of UTC at it, in seconds.
 */
char *telrio_row_time(
    uint64_t unix_sec,
    int32_t utc_offset_sec,
    uint64_t now_unix_sec,
    int32_t now_utc_offset_sec
);

char *telrio_validate_server_inputs(
    const char *host_utf8,
    const char *port_utf8,
    const char *token_utf8,
    bool *out_can_connect
);
char *telrio_sanitize_dial_input(const char *raw_utf8);
char *telrio_sanitize_phone_recipient(const char *raw_utf8);

/*
 * Connect to the hub the server form names: its host, its port, and whether TLS is on (for a
 * hub behind a TLS proxy). What telrio_validate_server_inputs does not pass is not connected to.
 */
void telrio_client_connect_server(
    TelrioFfiHandle *handle,
    const char *hub_host_utf8,
    uint16_t hub_port,
    bool hub_tls,
    const char *token_utf8,
    const char *client_name_utf8
);
void telrio_client_disconnect(TelrioFfiHandle *handle);
void telrio_client_notify_resumed(const TelrioFfiHandle *handle);
void telrio_client_set_foreground(const TelrioFfiHandle *handle, bool foreground);

void telrio_client_register_ios_push(
    TelrioFfiHandle *handle,
    const char *bundle_id_utf8,
    const char *voip_token_utf8,
    const char *alert_token_utf8,
    bool sandbox
);
void telrio_client_submit_push_attest(
    const TelrioFfiHandle *handle,
    const char *client_data_hash_utf8,
    const char *attestation_utf8
);
char *telrio_client_open_call_push_json(
    const TelrioFfiHandle *handle,
    const char *payload_json_utf8,
    bool *out_admitted
);

/*
 * Single-call incremental synchronization:
 * - telrio_client_pull_json() drains pending core events, feedback toasts, failed SMS drafts,
 *   card projections, connection view, audio mode, and mutated domain patches in one JSON payload
 *   (or returns NULL when nothing changed).
 * - Returned non-NULL UTF-8 strings must be freed with telrio_string_free().
 */
char *telrio_client_pull_json(const TelrioFfiHandle *handle);
char *telrio_client_thread_sms_json(
    const TelrioFfiHandle *handle,
    const char *line_iccid_utf8,
    const char *peer_number_utf8,
    uint64_t before_seq,
    size_t limit
);
char *telrio_client_search_sms_json(
    const TelrioFfiHandle *handle,
    const char *query_utf8,
    size_t limit
);
void telrio_string_free(char *s);

uint64_t telrio_client_dial(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *slot_selector_utf8,
    const char *number_utf8
);
uint64_t telrio_client_answer(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *call_id_utf8
);
uint64_t telrio_client_takeover_call(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *call_id_utf8
);
uint64_t telrio_client_hangup(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *call_id_utf8
);
void telrio_client_focus_call(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *call_id_utf8
);
uint64_t telrio_client_send_dtmf(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *call_id_utf8,
    uint8_t ascii_digit
);
void telrio_client_set_muted(const TelrioFfiHandle *handle, bool muted);

uint64_t telrio_client_send_sms(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *slot_selector_utf8,
    const char *to_utf8,
    const char *text_utf8
);
uint64_t telrio_client_delete_sms(
    const TelrioFfiHandle *handle,
    const uint64_t *seqs,
    size_t seq_count
);
uint64_t telrio_client_delete_sms_threads_json(
    const TelrioFfiHandle *handle,
    const char *keys_json_utf8
);
uint64_t telrio_client_delete_calls(
    const TelrioFfiHandle *handle,
    const uint64_t *seqs,
    size_t seq_count
);
/* The conversation the user has on screen (an empty peer number: none). While the app is in
 * the foreground it is read as far as it goes, and no other is. */
void telrio_client_view_thread(
    const TelrioFfiHandle *handle,
    const char *line_iccid_utf8,
    const char *peer_number_utf8
);
void telrio_client_select_line(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *line_iccid_utf8
);
void telrio_client_set_p2p_media(const TelrioFfiHandle *handle, bool enabled);
void telrio_client_set_collapse_otp(const TelrioFfiHandle *handle, bool collapse);
/* mode_code: 0 = Off, 1 = VoWiFi, 2 = VoLTE */
uint64_t telrio_client_set_line_mode(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *iccid_utf8,
    uint8_t mode_code
);
/* op: 0 = Switch(arg1=iccid), 1 = StartAdd, 2 = CancelAdd,
 *     3 = PreviewManual(arg1=smdp, arg2=matching_code), 4 = Install(arg1=confirmation_code),
 *     5 = Rename(arg1=iccid, arg2=nickname), 6 = Delete(arg1=iccid),
 *     7 = PreviewQrPayloads(arg1=newline_joined_payloads) */
void telrio_client_esim(
    const TelrioFfiHandle *handle,
    uint8_t op,
    const char *device_id_utf8,
    const char *arg1_utf8,
    const char *arg2_utf8
);
bool telrio_client_scan_esim_qr_text(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *payload_utf8
);
/* Returns newly-allocated "<smdp>\n<code>" (free with telrio_string_free) or NULL. */
char *telrio_split_esim_lpa(const char *raw_utf8);
uint64_t telrio_client_set_flight_mode(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    bool flight_mode
);
uint64_t telrio_client_rename_device(
    const TelrioFfiHandle *handle,
    const char *device_id_utf8,
    const char *name_utf8
);

/* The hub's and its nodes' upgrades: what comes of each is in the next updates' `updates`. */
void telrio_client_check_hub_updates(const TelrioFfiHandle *handle);
void telrio_client_upgrade_hub(const TelrioFfiHandle *handle);
void telrio_client_upgrade_node(const TelrioFfiHandle *handle, const char *device_id_utf8);

/* Cross-platform audio mode: 0 = Idle, 1 = Ringing (output-only), 2 = VoiceCall (full-duplex). */
uint8_t telrio_client_audio_mode(const TelrioFfiHandle *handle);

/* Mono PCM16 at 16 kHz. Create before AudioUnit start; destroy after all callbacks stop and
 * before destroying the owning TelrioFfiHandle.
 * Capture/render allocate nothing and never block; codec/network work runs on a worker. */
typedef struct RealtimeAudio RealtimeAudio;
RealtimeAudio *telrio_audio_create(const TelrioFfiHandle *handle);
void telrio_audio_destroy(RealtimeAudio *audio);
void telrio_audio_capture(const RealtimeAudio *audio, const int16_t *samples, size_t count);
void telrio_audio_render(const RealtimeAudio *audio, int16_t *samples, size_t count);

#ifdef __cplusplus
}
#endif

#endif /* TELRIO_FFI_H */
