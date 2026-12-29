import Foundation
import TelrioFFI

/// Localized UI string table fetched from `telrio-core` (`crates/telrio-core/src/text.rs`)
/// for the active iOS app locale.
struct Texts: Decodable {
    let tab_messages: String
    let tab_phone: String
    let tab_devices: String
    let tab_settings: String

    let select: String
    let done: String
    let select_all: String
    let deselect_all: String
    let cancel: String
    let save: String
    let delete: String
    let close: String
    let more: String
    let search: String
    let send: String
    let copied_to_clipboard: String
    let copy_value: String
    let selected_count: String
    let delete_selected: String
    let online: String
    let offline: String

    let conn_unconfigured: String
    let conn_unconfigured_notice: String
    let not_connected: String
    let server: String
    let general: String
    let server_connection: String
    let server_address: String
    let server_address_hint: String
    let port: String
    let server_tls: String
    let access_token: String
    let access_token_hint: String
    let client_name: String
    let connect: String
    let disconnect: String
    let p2p_title: String
    let collapse_code_title: String
    let server_version: String
    let gateway_version: String
    let check_updates: String
    let update_badge: String
    let upgrade: String
    let upgrade_now: String

    let fail_dial: String
    let fail_send_sms: String
    let failure: String
    let err_not_connected: String
    let err_invalid_number: String
    let err_no_ready_line: String

    let gateways: String
    let gateways_online: String
    let gateways_none: String
    let gateways_none_about: String
    let gateways_after_connect: String
    let gateway_gone: String
    let line_online_one: String
    let lines_online: String
    let current_card: String
    let current_card_is: String
    let rename_ask: String
    let rename_device: String
    let restore_default: String
    let restore_default_name: String
    let device_name: String
    let device_name_or_default: String
    let device_name_or_model: String
    let device_status: String
    let connection_status: String
    let device_model: String
    let battery: String
    let charging: String
    let radio: String
    let baseband: String
    let borrowing_card: String
    let cards_section: String
    let no_card_info: String
    let line_off_choice: String
    let line_mode: String
    let switch_to: String
    let add_esim: String
    let esim_eid: String
    let eid_copied: String
    let scan_qr: String
    let scan_qr_prompt: String
    let torch: String
    let photo_album: String
    let choose_qr_image: String
    let enter_code_manually: String
    let manual_entry_title: String
    let esim_smdp_address: String
    let activation_code: String
    let open_settings: String
    let camera_permission_needed: String
    let esim_preview_check: String
    let esim_checking: String
    let esim_confirm_install: String
    let esim_provider: String
    let esim_profile_name: String
    let esim_smdp: String
    let confirmation_code: String
    let rename_esim: String
    let esim_nickname_hint: String
    let esim_nickname_or_default: String
    let delete_esim: String
    let delete_esim_confirm: String
    let bb_card_fault: String
    let card_fault: String
    let card_reading: String

    let new_message: String
    let sending: String
    let no_results: String
    let no_messages: String
    let no_ready_line: String
    let to_label: String
    let from_label: String
    let from_line: String
    let recipient_hint: String
    let compose_hint: String
    let code: String
    let show_original: String
    let hide_original: String
    let copy_code: String
    let copy_code_value: String
    let copied_code: String
    let code_tap_to_copy: String
    let copy_message: String
    let copy_number: String
    let select_messages: String
    let delete_message: String
    let load_older: String
    let reply: String
    let reply_hint: String

    let delete_thread_title: String
    let delete_threads_title: String
    let delete_thread_confirm: String
    let delete_threads_confirm: String
    let delete_threads_note: String
    let delete_sms_title: String
    let delete_sms_title_n: String
    let delete_sms_confirm: String
    let delete_sms_confirm_n: String
    let delete_call_title: String
    let delete_calls_title: String
    let delete_call_confirm: String
    let delete_calls_confirm: String
    let delete_note: String

    let recents: String
    let filter_all: String
    let filter_missed: String
    let no_missed_calls: String
    let no_calls: String
    let call: String
    let paste_number: String
    let paste_replace: String
    let paste_append: String
    let clear_input: String
    let clipboard_empty: String
    let clipboard_no_number: String
    let open_keypad: String
    let call_details: String

    let answer: String
    let decline: String
    let hang_up: String
    let hold_and_answer: String
    let end_and_answer: String
    let mute: String
    let keypad: String
    let hide_keypad: String
    let speaker: String
    let earpiece: String
    let minimize: String
    let return_to_call: String
    let take_over: String
    let call_incoming: String
    let call_ringing: String
    let call_dialing: String
    let call_ended: String
    let call_on: String
    let call_held: String
    let call_reconnecting: String
    let on_hold: String
    let on_hold_for: String
    let call_waiting: String
    let call_between_own_lines: String
    let incoming_on: String
    let badge_incoming: String
    let unknown_number: String
    let answered_on: String
    let another_device: String

    let mic_denied: String
    let mic_open_settings: String

    /// Formats a localized command failure message for client-side validation errors.
    func failed(_ what: String, _ why: String) -> String {
        failure.fill(["what": what, "why": why])
    }

    fileprivate static func load() -> Texts {
        let tag = Bundle.main.preferredLocalizations.first ?? "en"
        guard let raw = tag.withCString({ telrio_use_language($0) }) else {
            fatalError("telrio_use_language returned nothing")
        }
        defer { telrio_string_free(raw) }
        do {
            return try JSONDecoder().decode(Texts.self, from: Data(String(cString: raw).utf8))
        } catch {
            // A name above that the core's table does not have: the two are built into the
            // same app, so this is a mistake in the source, seen at the first launch.
            fatalError("the core's sentences do not match Texts: \(error)")
        }
    }
}

/// Read the first time anything is said, which also sets the core's language: before the core
/// is asked for its state (`TelrioStore.init`).
let T = Texts.load()

extension String {
    /// Puts `args` into the places a sentence names in braces, as the core's `fill` does: what
    /// fills a place is not read again for places of its own.
    func fill(_ args: KeyValuePairs<String, Any>) -> String {
        var said = ""
        var rest = self[...]
        while let open = rest.firstIndex(of: "{") {
            said += rest[..<open]
            let after = rest[rest.index(after: open)...]
            if let close = after.firstIndex(of: "}"),
               let value = args.first(where: { $0.key == after[..<close] })?.value {
                said += "\(value)"
                rest = after[after.index(after: close)...]
            } else {
                said += "{"
                rest = after
            }
        }
        return said + rest
    }
}

/// When a message or a call was, for a row of a list: the core's one rule for every platform,
/// given what the time zone says of each moment.
func formatTimestamp(_ tsSec: UInt64) -> String {
    let zone = TimeZone.current
    let now = Date()
    let then = Date(timeIntervalSince1970: TimeInterval(tsSec))
    guard let raw = telrio_row_time(
        tsSec,
        Int32(zone.secondsFromGMT(for: then)),
        UInt64(now.timeIntervalSince1970),
        Int32(zone.secondsFromGMT(for: now))
    ) else { return "" }
    defer { telrio_string_free(raw) }
    return String(cString: raw)
}
