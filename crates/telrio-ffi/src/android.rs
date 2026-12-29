use std::sync::Arc;

use jni::errors::{Error, Result};
use jni::objects::{JByteBuffer, JLongArray, JShortArray, JString};
use jni::signature::{Primitive, ReturnType};
use jni::sys::{jboolean, jint, jlong};
use jni::{bind_java_type, jni_sig, jni_str, Env};
use serde::Serialize;
use telrio_core::{validate_server_inputs, HubEndpoint, RealtimeAudio, SmsThreadKey, TelrioClient};
use telrio_proto::{
    sanitize_dial_input, sanitize_phone_recipient, ClientPlatform, LineAccessMode, SemVer,
};

use super::TelrioFfiHandle;

const VERSION: SemVer =
    SemVer::must_parse(include_str!("../../../mobile/android/VERSION").trim_ascii());

#[allow(deprecated, clippy::too_many_arguments)]
mod binding {
    use super::*;
    bind_java_type! {
        pub NativeClient => com.xinvexo.telrio.NativeClient,
        native_methods {
            extern fn native_open(directory: JString) -> jlong,
            extern fn native_close(handle: jlong),
            extern fn native_foreground(handle: jlong, visible: jboolean),
            extern fn native_resumed(handle: jlong),
            extern fn native_pull(handle: jlong) -> JString,
            extern fn native_language(handle: jlong, tag: JString) -> JString,
            extern fn native_time(at: jlong, offset: jint, now: jlong, now_offset: jint) -> JString,
            extern fn native_validate(host: JString, port: JString, token: JString) -> JString,
            extern fn native_connect(handle: jlong, host: JString, port: JString, tls: jboolean, token: JString, name: JString),
            extern fn native_disconnect(handle: jlong),
            extern fn native_select_line(handle: jlong, device: JString, iccid: JString),
            extern fn native_set_p2p_media(handle: jlong, enabled: jboolean),
            extern fn native_set_collapse_otp(handle: jlong, collapse: jboolean),
            extern fn native_set_line_mode(handle: jlong, device: JString, iccid: JString, mode: jint),
            extern fn native_esim(handle: jlong, op: jint, device: JString, a: JString, b: JString),
            extern fn native_split_esim_lpa(raw: JString) -> JString,
            extern fn native_scan_esim_luma(handle: jlong, device: JString, luma: JByteBuffer, width: jint, height: jint, row_stride: jint) -> jboolean,
            extern fn native_preview_esim_rgba(handle: jlong, device: JString, rgba: JByteBuffer, width: jint, height: jint, row_stride: jint),
            extern fn native_rename(handle: jlong, device: JString, name: JString),
            extern fn native_flight_mode(handle: jlong, device: JString, enabled: jboolean),
            extern fn native_check_app_update(handle: jlong),
            extern fn native_upgrade_app(handle: jlong),
            extern fn native_check_hub_updates(handle: jlong),
            extern fn native_upgrade_hub(handle: jlong),
            extern fn native_upgrade_node(handle: jlong, device: JString),
            extern fn native_messages(handle: jlong, line: JString, peer: JString, before: jlong) -> JString,
            extern fn native_search(handle: jlong, query: JString) -> JString,
            extern fn native_delete_threads(handle: jlong, keys: JString) -> jlong,
            extern fn native_delete_sms(handle: jlong, seqs: [jlong]) -> jlong,
            extern fn native_delete_calls(handle: jlong, seqs: [jlong]) -> jlong,
            extern fn native_recipient(raw: JString) -> JString,
            extern fn native_send_sms(handle: jlong, device: JString, slot: JString, peer: JString, text: JString) -> jlong,
            extern fn native_view_thread(handle: jlong, line: JString, peer: JString),
            extern fn native_dial_number(raw: JString) -> JString,
            extern fn native_dial(handle: jlong, device: JString, slot: JString, number: JString),
            extern fn native_answer(handle: jlong, device: JString, call: JString),
            extern fn native_takeover(handle: jlong, device: JString, call: JString),
            extern fn native_hangup(handle: jlong, device: JString, call: JString),
            extern fn native_focus(handle: jlong, device: JString, call: JString),
            extern fn native_dtmf(handle: jlong, device: JString, call: JString, digit: jint),
            extern fn native_mute(handle: jlong, muted: jboolean),
            extern fn native_start_audio(handle: jlong) -> jlong,
            extern fn native_stop_audio(audio: jlong),
            extern fn native_capture(audio: jlong, samples: [jshort], count: jint),
            extern fn native_render(audio: jlong, samples: [jshort]),
        },
    }
}

use binding::{NativeClient, NativeClientAPI, NativeClientNativeInterface};

fn handle_ref<'a>(handle: jlong) -> Option<&'a TelrioFfiHandle> {
    if handle == 0 {
        None
    } else {
        // Safety: `handle` is created by `native_open` via `Box::into_raw` and remains valid
        // until `native_close` runs on `VoiceAudio`'s single-threaded shutdown after all audio
        // threads join and UI wakes close.
        Some(unsafe { &*(handle as *const TelrioFfiHandle) })
    }
}

fn client_ref<'a>(handle: jlong) -> Option<&'a Arc<TelrioClient>> {
    handle_ref(handle).map(|h| &h.client)
}

fn audio_ref<'a>(audio: jlong) -> Option<&'a RealtimeAudio> {
    if audio == 0 {
        None
    } else {
        // Safety: `audio` is created by `native_start_audio` via `Box::into_raw` and exclusively
        // destroyed by `native_stop_audio` after both `telrio-input` and `telrio-output` join.
        Some(unsafe { &*(audio as *const RealtimeAudio) })
    }
}

fn sequences(env: &Env, seqs: JLongArray) -> Result<Vec<u64>> {
    let mut values = vec![0; seqs.len(env)?];
    seqs.get_region(env, 0, &mut values)?;
    Ok(values
        .into_iter()
        .filter_map(|seq| seq.try_into().ok())
        .collect())
}

/// Kotlin supplies a direct slice at position zero and keeps the image open and read-only
/// until this synchronous JNI call returns. No pointer escapes to a client task.
fn direct_bytes<'a>(env: &Env, buffer: &'a JByteBuffer) -> Result<&'a [u8]> {
    let len = env.get_direct_buffer_capacity(buffer)?;
    if len == 0 || len > isize::MAX as usize {
        return Ok(&[]);
    }
    let ptr = env.get_direct_buffer_address(buffer)?;
    // SAFETY: the buffer is live for this borrow and the capacity describes exactly its slice.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn json<'local>(env: &mut Env<'local>, value: &impl Serialize) -> Result<JString<'local>> {
    let encoded = serde_json::to_string(value).map_err(|_| Error::WrongObjectType)?;
    JString::new(env, encoded)
}

impl NativeClientNativeInterface for NativeClientAPI {
    type Error = Error;

    fn native_open(env: &mut Env, this: NativeClient, directory: JString) -> Result<jlong> {
        let vm = env.get_java_vm()?;
        let class = env.get_object_class(&this)?;
        let wake_method = env.get_method_id(&class, jni_str!("wake"), jni_sig!("()V"))?;
        let listener = env.new_global_ref(&this)?;
        let handle = TelrioFfiHandle::new(
            Some(directory.try_to_string(env)?.into()),
            ClientPlatform::Android,
        );
        // An app outside a store: it finds and installs its newer releases itself.
        handle
            .client
            .look_for_releases(VERSION, telrio_proto::release::ReleaseSource::telrio());
        handle.client.set_wakeup_callback(move || {
            let _ = vm.attach_current_thread(|env| -> Result<()> {
                if unsafe {
                    env.call_method_unchecked(
                        &listener,
                        wake_method,
                        ReturnType::Primitive(Primitive::Void),
                        &[],
                    )
                }
                .is_err()
                {
                    env.exception_clear();
                }
                Ok(())
            });
        });
        Ok(Box::into_raw(Box::new(handle)) as jlong)
    }

    fn native_close(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if handle != 0 {
            drop(unsafe { Box::from_raw(handle as *mut TelrioFfiHandle) });
        }
        Ok(())
    }

    fn native_foreground(
        _env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        visible: jboolean,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.set_foreground(visible);
        }
        Ok(())
    }

    fn native_resumed(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.notify_resumed();
        }
        Ok(())
    }

    fn native_pull<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        handle: jlong,
    ) -> Result<JString<'local>> {
        let Some(update) = handle_ref(handle).and_then(TelrioFfiHandle::pull_update) else {
            return JString::new(env, "");
        };
        json(env, &update)
    }

    /// The app's language, and every sentence of it by name. What the store already pulled
    /// was said in the language before, so the next pull says it again.
    fn native_language<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        handle: jlong,
        tag: JString<'local>,
    ) -> Result<JString<'local>> {
        let sentences = super::use_language(&tag.try_to_string(env)?);
        if let Some(client) = client_ref(handle) {
            client.say_again();
        }
        JString::new(env, sentences)
    }

    fn native_time<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        at: jlong,
        offset: jint,
        now: jlong,
        now_offset: jint,
    ) -> Result<JString<'local>> {
        JString::new(
            env,
            super::row_time(at.max(0) as u64, offset, now.max(0) as u64, now_offset),
        )
    }

    /// Whether the server form can be connected with, and what is wrong with it if the core
    /// has a word for it: `{"valid": bool, "hint": string | null}`.
    fn native_validate<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        host: JString<'local>,
        port: JString<'local>,
        token: JString<'local>,
    ) -> Result<JString<'local>> {
        let (valid, hint) = validate_server_inputs(
            &host.try_to_string(env)?,
            &port.try_to_string(env)?,
            &token.try_to_string(env)?,
        );
        json(env, &serde_json::json!({ "valid": valid, "hint": hint }))
    }

    /// Connect to the hub the server form names. What `native_validate` does not pass is not
    /// connected to.
    #[allow(clippy::too_many_arguments)]
    fn native_connect(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        host: JString,
        port: JString,
        tls: jboolean,
        token: JString,
        name: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            let host = host.try_to_string(env)?;
            let token = token.try_to_string(env)?;
            let name = name.try_to_string(env)?;
            let hub = HubEndpoint::parse_port(&port.try_to_string(env)?)
                .and_then(|port| HubEndpoint::new(&host, port, tls));
            if let Ok(hub) = hub {
                client.connect(hub, &token, Some(&name));
            }
        }
        Ok(())
    }

    fn native_disconnect(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.disconnect();
        }
        Ok(())
    }

    fn native_select_line(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        iccid: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            let device = device.try_to_string(env)?;
            let iccid = iccid.try_to_string(env)?;
            client.set_preferences(|prefs| {
                prefs.selected_device_id = device;
                prefs.selected_line_iccid = iccid;
            });
        }
        Ok(())
    }

    fn native_set_p2p_media(
        _env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        enabled: jboolean,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.set_preferences(|prefs| prefs.enable_p2p_media = enabled);
        }
        Ok(())
    }

    fn native_set_collapse_otp(
        _env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        collapse: jboolean,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.set_preferences(|prefs| prefs.collapse_otp_body = collapse);
        }
        Ok(())
    }

    fn native_set_line_mode(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        iccid: JString,
        mode: jint,
    ) -> Result<()> {
        let mode = match mode {
            0 => LineAccessMode::Off,
            1 => LineAccessMode::Vowifi,
            2 => LineAccessMode::Volte,
            _ => return Ok(()),
        };
        if let Some(client) = client_ref(handle) {
            client.set_line_mode(
                &device.try_to_string(env)?,
                &iccid.try_to_string(env)?,
                mode,
            );
        }
        Ok(())
    }

    fn native_esim(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        op: jint,
        device: JString,
        a: JString,
        b: JString,
    ) -> Result<()> {
        if let (Some(client), Ok(op)) = (client_ref(handle), u8::try_from(op)) {
            super::dispatch_esim_op(
                client,
                op,
                &device.try_to_string(env)?,
                &a.try_to_string(env)?,
                &b.try_to_string(env)?,
            );
        }
        Ok(())
    }

    fn native_split_esim_lpa<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        raw: JString<'local>,
    ) -> Result<JString<'local>> {
        let s = raw.try_to_string(env)?;
        let out = match telrio_proto::ActivationCode::try_split_lpa(&s) {
            Some((smdp, code)) => format!("{smdp}\n{code}"),
            None => String::new(),
        };
        JString::new(env, out)
    }

    fn native_scan_esim_luma(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        luma: JByteBuffer,
        width: jint,
        height: jint,
        row_stride: jint,
    ) -> Result<jboolean> {
        let Some(client) = client_ref(handle) else {
            return Ok(false);
        };
        let bytes = direct_bytes(env, &luma)?;
        Ok(client.scan_esim_qr_luma(
            &device.try_to_string(env)?,
            bytes,
            width.max(0) as u32,
            height.max(0) as u32,
            row_stride.max(0) as u32,
        ))
    }

    fn native_preview_esim_rgba(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        rgba: JByteBuffer,
        width: jint,
        height: jint,
        row_stride: jint,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            let bytes = direct_bytes(env, &rgba)?;
            client.preview_esim_image_rgba(
                &device.try_to_string(env)?,
                bytes,
                width.max(0) as u32,
                height.max(0) as u32,
                row_stride.max(0) as u32,
            );
        }
        Ok(())
    }

    fn native_rename(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        name: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.rename_device(&device.try_to_string(env)?, &name.try_to_string(env)?);
        }
        Ok(())
    }

    fn native_flight_mode(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        enabled: jboolean,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.set_flight_mode(&device.try_to_string(env)?, enabled);
        }
        Ok(())
    }

    fn native_check_app_update(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.check_app_update();
        }
        Ok(())
    }

    fn native_upgrade_app(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.upgrade_app();
        }
        Ok(())
    }

    fn native_check_hub_updates(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.check_hub_updates();
        }
        Ok(())
    }

    fn native_upgrade_hub(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.upgrade_hub();
        }
        Ok(())
    }

    fn native_upgrade_node(env: &mut Env, _this: NativeClient, handle: jlong, device: JString) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.upgrade_node(&device.try_to_string(env)?);
        }
        Ok(())
    }

    fn native_search<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        handle: jlong,
        query: JString<'local>,
    ) -> Result<JString<'local>> {
        let hits = match client_ref(handle) {
            Some(client) => client.search_sms(&query.try_to_string(env)?, 200),
            None => Vec::new(),
        };
        json(env, &hits)
    }

    fn native_delete_threads(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        keys: JString,
    ) -> Result<jlong> {
        let Some(client) = client_ref(handle) else {
            return Ok(0);
        };
        let keys: Vec<SmsThreadKey> =
            serde_json::from_str(&keys.try_to_string(env)?).map_err(|_| Error::WrongObjectType)?;
        Ok(client.delete_sms_threads(&keys) as jlong)
    }

    fn native_delete_sms(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        seqs: JLongArray,
    ) -> Result<jlong> {
        let Some(client) = client_ref(handle) else {
            return Ok(0);
        };
        Ok(client.delete_sms(&sequences(env, seqs)?) as jlong)
    }

    fn native_delete_calls(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        seqs: JLongArray,
    ) -> Result<jlong> {
        let Some(client) = client_ref(handle) else {
            return Ok(0);
        };
        Ok(client.delete_calls(&sequences(env, seqs)?) as jlong)
    }

    fn native_messages<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        handle: jlong,
        line: JString<'local>,
        peer: JString<'local>,
        before: jlong,
    ) -> Result<JString<'local>> {
        let Some(client) = client_ref(handle) else {
            return JString::new(env, "{}");
        };
        let page = client.thread_messages(
            &line.try_to_string(env)?,
            &peer.try_to_string(env)?,
            before as u64,
            100,
        );
        json(env, &page)
    }

    fn native_recipient<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        raw: JString<'local>,
    ) -> Result<JString<'local>> {
        JString::new(
            env,
            sanitize_phone_recipient(&raw.try_to_string(env)?).unwrap_or_default(),
        )
    }

    fn native_send_sms(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        slot: JString,
        peer: JString,
        text: JString,
    ) -> Result<jlong> {
        let Some(client) = client_ref(handle) else {
            return Ok(0);
        };
        Ok(client.send_sms(
            &device.try_to_string(env)?,
            &slot.try_to_string(env)?,
            &peer.try_to_string(env)?,
            &text.try_to_string(env)?,
        ) as jlong)
    }

    fn native_view_thread(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        line: JString,
        peer: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            let (line_iccid, peer_number) = (line.try_to_string(env)?, peer.try_to_string(env)?);
            // No peer: no conversation is on screen.
            let thread = (!peer_number.is_empty()).then_some(SmsThreadKey { line_iccid, peer_number });
            client.set_viewed_thread(thread);
        }
        Ok(())
    }

    fn native_dial_number<'local>(
        env: &mut Env<'local>,
        _this: NativeClient<'local>,
        raw: JString<'local>,
    ) -> Result<JString<'local>> {
        JString::new(env, sanitize_dial_input(&raw.try_to_string(env)?))
    }

    fn native_dial(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        slot: JString,
        number: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.dial(
                &device.try_to_string(env)?,
                &slot.try_to_string(env)?,
                &number.try_to_string(env)?,
            );
        }
        Ok(())
    }

    fn native_answer(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        call: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.answer_call(&device.try_to_string(env)?, &call.try_to_string(env)?);
        }
        Ok(())
    }

    fn native_takeover(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        call: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.takeover_call(&device.try_to_string(env)?, &call.try_to_string(env)?);
        }
        Ok(())
    }

    fn native_hangup(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        call: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.hangup_call(&device.try_to_string(env)?, &call.try_to_string(env)?);
        }
        Ok(())
    }

    fn native_focus(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        call: JString,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.focus_call(&device.try_to_string(env)?, &call.try_to_string(env)?);
        }
        Ok(())
    }

    fn native_dtmf(
        env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        device: JString,
        call: JString,
        digit: jint,
    ) -> Result<()> {
        if let (Some(client), Some(digit)) = (
            client_ref(handle),
            char::from_u32(digit as u32).filter(|value| "0123456789*#".contains(*value)),
        ) {
            client.send_dtmf(
                &device.try_to_string(env)?,
                &call.try_to_string(env)?,
                digit,
            );
        }
        Ok(())
    }

    fn native_mute(
        _env: &mut Env,
        _this: NativeClient,
        handle: jlong,
        muted: jboolean,
    ) -> Result<()> {
        if let Some(client) = client_ref(handle) {
            client.set_muted(muted);
        }
        Ok(())
    }

    fn native_start_audio(_env: &mut Env, _this: NativeClient, handle: jlong) -> Result<jlong> {
        let Some(client) = client_ref(handle) else {
            return Ok(0);
        };
        let audio = RealtimeAudio::start(Arc::clone(client));
        Ok(Box::into_raw(Box::new(audio)) as jlong)
    }

    fn native_stop_audio(_env: &mut Env, _this: NativeClient, audio: jlong) -> Result<()> {
        if audio != 0 {
            drop(unsafe { Box::from_raw(audio as *mut RealtimeAudio) });
        }
        Ok(())
    }

    fn native_capture(
        env: &mut Env,
        _this: NativeClient,
        audio: jlong,
        samples: JShortArray,
        count: jint,
    ) -> Result<()> {
        let Some(audio) = audio_ref(audio) else {
            return Ok(());
        };
        let mut pcm = [0i16; 320];
        let count = (count.max(0) as usize).min(pcm.len());
        if count > 0 {
            samples.get_region(env, 0, &mut pcm[..count])?;
            audio.capture(&pcm[..count]);
        }
        Ok(())
    }

    fn native_render(
        env: &mut Env,
        _this: NativeClient,
        audio: jlong,
        samples: JShortArray,
    ) -> Result<()> {
        let mut pcm = [0i16; 320];
        if let Some(audio) = audio_ref(audio) {
            audio.render(&mut pcm);
        }
        samples.set_region(env, 0, &pcm)
    }
}
