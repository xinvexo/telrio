package com.xinvexo.telrio

import java.nio.ByteBuffer
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicLong
import kotlinx.serialization.Serializable

/** Whether the server form can be connected with, and what is wrong with it if the core has a word for it. */
@Serializable
internal data class ServerCheck(val valid: Boolean, val hint: String?)

internal class NativeClient(private val onWake: () -> Unit) {
    private val handle = AtomicLong(0L)

    fun wake() = onWake()

    fun open(directory: String) {
        val next = nativeOpen(directory)
        val prev = handle.getAndSet(next)
        if (prev != 0L) nativeClose(prev)
    }

    fun close() {
        val prev = handle.getAndSet(0L)
        if (prev != 0L) nativeClose(prev)
    }

    fun foreground(visible: Boolean) = nativeForeground(handle.get(), visible)
    fun resumed() = nativeResumed(handle.get())
    fun pull(): String = nativePull(handle.get())
    /** Sets the language of everything the core says, and returns every sentence of it by name. */
    fun language(tag: String): String = nativeLanguage(handle.get(), tag)

    /** When a message or a call was, for a row of a list: the core's one rule for every platform. */
    fun timeLabel(seconds: Long): String {
        val now = System.currentTimeMillis() / 1000
        val zone = TimeZone.getDefault()
        return nativeTime(seconds, zone.getOffset(seconds * 1000) / 1000, now, zone.getOffset(now * 1000) / 1000)
    }

    fun validate(host: String, port: String, token: String): ServerCheck =
        wire.decodeFromString(nativeValidate(host, port, token))
    fun connect(host: String, port: String, tls: Boolean, token: String, name: String) =
        nativeConnect(handle.get(), host, port, tls, token, name)
    fun disconnect() = nativeDisconnect(handle.get())
    fun selectLine(device: String, iccid: String) = nativeSelectLine(handle.get(), device, iccid)
    fun setP2pMedia(enabled: Boolean) = nativeSetP2pMedia(handle.get(), enabled)
    fun setCollapseOtp(collapse: Boolean) = nativeSetCollapseOtp(handle.get(), collapse)
    fun setLineMode(device: String, iccid: String, mode: Int) = nativeSetLineMode(handle.get(), device, iccid, mode)
    private fun esim(op: Int, device: String, a: String = "", b: String = "") =
        nativeEsim(handle.get(), op, device, a, b)
    fun switchEsim(device: String, iccid: String) = esim(0, device, iccid)
    fun startAddEsim(device: String) = esim(1, device)
    fun cancelAddEsim(device: String) = esim(2, device)
    fun previewEsimManual(device: String, smdp: String, matchingCode: String) = esim(3, device, smdp, matchingCode)
    fun installEsim(device: String, confirmationCode: String) = esim(4, device, confirmationCode)
    fun renameEsim(device: String, iccid: String, nickname: String) = esim(5, device, iccid, nickname)
    fun deleteEsim(device: String, iccid: String) = esim(6, device, iccid)
    fun splitEsimLpa(raw: String): Pair<String, String>? {
        if (!raw.contains('$')) return null
        val out = nativeSplitEsimLpa(raw)
        val nl = out.indexOf('\n')
        return if (nl <= 0) null else out.substring(0, nl) to out.substring(nl + 1)
    }
    fun scanEsimLuma(device: String, luma: ByteBuffer, width: Int, height: Int, rowStride: Int): Boolean =
        nativeScanEsimLuma(handle.get(), device, luma, width, height, rowStride)
    fun previewEsimRgba(device: String, rgba: ByteBuffer, width: Int, height: Int, rowStride: Int) =
        nativePreviewEsimRgba(handle.get(), device, rgba, width, height, rowStride)
    fun rename(device: String, name: String) = nativeRename(handle.get(), device, name)
    fun flightMode(device: String, enabled: Boolean) = nativeFlightMode(handle.get(), device, enabled)
    fun checkAppUpdate() = nativeCheckAppUpdate(handle.get())
    fun upgradeApp() = nativeUpgradeApp(handle.get())
    fun checkHubUpdates() = nativeCheckHubUpdates(handle.get())
    fun upgradeHub() = nativeUpgradeHub(handle.get())
    fun upgradeNode(device: String) = nativeUpgradeNode(handle.get(), device)
    fun messages(line: String, peer: String, before: Long): String =
        nativeMessages(handle.get(), line, peer, before)
    fun search(query: String): String = nativeSearch(handle.get(), query)
    fun deleteThreads(keys: String): Long = nativeDeleteThreads(handle.get(), keys)
    fun deleteSms(seqs: LongArray): Long = nativeDeleteSms(handle.get(), seqs)
    fun deleteCalls(seqs: LongArray): Long = nativeDeleteCalls(handle.get(), seqs)
    fun recipient(raw: String): String = nativeRecipient(raw)
    fun sendSms(device: String, slot: String, peer: String, text: String): Long =
        nativeSendSms(handle.get(), device, slot, peer, text)
    /**
     * Says which conversation is on screen (`null`: none). The core takes it as read while the
     * app is in the foreground, and no other.
     */
    fun viewThread(key: ThreadKey?) = nativeViewThread(handle.get(), key?.lineIccid.orEmpty(), key?.peerNumber.orEmpty())
    fun dialNumber(raw: String): String = nativeDialNumber(raw)
    fun dial(device: String, slot: String, number: String) = nativeDial(handle.get(), device, slot, number)
    fun answer(device: String, call: String) = nativeAnswer(handle.get(), device, call)
    fun takeover(device: String, call: String) = nativeTakeover(handle.get(), device, call)
    fun hangup(device: String, call: String) = nativeHangup(handle.get(), device, call)
    fun focus(device: String, call: String) = nativeFocus(handle.get(), device, call)
    fun dtmf(device: String, call: String, digit: Int) = nativeDtmf(handle.get(), device, call, digit)
    fun mute(muted: Boolean) = nativeMute(handle.get(), muted)
    fun startAudio(): Long = nativeStartAudio(handle.get())
    fun stopAudio(audio: Long) = nativeStopAudio(audio)
    fun capture(audio: Long, samples: ShortArray, count: Int) = nativeCapture(audio, samples, count)
    fun render(audio: Long, samples: ShortArray) = nativeRender(audio, samples)

    private external fun nativeOpen(directory: String): Long
    private external fun nativeClose(handle: Long)
    private external fun nativeForeground(handle: Long, visible: Boolean)
    private external fun nativeResumed(handle: Long)
    private external fun nativePull(handle: Long): String
    private external fun nativeLanguage(handle: Long, tag: String): String
    private external fun nativeTime(at: Long, offset: Int, now: Long, nowOffset: Int): String
    private external fun nativeValidate(host: String, port: String, token: String): String
    private external fun nativeConnect(handle: Long, host: String, port: String, tls: Boolean, token: String, name: String)
    private external fun nativeDisconnect(handle: Long)
    private external fun nativeSelectLine(handle: Long, device: String, iccid: String)
    private external fun nativeSetP2pMedia(handle: Long, enabled: Boolean)
    private external fun nativeSetCollapseOtp(handle: Long, collapse: Boolean)
    private external fun nativeSetLineMode(handle: Long, device: String, iccid: String, mode: Int)
    private external fun nativeEsim(handle: Long, op: Int, device: String, a: String, b: String)
    private external fun nativeSplitEsimLpa(raw: String): String
    private external fun nativeScanEsimLuma(
        handle: Long,
        device: String,
        luma: ByteBuffer,
        width: Int,
        height: Int,
        rowStride: Int,
    ): Boolean
    private external fun nativePreviewEsimRgba(
        handle: Long,
        device: String,
        rgba: ByteBuffer,
        width: Int,
        height: Int,
        rowStride: Int,
    )
    private external fun nativeRename(handle: Long, device: String, name: String)
    private external fun nativeFlightMode(handle: Long, device: String, enabled: Boolean)
    private external fun nativeCheckAppUpdate(handle: Long)
    private external fun nativeUpgradeApp(handle: Long)
    private external fun nativeCheckHubUpdates(handle: Long)
    private external fun nativeUpgradeHub(handle: Long)
    private external fun nativeUpgradeNode(handle: Long, device: String)
    private external fun nativeMessages(handle: Long, line: String, peer: String, before: Long): String
    private external fun nativeSearch(handle: Long, query: String): String
    private external fun nativeDeleteThreads(handle: Long, keys: String): Long
    private external fun nativeDeleteSms(handle: Long, seqs: LongArray): Long
    private external fun nativeDeleteCalls(handle: Long, seqs: LongArray): Long
    private external fun nativeRecipient(raw: String): String
    private external fun nativeSendSms(handle: Long, device: String, slot: String, peer: String, text: String): Long
    private external fun nativeViewThread(handle: Long, line: String, peer: String)
    private external fun nativeDialNumber(raw: String): String
    private external fun nativeDial(handle: Long, device: String, slot: String, number: String)
    private external fun nativeAnswer(handle: Long, device: String, call: String)
    private external fun nativeTakeover(handle: Long, device: String, call: String)
    private external fun nativeHangup(handle: Long, device: String, call: String)
    private external fun nativeFocus(handle: Long, device: String, call: String)
    private external fun nativeDtmf(handle: Long, device: String, call: String, digit: Int)
    private external fun nativeMute(handle: Long, muted: Boolean)
    private external fun nativeStartAudio(handle: Long): Long
    private external fun nativeStopAudio(audio: Long)
    private external fun nativeCapture(audio: Long, samples: ShortArray, count: Int)
    private external fun nativeRender(audio: Long, samples: ShortArray)

    companion object {
        init { System.loadLibrary("telrio_ffi") }
    }
}
