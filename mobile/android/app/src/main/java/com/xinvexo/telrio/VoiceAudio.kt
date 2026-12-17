package com.xinvexo.telrio

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import java.util.concurrent.Executors
import kotlin.concurrent.thread

internal fun Context.canRecord() =
    checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

@Suppress("DEPRECATION")
internal class VoiceAudio(
    private val context: Context,
    private val client: NativeClient,
    private val alert: (String) -> Unit,
) {
    private val manager = context.getSystemService(AudioManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    private val vibrator: Vibrator? = if (Build.VERSION.SDK_INT >= 31) {
        context.getSystemService(VibratorManager::class.java)?.defaultVibrator
    } else {
        context.getSystemService(Vibrator::class.java)
    }
    private val executor = Executors.newSingleThreadExecutor()
    private var focus: AudioFocusRequest? = null
    private var proximityLock: PowerManager.WakeLock? = null
    private var track: AudioTrack? = null
    private var recorder: AudioRecord? = null
    private var canceller: AcousticEchoCanceler? = null
    private var playback: Thread? = null
    private var capture: Thread? = null
    private var audioPtr = 0L
    private var originalMode = AudioManager.MODE_NORMAL
    private var originalSpeaker = false
    private var desired = Config()
    private var applied = Config()
    private var closed = false
    @Volatile private var running = false

    private data class Config(val mode: Int = 0, val mic: Boolean = false, val speaker: Boolean = false)

    fun sync(mode: Int, speaker: Boolean) {
        runCatching {
            executor.execute {
                if (closed) return@execute
                val next = Config(
                    mode = mode,
                    mic = mode == 2 && context.canRecord(),
                    speaker = mode == 2 && speaker,
                )
                if (desired == next && (next.mode == 0 || running)) return@execute
                desired = next
                reconcile()
            }
        }
    }

    fun close() {
        runCatching {
            executor.execute {
                closed = true
                desired = Config()
                stop()
                client.close()
            }
        }
        executor.shutdown()
    }

    private fun reconcile() {
        val next = desired
        if (next.mode == 0) {
            stop()
            return
        }
        if (running && applied.mode == next.mode) {
            if (next.mode == 2) {
                if (applied.speaker != next.speaker) route(next.speaker)
                updateProximity(earpiece = !next.speaker)
                if (!applied.mic && next.mic && recorder == null && audioPtr != 0L) {
                    startMic(audioPtr)
                }
            }
            applied = next.copy(mic = recorder != null)
            return
        }
        stop()
        try {
            start(next)
        } catch (_: RuntimeException) {
            stop()
            alert(T.audioStartFailed)
        }
    }

    private fun route(speaker: Boolean) {
        if (Build.VERSION.SDK_INT >= 31) {
            if (speaker) {
                val output = manager.availableCommunicationDevices.firstOrNull {
                    it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
                }
                if (output == null || !manager.setCommunicationDevice(output)) alert(T.speakerFailed)
            } else {
                manager.clearCommunicationDevice()
            }
        } else {
            manager.isSpeakerphoneOn = speaker
        }
    }

    private fun updateProximity(earpiece: Boolean) {
        if (earpiece) {
            if (proximityLock == null && power.isWakeLockLevelSupported(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK)) {
                proximityLock = power.newWakeLock(PowerManager.PROXIMITY_SCREEN_OFF_WAKE_LOCK, "telrio:proximity")
                    .apply { setReferenceCounted(false) }
            }
            runCatching { if (proximityLock?.isHeld == false) proximityLock?.acquire() }
        } else {
            runCatching { if (proximityLock?.isHeld == true) proximityLock?.release() }
        }
    }

    private fun startRingingVibration(attributes: AudioAttributes) {
        val vib = vibrator ?: return
        if (!vib.hasVibrator() || manager.ringerMode == AudioManager.RINGER_MODE_SILENT) return
        runCatching {
            vib.vibrate(VibrationEffect.createWaveform(longArrayOf(0L, 600L, 1800L), 0), attributes)
        }
    }

    private fun start(config: Config) {
        val voice = config.mode == 2
        val attributes = AudioAttributes.Builder()
            .setUsage(if (voice) AudioAttributes.USAGE_VOICE_COMMUNICATION else AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
            .setContentType(if (voice) AudioAttributes.CONTENT_TYPE_SPEECH else AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()
        val gain = if (voice) {
            AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE
        } else {
            AudioManager.AUDIOFOCUS_GAIN_TRANSIENT
        }
        val request = AudioFocusRequest.Builder(gain)
            .setAudioAttributes(attributes)
            .setOnAudioFocusChangeListener { change ->
                runCatching {
                    executor.execute {
                        if (closed) return@execute
                        when {
                            change == AudioManager.AUDIOFOCUS_LOSS ||
                                change == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT ||
                                (change < 0 && applied.mode == 1) -> stop()
                            change == AudioManager.AUDIOFOCUS_GAIN && !running && desired.mode != 0 -> reconcile()
                        }
                    }
                }
            }.build()
        check(manager.requestAudioFocus(request) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED)
        focus = request
        originalMode = manager.mode
        originalSpeaker = manager.isSpeakerphoneOn
        if (voice) {
            manager.mode = AudioManager.MODE_IN_COMMUNICATION
            route(config.speaker)
            updateProximity(earpiece = !config.speaker)
        } else {
            startRingingVibration(attributes)
        }
        // Use `ENCODING_PCM_FLOAT` + `PERFORMANCE_MODE_LOW_LATENCY` on `AudioTrack` so Android's
        // `AudioPolicyManager` always routes through `AudioFlinger`'s standard software `MixerThread`
        // (`primary output` / `low-latency-playback`) instead of Qualcomm's `PCM_16_BIT`-only
        // `AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_VOIP_RX` (`PCM device 16`), which fails
        // mono channel-map / ACDB calibration with silence on Snapdragon HALs.
        val minimum = AudioTrack.getMinBufferSize(RATE, AudioFormat.CHANNEL_OUT_MONO, PCM_OUT)
        val output = AudioTrack.Builder()
            .setAudioAttributes(attributes)
            .setAudioFormat(format(AudioFormat.CHANNEL_OUT_MONO, PCM_OUT))
            .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
            .setBufferSizeInBytes(maxOf(minimum, BLOCK * 4 * 2))
            .build()
        track = output
        val ptr = client.startAudio()
        check(ptr != 0L)
        audioPtr = ptr
        output.play()
        running = true
        val floats = FloatArray(BLOCK)
        playback = audioThread("telrio-output") { buffer ->
            client.render(ptr, buffer)
            for (i in 0 until BLOCK) {
                floats[i] = buffer[i] * (1f / 32768f)
            }
            output.write(floats, 0, BLOCK, AudioTrack.WRITE_BLOCKING)
        }
        if (config.mic) startMic(ptr)
        applied = config.copy(mic = recorder != null)
    }

    @SuppressLint("MissingPermission")
    private fun startMic(ptr: Long) {
        if (!context.canRecord() || ptr == 0L) return
        try {
            val minimum = AudioRecord.getMinBufferSize(RATE, AudioFormat.CHANNEL_IN_MONO, PCM_IN)
            val input = AudioRecord.Builder()
                .setAudioSource(MediaRecorder.AudioSource.VOICE_COMMUNICATION)
                .setAudioFormat(format(AudioFormat.CHANNEL_IN_MONO, PCM_IN))
                .setBufferSizeInBytes(maxOf(minimum, BLOCK * 4))
                .build()
            recorder = input
            if (AcousticEchoCanceler.isAvailable()) {
                canceller = runCatching {
                    AcousticEchoCanceler.create(input.audioSessionId)?.apply { enabled = true }
                }.getOrNull()
            }
            input.startRecording()
            check(input.recordingState == AudioRecord.RECORDSTATE_RECORDING)
            capture = audioThread("telrio-input") { buffer ->
                val count = input.read(buffer, 0, buffer.size, AudioRecord.READ_BLOCKING)
                if (count > 0 && running) client.capture(ptr, buffer, count)
                count
            }
        } catch (_: RuntimeException) {
            canceller?.release()
            canceller = null
            recorder?.release()
            recorder = null
            alert(T.micUnavailable)
        }
    }

    private fun audioThread(name: String, block: (ShortArray) -> Int) = thread(name = name) {
        Process.setThreadPriority(Process.THREAD_PRIORITY_AUDIO)
        val buffer = ShortArray(BLOCK)
        while (running) {
            if (block(buffer) < 0) {
                if (running) alert(T.audioDeviceLost)
                break
            }
        }
    }

    private fun stop() {
        running = false
        runCatching { vibrator?.cancel() }
        updateProximity(earpiece = false)
        runCatching { recorder?.stop() }
        runCatching { track?.pause() }
        runCatching { track?.flush() }
        capture?.join()
        playback?.join()
        capture = null
        playback = null
        canceller?.release()
        canceller = null
        recorder?.release()
        recorder = null
        track?.release()
        track = null
        if (audioPtr != 0L) {
            client.stopAudio(audioPtr)
            audioPtr = 0L
        }
        focus?.let {
            if (manager.mode == AudioManager.MODE_IN_COMMUNICATION) {
                if (Build.VERSION.SDK_INT >= 31) manager.clearCommunicationDevice()
                else manager.isSpeakerphoneOn = originalSpeaker
                manager.mode = originalMode
            }
            manager.abandonAudioFocusRequest(it)
        }
        focus = null
        applied = Config()
    }

    private fun format(mask: Int, encoding: Int) = AudioFormat.Builder()
        .setSampleRate(RATE)
        .setChannelMask(mask)
        .setEncoding(encoding)
        .build()

    companion object {
        const val RATE = 16_000
        const val BLOCK = 320
        const val PCM_IN = AudioFormat.ENCODING_PCM_16BIT
        const val PCM_OUT = AudioFormat.ENCODING_PCM_FLOAT
    }
}
