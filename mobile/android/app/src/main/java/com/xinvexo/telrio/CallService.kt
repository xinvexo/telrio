package com.xinvexo.telrio

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.os.PowerManager
import android.widget.Toast

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            if (TelrioStore.isKeepAliveEnabled(context)) {
                val pending = goAsync()
                TelrioStore.get(context).onBoot { pending.finish() }
            }
        }
    }
}

class CallService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        // The store first: it is what tells the app's language, and a service that Android
        // starts again by itself has nothing else before it.
        TelrioStore.get(this)
        ensureChannels(this)
    }

    override fun onDestroy() {
        cancelIncomingAlert(this)
        activeSpec = null
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                cancelIncomingAlert(this)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_HANGUP -> {
                cancelIncomingAlert(this)
                val device = intent.getStringExtra(EXTRA_DEVICE).orEmpty()
                val call = intent.getStringExtra(EXTRA_CALL).orEmpty()
                if (device.isNotEmpty() && call.isNotEmpty()) {
                    TelrioStore.get(this).client.hangup(device, call)
                }
                return if (activeSpec?.standby == true) START_STICKY else START_NOT_STICKY
            }
            ACTION_COPY_OTP -> {
                val otp = intent.getStringExtra(EXTRA_OTP).orEmpty()
                val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, 0)
                if (otp.isNotEmpty()) {
                    copySensitiveText(this, otp)
                    if (Build.VERSION.SDK_INT < 33) {
                        Toast.makeText(this, T.copiedCode.fill("code" to otp), Toast.LENGTH_SHORT).show()
                    }
                }
                if (notifId != 0) getSystemService(NotificationManager::class.java)?.cancel(notifId)
                if (activeSpec == null) stopSelf()
                return if (activeSpec?.standby == true) START_STICKY else START_NOT_STICKY
            }
        }

        if (intent == null) {
            val store = TelrioStore.get(this)
            val current = buildSpec(this, store.state, 0)
            if (current == null) {
                stopSelf()
                return START_NOT_STICKY
            }
            return applySpec(current)
        }

        val spec = Spec(
            standby = intent.getBooleanExtra(EXTRA_STANDBY, false),
            deviceId = intent.getStringExtra(EXTRA_DEVICE).orEmpty(),
            callId = intent.getStringExtra(EXTRA_CALL).orEmpty(),
            title = intent.getStringExtra(EXTRA_TITLE).orEmpty().ifEmpty { "Telrio" },
            subtitle = intent.getStringExtra(EXTRA_SUBTITLE).orEmpty(),
            incoming = intent.getBooleanExtra(EXTRA_INCOMING, false),
            mic = intent.getBooleanExtra(EXTRA_MIC, false) && canRecord(),
        )
        return applySpec(spec)
    }

    private fun applySpec(spec: Spec): Int {
        // Silent zero-notification resident mode: with `IGNORE_BATTERY_OPTIMIZATIONS`, AOSP
        // `appServicesRestrictedInBackgroundLOSP` grants `APP_START_MODE_NORMAL`, keeping
        // `CallService` alive in `PROCESS_STATE_SERVICE` with zero notification bar presence.
        if (spec.standby) {
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            return START_STICKY
        }

        ensureChannels(this)
        val openAppIntent = PendingIntent.getActivity(
            this,
            REQ_OPEN_APP,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                .putExtra(MainActivity.EXTRA_WAKE_CALL, true),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val hangupPending = hangupPendingIntent(this, spec.deviceId, spec.callId)
        val notification = Notification.Builder(this, CHANNEL_ONGOING)
            .setSmallIcon(R.drawable.ic_stat_telrio)
            .setContentTitle(spec.title)
            .setContentText(spec.subtitle)
            .setCategory(Notification.CATEGORY_CALL)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOngoing(true)
            .setContentIntent(openAppIntent)
            .addAction(
                Notification.Action.Builder(null, if (spec.incoming) T.decline else T.hangUp, hangupPending).build(),
            )
            .build()

        val started = runCatching {
            when {
                Build.VERSION.SDK_INT >= 30 -> {
                    val type = if (spec.mic) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE or
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                    } else {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                    }
                    startForeground(NOTIFICATION_ID, notification, type)
                }
                Build.VERSION.SDK_INT >= 29 -> {
                    startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK)
                }
                else -> startForeground(NOTIFICATION_ID, notification)
            }
        }.recoverCatching {
            if (Build.VERSION.SDK_INT >= 29 && spec.mic) {
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK)
            } else {
                throw it
            }
        }
        if (started.isFailure) stopSelf()
        return START_NOT_STICKY
    }

    internal companion object {
        private const val CHANNEL_INCOMING = "telrio_incoming_call"
        private const val CHANNEL_ONGOING = "telrio_ongoing_call"
        private const val CHANNEL_MESSAGES = "telrio_messages"
        private const val NOTIFICATION_ID = 9472
        private const val INCOMING_ALERT_ID = 9473
        private const val SMS_NOTIF_BASE = 20_000
        private const val REQ_OPEN_APP = 1
        private const val REQ_HANGUP = 2
        private const val REQ_ANSWER = 3
        private const val REQ_FULLSCREEN_CALL = 4
        private const val ACTION_STOP = "com.xinvexo.telrio.STOP_SERVICE"
        private const val ACTION_HANGUP = "com.xinvexo.telrio.HANGUP_CALL"
        private const val ACTION_COPY_OTP = "com.xinvexo.telrio.COPY_OTP"
        private const val EXTRA_STANDBY = "standby"
        private const val EXTRA_DEVICE = "device"
        private const val EXTRA_CALL = "call"
        private const val EXTRA_TITLE = "title"
        private const val EXTRA_SUBTITLE = "subtitle"
        private const val EXTRA_INCOMING = "incoming"
        private const val EXTRA_MIC = "mic"
        private const val EXTRA_OTP = "otp"
        private const val EXTRA_NOTIF_ID = "notif_id"

        private data class Spec(
            val standby: Boolean,
            val deviceId: String,
            val callId: String,
            val title: String,
            val subtitle: String,
            val incoming: Boolean,
            val mic: Boolean,
        )

        private var activeSpec: Spec? = null
        private var alertedCallId: String? = null
        private var alerting = false
        private var channelsReady = false

        private fun hangupPendingIntent(context: Context, deviceId: String, callId: String): PendingIntent =
            PendingIntent.getService(
                context,
                REQ_HANGUP,
                Intent(context, CallService::class.java)
                    .setAction(ACTION_HANGUP)
                    .putExtra(EXTRA_DEVICE, deviceId)
                    .putExtra(EXTRA_CALL, callId),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

        /** The channels are named in the app's language: they are named again when it changes. */
        fun languageChanged() { channelsReady = false }

        private fun ensureChannels(context: Context) {
            if (channelsReady) return
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            // Remove legacy standby channel if present from earlier builds
            nm.deleteNotificationChannel("telrio_standby")
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_INCOMING, T.channelIncoming, NotificationManager.IMPORTANCE_HIGH).apply {
                    setSound(null, null)
                    enableVibration(false)
                    lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                },
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ONGOING, T.channelOngoing, NotificationManager.IMPORTANCE_LOW).apply {
                    setSound(null, null)
                    enableVibration(false)
                    lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                },
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_MESSAGES, T.channelMessages, NotificationManager.IMPORTANCE_HIGH).apply {
                    lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                },
            )
            channelsReady = true
        }

        private fun buildSpec(context: Context, state: ClientState, audioMode: Int): Spec? {
            val local = state.calls.liveCalls.firstOrNull { !it.remote && it.incoming }
                ?: state.calls.activeCall?.takeIf { !it.remote }
            if (local != null) {
                val status = when {
                    local.incoming -> T.callIncoming
                    local.voiceless -> T.callReconnecting
                    else -> T.callInProgress
                }
                val subtitle = if (local.lineLabel.isNotEmpty()) "${local.lineLabel} · $status" else status
                return Spec(
                    standby = false,
                    deviceId = local.deviceId,
                    callId = local.callId,
                    title = local.peerNumber.ifEmpty { T.unknownNumber },
                    subtitle = subtitle,
                    incoming = local.incoming,
                    mic = audioMode == 2 && context.canRecord(),
                )
            }
            if (state.keepAlive && state.batteryUnrestricted && state.connection.isSessionActive) {
                return Spec(
                    standby = true,
                    deviceId = "",
                    callId = "",
                    title = "",
                    subtitle = "",
                    incoming = false,
                    mic = false,
                )
            }
            return null
        }

        @Suppress("DEPRECATION")
        private fun postIncomingAlert(context: Context, spec: Spec) {
            ensureChannels(context)
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            val power = context.getSystemService(PowerManager::class.java)
            if (power?.isInteractive == false) {
                runCatching {
                    power.newWakeLock(
                        PowerManager.SCREEN_BRIGHT_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
                        "telrio:incoming",
                    ).apply { setReferenceCounted(false) }.acquire(4_000L)
                }
            }
            nm.cancel(INCOMING_ALERT_ID)
            val fullScreenPending = PendingIntent.getActivity(
                context,
                REQ_FULLSCREEN_CALL,
                Intent(context, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    .putExtra(MainActivity.EXTRA_WAKE_CALL, true),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val answerPending = PendingIntent.getActivity(
                context,
                REQ_ANSWER,
                Intent(context, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    .putExtra(MainActivity.EXTRA_WAKE_CALL, true)
                    .putExtra(MainActivity.EXTRA_ANSWER_DEVICE, spec.deviceId)
                    .putExtra(MainActivity.EXTRA_ANSWER_CALL, spec.callId),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val hangupPending = hangupPendingIntent(context, spec.deviceId, spec.callId)
            val alert = Notification.Builder(context, CHANNEL_INCOMING)
                .setSmallIcon(R.drawable.ic_stat_telrio)
                .setContentTitle(spec.title)
                .setContentText(spec.subtitle)
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setOngoing(true)
                .setContentIntent(fullScreenPending)
                .setFullScreenIntent(fullScreenPending, true)
                .addAction(Notification.Action.Builder(null, T.decline, hangupPending).build())
                .addAction(Notification.Action.Builder(null, T.answer, answerPending).build())
                .build()
            runCatching { nm.notify(INCOMING_ALERT_ID, alert) }
        }

        private fun cancelIncomingAlert(context: Context) {
            if (alerting) {
                alerting = false
                context.getSystemService(NotificationManager::class.java)?.cancel(INCOMING_ALERT_ID)
            }
        }

        fun sync(context: Context, state: ClientState, audioMode: Int) {
            val next = buildSpec(context, state, audioMode)
            if (next == null) {
                alertedCallId = null
                cancelIncomingAlert(context)
                if (activeSpec != null) {
                    activeSpec = null
                    runCatching { context.stopService(Intent(context, CallService::class.java)) }
                }
                return
            }
            if (next != activeSpec) {
                val intent = Intent(context, CallService::class.java)
                    .putExtra(EXTRA_STANDBY, next.standby)
                    .putExtra(EXTRA_DEVICE, next.deviceId)
                    .putExtra(EXTRA_CALL, next.callId)
                    .putExtra(EXTRA_TITLE, next.title)
                    .putExtra(EXTRA_SUBTITLE, next.subtitle)
                    .putExtra(EXTRA_INCOMING, next.incoming)
                    .putExtra(EXTRA_MIC, next.mic)
                val started = runCatching {
                    if (next.standby) context.startService(intent)
                    else context.startForegroundService(intent)
                }
                if (started.isSuccess) activeSpec = next
            }
            val inForeground = state.visible &&
                context.getSystemService(PowerManager::class.java)?.isInteractive != false
            if (!next.incoming) {
                alertedCallId = null
                cancelIncomingAlert(context)
            } else if (inForeground) {
                alertedCallId = next.callId
                cancelIncomingAlert(context)
            } else if (alertedCallId != next.callId) {
                alertedCallId = next.callId
                alerting = true
                postIncomingAlert(context, next)
            }
        }

        fun notifySms(context: Context, sms: Message) {
            ensureChannels(context)
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            val notifId = SMS_NOTIF_BASE + (sms.seq.toInt() and 0x7FFF)
            val key = sms.key
            val openThreadIntent = PendingIntent.getActivity(
                context,
                notifId,
                Intent(context, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    .putExtra(MainActivity.EXTRA_THREAD_LINE, key.lineIccid)
                    .putExtra(MainActivity.EXTRA_THREAD_PEER, key.peerNumber)
                    .putExtra(MainActivity.EXTRA_THREAD_SEQ, sms.seq),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            val line = sms.lineLabel.ifEmpty { sms.lineNumber }
            val title = if (line.isNotEmpty()) "${sms.peerNumber} · $line" else sms.peerNumber
            val builder = Notification.Builder(context, CHANNEL_MESSAGES)
                .setSmallIcon(R.drawable.ic_stat_telrio)
                .setContentTitle(title)
                .setContentText(sms.text)
                .setStyle(Notification.BigTextStyle().bigText(sms.text))
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setAutoCancel(true)
                .setContentIntent(openThreadIntent)
                // Which conversation the text is of: what the notification is taken down by.
                .addExtras(Bundle().apply {
                    putString(MainActivity.EXTRA_THREAD_LINE, key.lineIccid)
                    putString(MainActivity.EXTRA_THREAD_PEER, key.peerNumber)
                })

            sms.otpCode?.takeIf { it.isNotEmpty() }?.let { code ->
                val copyIntent = PendingIntent.getService(
                    context,
                    notifId + 0x10000,
                    Intent(context, CallService::class.java)
                        .setAction(ACTION_COPY_OTP)
                        .putExtra(EXTRA_OTP, code)
                        .putExtra(EXTRA_NOTIF_ID, notifId),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                builder.addAction(Notification.Action.Builder(null, T.copyValue.fill("value" to code), copyIntent).build())
            }
            runCatching { nm.notify(notifId, builder.build()) }
        }

        /**
         * Takes down the notifications of texts whose conversation is not among `unread` any
         * more: it was read, here or on another client, or it is gone.
         */
        fun clearSmsNotifications(context: Context, unread: Set<ThreadKey>) {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            for (shown in nm.activeNotifications) {
                val peer = shown.notification.extras.getString(MainActivity.EXTRA_THREAD_PEER) ?: continue
                val line = shown.notification.extras.getString(MainActivity.EXTRA_THREAD_LINE).orEmpty()
                if (ThreadKey(line, peer) !in unread) nm.cancel(shown.id)
            }
        }
    }
}
