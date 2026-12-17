package com.xinvexo.telrio

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.PowerManager
import java.io.File
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal class TelrioStore private constructor(private val app: Application) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val prefs = app.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val power = app.getSystemService(PowerManager::class.java)
    private val wakes = Channel<Unit>(Channel.CONFLATED)
    private val notices = Channel<String>(Channel.BUFFERED)
    private val installs = Channel<File>(Channel.CONFLATED)
    val alerts = notices.receiveAsFlow()
    /** The packages of releases the core has fetched, for the system to install. */
    val packages = installs.receiveAsFlow()
    val client = NativeClient { wakes.trySend(Unit) }
    private val audio = VoiceAudio(app, client, ::notice)
    private var mode = 0
    private var validatedNet: Network? = null
    private val bootReady = CompletableDeferred<Unit>()
    private val sending = mutableMapOf<Long, Pair<ThreadKey, String>>()
    private val failed = mutableMapOf<ThreadKey, String>()
    private var language = ""
    var state by mutableStateOf(
        ClientState(
            keepAlive = prefs.getBoolean(KEY_KEEP_ALIVE, false),
            batteryUnrestricted = power.isIgnoringBatteryOptimizations(app.packageName),
        ),
    )
        private set

    init {
        client.open(app.noBackupFilesDir.absolutePath)
        useLanguage(app.getString(R.string.language))
        registerNetworkWakeup()
        wakes.trySend(Unit)
        scope.launch {
            for (signal in wakes) {
                val raw = client.pull()
                if (raw.isEmpty()) continue
                val update = withContext(Dispatchers.Default) { wire.decodeFromString<Update>(raw) }
                state = state.applyUpdate(update) { page(it) }
                mode = update.audioMode
                syncRuntime()
                if (update.patch.sms != null) {
                    val unread = state.threads.filter { it.unreadCount > 0 }.mapTo(HashSet(), Conversation::key)
                    CallService.clearSmsNotifications(app, unread)
                }
                bootReady.complete(Unit)
                update.inboundSms.forEach { sms ->
                    if (!state.visible) CallService.notifySms(app, sms)
                }
                update.events.forEach { event ->
                    if (event.event == "update_ready" && event.path != null) installs.trySend(File(event.path))
                }
                update.feedback.forEach { feedback ->
                    val sent = sending.remove(feedback.reqId)
                    if (!feedback.ok && sent != null) {
                        val (key, text) = sent
                        if (key == state.thread && state.draft.isBlank()) state = state.copy(draft = text)
                        else failed[key] = text
                    }
                    feedback.toast?.let(::notice)
                }
            }
        }
    }

    private fun registerNetworkWakeup() {
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        runCatching {
            cm.registerDefaultNetworkCallback(
                object : ConnectivityManager.NetworkCallback() {
                    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && validatedNet != network) {
                            validatedNet = network
                            client.resumed()
                        }
                    }

                    override fun onLost(network: Network) {
                        if (validatedNet == network) validatedNet = null
                    }
                },
            )
        }
    }

    fun onBoot(done: () -> Unit) {
        scope.launch {
            bootReady.await()
            done()
        }
    }

    fun notice(message: String) { notices.trySend(message) }

    /**
     * The language Android runs the app in (`R.string.language`, which it chooses by its own
     * rules): told to the core, whose table then is what the app says. What was pulled before
     * a change was said in the language before, and the core says it again.
     */
    fun useLanguage(tag: String) {
        if (tag == language) return
        language = tag
        T = wire.decodeFromString(client.language(tag))
        CallService.languageChanged()
    }

    fun refreshBatteryStatus() {
        val unrestricted = power.isIgnoringBatteryOptimizations(app.packageName)
        if (state.batteryUnrestricted != unrestricted) {
            state = state.copy(batteryUnrestricted = unrestricted)
            syncRuntime()
        }
    }

    fun setKeepAlive(enabled: Boolean) {
        val unrestricted = power.isIgnoringBatteryOptimizations(app.packageName)
        prefs.edit().putBoolean(KEY_KEEP_ALIVE, enabled).apply()
        state = state.copy(keepAlive = enabled, batteryUnrestricted = unrestricted)
        syncRuntime()
    }

    fun foreground(value: Boolean) {
        if (value) refreshBatteryStatus()
        state = state.copy(visible = value)
        client.foreground(value)
        syncRuntime()
    }

    fun syncRuntime() {
        CallService.sync(app, state, mode)
        audio.sync(mode, state.speaker)
    }

    fun toggleSpeaker() {
        state = state.copy(speaker = !state.speaker)
        syncRuntime()
    }

    private fun page(key: ThreadKey, before: Long = 0): Page =
        wire.decodeFromString(client.messages(key.lineIccid, key.peerNumber, before))

    fun openThread(key: ThreadKey, highlight: Long? = null) {
        state = state.copy(thread = key, page = page(key), draft = failed.remove(key).orEmpty(), highlight = highlight)
        client.viewThread(key)
        if (highlight != null) scope.launch {
            while (state.thread == key && state.page.hasOlder && (state.page.messages.firstOrNull()?.seq ?: 0) > highlight) {
                val before = state.page.messages.first().seq
                older()
                if ((state.page.messages.firstOrNull()?.seq ?: before) >= before) break
                kotlinx.coroutines.yield()
            }
        }
    }

    fun closeThread() {
        state = state.copy(thread = null, page = Page(), draft = "", highlight = null)
        client.viewThread(null)
    }

    fun older() {
        val key = state.thread ?: return
        val before = state.page.messages.firstOrNull()?.seq ?: return
        val older = page(key, before)
        state = state.copy(page = older.copy(messages = older.messages + state.page.messages))
    }

    fun editDraft(text: String) { state = state.copy(draft = text) }

    fun send(sender: ReadyLine, recipient: String, body: String) {
        val peer = client.recipient(recipient)
        if (peer.isEmpty()) return notice(T.failed(T.failSendSms, T.errInvalidNumber))
        if (!state.connected) return notice(T.failed(T.failSendSms, T.errNotConnected))
        if (sender !in state.lines) return notice(T.failed(T.failSendSms, T.errNoReadyLine))
        val text = body.trim()
        if (text.isEmpty()) return
        val key = sender.thread(peer)
        val id = client.sendSms(sender.deviceId, sender.slotSelector, peer, text)
        sending[id] = key to text
        if (key != state.thread) openThread(key)
        state = state.copy(draft = "", highlight = null)
    }

    fun deleteThreads(keys: Set<ThreadKey>): Boolean {
        val online = state.connected
        val reqId = client.deleteThreads(wire.encodeToString(keys.toList()))
        return online && reqId > 0L
    }

    fun deleteSms(seqs: Set<Long>): Boolean {
        val online = state.connected
        val reqId = client.deleteSms(seqs.toLongArray())
        return online && reqId > 0L
    }

    fun deleteCalls(seqs: Set<Long>): Boolean {
        val online = state.connected
        val reqId = client.deleteCalls(seqs.toLongArray())
        return online && reqId > 0L
    }

    fun dial(number: String, sender: ReadyLine?): Boolean {
        if (!state.connected || sender == null) {
            notice(T.failed(T.failDial, if (state.connected) T.errNoReadyLine else T.errNotConnected))
            return false
        }
        val clean = client.dialNumber(number)
        if (clean.isBlank() || clean == "+") return false
        client.dial(sender.deviceId, sender.slotSelector, clean)
        return true
    }

    companion object {
        private const val PREFS_NAME = "telrio_android"
        private const val KEY_KEEP_ALIVE = "keep_alive"

        @Volatile private var instance: TelrioStore? = null

        fun isKeepAliveEnabled(context: Context): Boolean {
            val app = context.applicationContext
            val prefOn = app.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getBoolean(KEY_KEEP_ALIVE, false)
            val unrestricted = app.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(app.packageName) == true
            return prefOn && unrestricted
        }

        fun get(context: Context): TelrioStore =
            instance ?: synchronized(this) {
                instance ?: TelrioStore(context.applicationContext as Application).also { instance = it }
            }
    }
}
