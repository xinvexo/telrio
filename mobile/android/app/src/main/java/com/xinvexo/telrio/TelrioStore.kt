package com.xinvexo.telrio

import android.app.Application
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.PowerManager
import android.widget.Toast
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
    private val installs = Channel<File>(Channel.CONFLATED)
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
    /** The calls the call page was last brought up for, and has not come to yet. */
    private var raised = emptySet<Long>()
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
                raise()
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

    /** A word to the user, over whichever window they have before them. */
    fun notice(message: String) {
        scope.launch { Toast.makeText(app, message, Toast.LENGTH_SHORT).show() }
    }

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

    /** The app's pages came on screen, or left it, and the conversation open among them with them. */
    fun pagesShown(value: Boolean) {
        if (value) refreshBatteryStatus()
        state = state.copy(visible = value).seeing()
        view()
        shown()
    }

    /** The call page did: the app's other window (`CallActivity`). */
    fun callShown(value: Boolean) {
        // One that leaves has been before the user, wherever the pages were meanwhile.
        state = if (value) state.copy(callShown = true).seeing()
        else state.copy(callShown = false, callsSeen = state.calls.own)
        shown()
    }

    private fun shown() {
        client.foreground(state.onScreen)
        raise()
        syncRuntime()
    }

    /**
     * Brings the call page up for a call that has become this client's own while the app is
     * on screen (`ClientState.raising`): once for the call, not once for each thing that
     * changes about it. While the app is not on screen a call that rings is announced
     * instead (`CallService`), and has its page when the user comes to the app.
     */
    private fun raise() {
        val unseen = if (state.raising) state.calls.own - state.callsSeen else emptySet()
        if (unseen.isNotEmpty() && unseen != raised) showCall()
        raised = unseen
    }

    /**
     * Tells the core which conversation the user has before them: the open one, while the
     * pages are on screen. Under the call page or a locked screen nobody reads it.
     */
    private fun view() = client.viewThread(state.thread.takeIf { state.visible })

    /** Brings the call page before the user. */
    fun showCall() {
        app.startActivity(CallActivity.intent(app))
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
        view()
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
        view()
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
        if (state.raising) return false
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
