package com.xinvexo.telrio

import android.Manifest
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import java.io.File
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext

class MainActivity : ComponentActivity() {
    private val store by lazy { TelrioStore.get(applicationContext) }
    private var requestedTab by mutableStateOf<Tab?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // A change of language makes the activity again, and with it everything it says.
        store.useLanguage(getString(R.string.language))
        ContextCompat.registerReceiver(this, InstallStatus, IntentFilter(INSTALL_STATUS), ContextCompat.RECEIVER_NOT_EXPORTED)
        handleNotificationIntent(intent)
        setContent {
            val dark = isSystemInDarkTheme()
            val theme = when {
                Build.VERSION.SDK_INT >= 31 -> if (dark) dynamicDarkColorScheme(this) else dynamicLightColorScheme(this)
                dark -> darkColorScheme()
                else -> lightColorScheme()
            }
            MaterialTheme(colorScheme = theme) {
                Telrio(
                    store = store,
                    forcedTab = requestedTab,
                    consumeForcedTab = { requestedTab = null },
                    onLockScreenVisibility = ::applyLockScreenFlags,
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleNotificationIntent(intent)
    }

    override fun onDestroy() {
        unregisterReceiver(InstallStatus)
        super.onDestroy()
    }

    override fun onStart() {
        super.onStart()
        store.foreground(true)
    }

    override fun onResume() {
        super.onResume()
        store.refreshBatteryStatus()
    }

    override fun onStop() {
        if (!isChangingConfigurations) store.foreground(false)
        super.onStop()
    }

    @Suppress("DEPRECATION")
    private fun applyLockScreenFlags(showOnLockScreen: Boolean) {
        volumeControlStream = if (showOnLockScreen) {
            android.media.AudioManager.STREAM_VOICE_CALL
        } else {
            android.media.AudioManager.USE_DEFAULT_STREAM_TYPE
        }
        setShowWhenLocked(showOnLockScreen)
        setTurnScreenOn(showOnLockScreen)
        if (showOnLockScreen) {
            window.addFlags(
                android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or
                    android.view.WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    android.view.WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON,
            )
        } else {
            window.clearFlags(
                android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or
                    android.view.WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    android.view.WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON,
            )
        }
    }

    private fun handleNotificationIntent(intent: Intent?) {
        val hasLocalCall = store.state.calls.activeCall?.let { !it.remote } == true ||
            intent?.getBooleanExtra(EXTRA_WAKE_CALL, false) == true
        if (hasLocalCall) applyLockScreenFlags(true)
        intent ?: return
        intent.removeExtra(EXTRA_WAKE_CALL)
        val answerDevice = intent.getStringExtra(EXTRA_ANSWER_DEVICE).orEmpty()
        val answerCall = intent.getStringExtra(EXTRA_ANSWER_CALL).orEmpty()
        if (answerDevice.isNotEmpty() && answerCall.isNotEmpty()) {
            intent.removeExtra(EXTRA_ANSWER_DEVICE)
            intent.removeExtra(EXTRA_ANSWER_CALL)
            store.client.answer(answerDevice, answerCall)
            return
        }
        val peer = intent.getStringExtra(EXTRA_THREAD_PEER).orEmpty()
        if (peer.isNotEmpty()) {
            val line = intent.getStringExtra(EXTRA_THREAD_LINE).orEmpty()
            val seq = intent.getLongExtra(EXTRA_THREAD_SEQ, 0L).takeIf { it > 0L }
            intent.removeExtra(EXTRA_THREAD_LINE)
            intent.removeExtra(EXTRA_THREAD_PEER)
            intent.removeExtra(EXTRA_THREAD_SEQ)
            requestedTab = Tab.Messages
            store.openThread(ThreadKey(line, peer), seq)
        }
    }

    internal companion object {
        const val EXTRA_WAKE_CALL = "wake_call"
        const val EXTRA_ANSWER_DEVICE = "answer_device"
        const val EXTRA_ANSWER_CALL = "answer_call"
        const val EXTRA_THREAD_LINE = "thread_line"
        const val EXTRA_THREAD_PEER = "thread_peer"
        const val EXTRA_THREAD_SEQ = "thread_seq"
    }
}

/** A card and a number, kept as the page that is of them is kept: across a turn of the screen. */
private val ThreadKeySaver = listSaver<ThreadKey?, String>(
    save = { key -> listOfNotNull(key?.lineIccid, key?.peerNumber) },
    restore = { saved -> saved.takeIf { it.size == 2 }?.let { (line, peer) -> ThreadKey(line, peer) } },
)

private enum class Tab(val icon: ImageVector) {
    Messages(TelrioIcons.Chat),
    Phone(Icons.Default.Phone),
    Devices(TelrioIcons.SimCard),
    Settings(Icons.Default.Settings);

    val title get() = when (this) {
        Messages -> T.tabMessages
        Phone -> T.tabPhone
        Devices -> T.tabDevices
        Settings -> T.tabSettings
    }
}

@Composable
private fun Telrio(
    store: TelrioStore,
    forcedTab: Tab?,
    consumeForcedTab: () -> Unit,
    onLockScreenVisibility: (Boolean) -> Unit,
) {
    val state = store.state
    val context = LocalContext.current
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
    LaunchedEffect(store) {
        store.alerts.collect { Toast.makeText(context, it, Toast.LENGTH_SHORT).show() }
    }
    LaunchedEffect(store) {
        store.packages.collect { install(context, it) }
    }
    var tab by rememberSaveable { mutableStateOf(Tab.Messages) }
    var dialer by rememberSaveable { mutableStateOf(false) }
    var device by rememberSaveable { mutableStateOf<String?>(null) }
    // The card and the number whose calls are looked at, when a row's page is open.
    var callDetail by rememberSaveable(stateSaver = ThreadKeySaver) { mutableStateOf<ThreadKey?>(null) }
    LaunchedEffect(forcedTab) {
        if (forcedTab != null) {
            tab = forcedTab
            dialer = false
            device = null
            callDetail = null
            consumeForcedTab()
        }
    }
    val call = state.calls.activeCall
    val hasLocalCall = call != null && !call.remote
    LaunchedEffect(hasLocalCall) { onLockScreenVisibility(hasLocalCall) }
    var minimized by rememberSaveable(call?.viewId, call?.remote) { mutableStateOf(false) }
    val fullCall = hasLocalCall && !minimized
    val thread = state.thread
    val detail = callDetail
    val atRoot = thread == null && detail == null && device == null && !dialer && !fullCall
    val screens = rememberSaveableStateHolder()
    LaunchedEffect(fullCall) { if (fullCall) dialer = false }
    BackHandler(!atRoot) {
        when {
            fullCall -> minimized = true
            dialer -> dialer = false
            thread != null -> store.closeThread()
            detail != null -> callDetail = null
            device != null -> device = null
        }
    }
    Scaffold(
        bottomBar = {
            if (atRoot) NavigationBar {
                for (item in Tab.entries) {
                    NavigationBarItem(
                        selected = item == tab,
                        onClick = { tab = item },
                        icon = {
                            BadgedBox(badge = {
                                when {
                                    item == Tab.Messages && state.unread > 0 -> Badge { Text(state.unread.toString()) }
                                    item == Tab.Devices && state.projections.values.any { it.software.newer != null } -> Badge()
                                    item == Tab.Settings &&
                                        (state.app.newer != null || state.connection.software?.newer != null) -> Badge()
                                }
                            }) {
                                Icon(item.icon, if (item == Tab.Messages && state.unread > 0) T.unread.fill("n" to state.unread) else null)
                            }
                        },
                        label = { Text(item.title) },
                    )
                }
            }
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
            if (call != null && !fullCall) CallBanner(store, call) { minimized = false }
            val openMessageFromPhone: (ThreadKey) -> Unit = { key ->
                callDetail = null
                tab = Tab.Messages
                store.openThread(key)
            }
            val page = when {
                fullCall -> "call"
                dialer -> "dialer"
                thread != null -> "conversation"
                detail != null -> "call_details"
                device != null -> "device"
                else -> tab.name
            }
            screens.SaveableStateProvider(page) {
                when {
                    fullCall -> InCall(store, call) { minimized = true }
                    dialer -> Dialer(store) { dialer = false }
                    thread != null -> ConversationView(store, thread)
                    detail != null -> CallDetails(
                        store = store,
                        key = detail,
                        back = { callDetail = null },
                        openMessage = openMessageFromPhone,
                    )
                    device != null -> DeviceDetails(store, device.orEmpty()) { device = null }
                    tab == Tab.Messages -> Messages(store)
                    tab == Tab.Phone -> Phone(
                        store = store,
                        showDialer = { dialer = true },
                        openDetail = { callDetail = it },
                        openMessage = openMessageFromPhone,
                    )
                    tab == Tab.Devices -> Devices(store, open = { id -> device = id }, openSettings = { tab = Tab.Settings })
                    else -> state.prefs?.let { Settings(store, it) }
                }
            }
        }
    }
}

private const val INSTALL_STATUS = "com.xinvexo.telrio.INSTALL_STATUS"

/**
 * Hands the system the package of a newer release to put in this app's place. What the
 * system makes of it comes back to `InstallStatus`: first that it wants the user's word,
 * which its own page asks for.
 */
private fun install(context: Context, apk: File) {
    runCatching {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        installer.openSession(installer.createSession(params)).use { session ->
            session.openWrite("telrio", 0, apk.length()).use { out ->
                apk.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
            val status = Intent(INSTALL_STATUS).setPackage(context.packageName)
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            session.commit(PendingIntent.getBroadcast(context, 0, status, flags).intentSender)
        }
    }.onFailure { Toast.makeText(context, it.message, Toast.LENGTH_LONG).show() }
}

/**
 * What the system says of a package it was handed. Heard by the activity while it is there,
 * and from this app alone: what it is told to open is the system's page, on the system's
 * word and nobody else's.
 */
private object InstallStatus : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION ->
                IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
                    ?.let { context.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> {}
            else -> {
                val why = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                Toast.makeText(context, why, Toast.LENGTH_LONG).show()
            }
        }
    }
}
