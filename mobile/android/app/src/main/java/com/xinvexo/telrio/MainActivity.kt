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
        openConversation(intent)
        setContent {
            TelrioTheme {
                Telrio(store = store, forcedTab = requestedTab, consumeForcedTab = { requestedTab = null })
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        openConversation(intent)
    }

    override fun onDestroy() {
        unregisterReceiver(InstallStatus)
        super.onDestroy()
    }

    override fun onStart() {
        super.onStart()
        store.pagesShown(true)
    }

    override fun onResume() {
        super.onResume()
        store.refreshBatteryStatus()
    }

    override fun onStop() {
        if (!isChangingConfigurations) store.pagesShown(false)
        super.onStop()
    }

    /** Opens the conversation the intent names, if it names one: a text's notification was tapped. */
    private fun openConversation(intent: Intent) {
        val peer = intent.getStringExtra(EXTRA_THREAD_PEER).orEmpty()
        if (peer.isEmpty()) return
        val line = intent.getStringExtra(EXTRA_THREAD_LINE).orEmpty()
        val seq = intent.getLongExtra(EXTRA_THREAD_SEQ, 0L).takeIf { it > 0L }
        intent.removeExtra(EXTRA_THREAD_LINE)
        intent.removeExtra(EXTRA_THREAD_PEER)
        intent.removeExtra(EXTRA_THREAD_SEQ)
        requestedTab = Tab.Messages
        store.openThread(ThreadKey(line, peer), seq)
    }

    internal companion object {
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

/**
 * The app's pages. A call is not among them: it has a page in a window of its own
 * (`CallActivity`), and here a strip above the pages that leads there.
 */
@Composable
private fun Telrio(store: TelrioStore, forcedTab: Tab?, consumeForcedTab: () -> Unit) {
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
    // A call of this client's own is told of here once its page has been before the user:
    // the pages do not change under the eyes of someone the call page is on its way to.
    val call = state.calls.activeCall?.takeIf { it.remote || it.viewId in state.callsSeen }
    val thread = state.thread
    val detail = callDetail
    val atRoot = thread == null && detail == null && device == null && !dialer
    val screens = rememberSaveableStateHolder()
    // The keypad a call was dialled on is closed behind the call's page.
    LaunchedEffect(store) {
        snapshotFlow { store.state.calls.stage?.let { it.viewId in store.state.callsSeen } == true }
            .collect { seen -> if (seen) dialer = false }
    }
    BackHandler(!atRoot) {
        when {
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
            if (call != null) CallBanner(store, call)
            val openMessageFromPhone: (ThreadKey) -> Unit = { key ->
                callDetail = null
                tab = Tab.Messages
                store.openThread(key)
            }
            val page = when {
                dialer -> "dialer"
                thread != null -> "conversation"
                detail != null -> "call_details"
                device != null -> "device"
                else -> tab.name
            }
            screens.SaveableStateProvider(page) {
                when {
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
 * Local broadcast receiver handling `PackageInstaller` status callbacks for self-updates.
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
