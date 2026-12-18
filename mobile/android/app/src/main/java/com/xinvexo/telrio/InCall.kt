package com.xinvexo.telrio

import android.Manifest
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

internal fun duration(seconds: Long) = "%02d:%02d".format(seconds / 60, seconds % 60)

@Composable
private fun callStatus(call: Call): String {
    if (call.incoming) return T.callIncoming
    if (call.phase == "ringing") return T.callRinging
    if (call.phase != "active") return T.callDialing
    val time by produceState(
        initialValue = (System.currentTimeMillis() / 1000 - call.startedUnixSec).coerceAtLeast(0),
        key1 = call.startedUnixSec,
    ) {
        while (true) {
            value = (System.currentTimeMillis() / 1000 - call.startedUnixSec).coerceAtLeast(0)
            delay(1000)
        }
    }
    return duration(time)
}

@Composable
private fun CallStatusText(
    call: Call,
    style: TextStyle,
    prefix: String = "",
    suffix: String = "",
) {
    Text(
        text = prefix + callStatus(call) + suffix,
        style = style.copy(fontFeatureSettings = "tnum"),
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
    )
}

/** A call, as the app's pages show it: in a strip above them, which leads to the call page. */
@Composable
internal fun CallBanner(store: TelrioStore, call: Call) {
    val client = store.client
    val prefix = when {
        call.claimedByOther != null -> "${T.callOn.fill("owner" to call.claimedByOther)} · "
        call.unclaimedActive -> "${T.callHeld} · "
        else -> ""
    }
    Surface(
        color = if (call.unclaimedActive) MaterialTheme.colorScheme.tertiaryContainer
        else MaterialTheme.colorScheme.primaryContainer,
        modifier = if (!call.remote) Modifier.clickable(onClick = store::showCall) else Modifier,
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(call.peerNumber, maxLines = 1, overflow = TextOverflow.Ellipsis)
                CallStatusText(call, MaterialTheme.typography.labelMedium, prefix = prefix, suffix = call.voicelessNote)
            }
            TextButton(onClick = {
                if (call.remote) client.takeover(call.deviceId, call.callId) else store.showCall()
            }) { Text(if (call.remote) T.takeOver else T.returnToCall) }
            if (call.claimedByOther == null) {
                IconButton(onClick = { client.hangup(call.deviceId, call.callId) }) {
                    Icon(TelrioIcons.CallEnd, T.hangUp, tint = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

@Composable
internal fun InCall(store: TelrioStore, call: Call, minimize: () -> Unit) {
    val state = store.state
    val client = store.client
    val context = LocalContext.current
    var keypad by remember(call.viewId) { mutableStateOf(false) }
    var permitted by remember { mutableStateOf(context.canRecord()) }
    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        permitted = granted
        store.syncRuntime()
        if (!granted) store.notice(T.micListenOnly)
    }
    LaunchedEffect(call.incoming, state.callShown) {
        permitted = context.canRecord()
        if (!call.incoming && state.callShown && !permitted) {
            permission.launch(Manifest.permission.RECORD_AUDIO)
        }
    }
    BackHandler(keypad) { keypad = false }
    Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        IconAction(Icons.Default.KeyboardArrowDown, T.minimize, minimize)
        Spacer(Modifier.weight(1f))
        if (call.lineLabel.isNotEmpty()) {
            Surface(shape = CircleShape, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
                Text(call.lineLabel, Modifier.padding(horizontal = 12.dp, vertical = 6.dp), style = MaterialTheme.typography.labelLarge)
            }
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(20.dp)) {
        for (other in state.calls.liveCalls.filter { !it.remote && it != call }) {
            SecondaryCall(store, call, other)
        }
        Spacer(Modifier.weight(1f))
        Text(call.peerNumber, style = MaterialTheme.typography.headlineLarge)
        val quality = if (call.phase == "active" && call.sampleRate.contains("16000")) " · HD" else ""
        CallStatusText(call, MaterialTheme.typography.titleMedium, suffix = quality + call.pathNote)
        Spacer(Modifier.weight(1f))
        if (keypad) {
            Keypad { client.dtmf(call.deviceId, call.callId, it.code) }
            TextButton(onClick = { keypad = false }) { Text(T.hideKeypad) }
        } else if (!call.incoming) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                CallToggle(if (call.muted || !permitted) TelrioIcons.MicOff else TelrioIcons.Mic,
                    if (permitted) T.mute else T.micEnable, call.muted) {
                    if (permitted) client.mute(!call.muted) else permission.launch(Manifest.permission.RECORD_AUDIO)
                }
                CallToggle(TelrioIcons.Dialpad, T.keypad, false) { keypad = true }
                CallToggle(TelrioIcons.VolumeUp, if (state.speaker) T.speaker else T.earpiece, state.speaker, store::toggleSpeaker)
            }
        }
        Row(Modifier.fillMaxWidth().padding(vertical = 24.dp), horizontalArrangement = Arrangement.SpaceEvenly) {
            if (call.incoming) {
                FilledIconButton(
                    onClick = {
                        if (!context.canRecord()) permission.launch(Manifest.permission.RECORD_AUDIO)
                        client.answer(call.deviceId, call.callId)
                    },
                    modifier = Modifier.size(72.dp),
                ) {
                    Icon(Icons.Default.Phone, T.answer, Modifier.size(32.dp))
                }
            }
            FilledIconButton(onClick = { client.hangup(call.deviceId, call.callId) }, modifier = Modifier.size(72.dp),
                colors = IconButtonDefaults.filledIconButtonColors(containerColor = MaterialTheme.colorScheme.error)) {
                Icon(TelrioIcons.CallEnd, if (call.incoming) T.decline else T.hangUp, Modifier.size(32.dp))
            }
        }
    }
}

@Composable
private fun CallToggle(icon: ImageVector, title: String, checked: Boolean, action: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        FilledTonalIconToggleButton(checked, onCheckedChange = { action() }, modifier = Modifier.size(64.dp)) {
            Icon(icon, title)
        }
        Text(title, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
private fun SecondaryCall(store: TelrioStore, current: Call, other: Call) {
    val client = store.client
    val ownNumbers = store.state.lines.map(ReadyLine::number).filter(String::isNotEmpty)
    val selfCall = current.peerNumber in ownNumbers || other.peerNumber in ownNumbers ||
        current.lineNumber.isNotEmpty() && current.lineNumber == other.peerNumber ||
        other.lineNumber.isNotEmpty() && other.lineNumber == current.peerNumber
    val status = when {
        !other.incoming -> T.onHoldFor.fill("time" to callStatus(other))
        selfCall -> T.callBetweenOwnLines
        else -> T.callWaiting
    }
    ElevatedCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text("${other.lineLabel} · $status")
            Text(other.peerNumber, style = MaterialTheme.typography.titleMedium)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                TextButton(onClick = { client.hangup(other.deviceId, other.callId) }) {
                    Text(if (other.incoming) T.decline else T.hangUp, color = MaterialTheme.colorScheme.error)
                }
                if (other.incoming) {
                    if (!selfCall) TextButton(onClick = {
                        client.hangup(current.deviceId, current.callId)
                        client.answer(other.deviceId, other.callId)
                    }) { Text(T.endAndAnswer) }
                    TextButton(onClick = { client.answer(other.deviceId, other.callId) }) {
                        Text(if (selfCall) T.answer else T.holdAndAnswer)
                    }
                } else TextButton(onClick = { client.focus(other.deviceId, other.callId) }) { Text(T.switchTo) }
            }
        }
    }
}
