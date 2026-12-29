@file:OptIn(ExperimentalMaterial3Api::class)

package com.xinvexo.telrio

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

internal object TelrioIcons {
    private fun icon(name: String, autoMirror: Boolean = false, build: PathBuilder.() -> Unit): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
            autoMirror = autoMirror,
        ).addPath(
            pathData = PathBuilder().apply(build).nodes,
            fill = SolidColor(Color.Black),
        ).build()

    val Chat: ImageVector = icon("Chat", autoMirror = true) {
        moveTo(20f, 2f); horizontalLineTo(4f)
        curveTo(2.9f, 2f, 2f, 2.9f, 2f, 4f); verticalLineTo(22f)
        lineTo(6f, 18f); horizontalLineTo(20f)
        curveTo(21.1f, 18f, 22f, 17.1f, 22f, 16f); verticalLineTo(4f)
        curveTo(22f, 2.9f, 21.1f, 2f, 20f, 2f); close()
    }

    val ContentCopy: ImageVector = icon("ContentCopy") {
        moveTo(16f, 1f); horizontalLineTo(4f)
        curveTo(2.9f, 1f, 2f, 1.9f, 2f, 3f); verticalLineTo(17f)
        horizontalLineTo(4f); verticalLineTo(3f); horizontalLineTo(16f); verticalLineTo(1f); close()
        moveTo(19f, 5f); horizontalLineTo(8f)
        curveTo(6.9f, 5f, 6f, 5.9f, 6f, 7f); verticalLineTo(21f)
        curveTo(6f, 22.1f, 6.9f, 23f, 8f, 23f); horizontalLineTo(19f)
        curveTo(20.1f, 23f, 21f, 22.1f, 21f, 21f); verticalLineTo(7f)
        curveTo(21f, 5.9f, 20.1f, 5f, 19f, 5f); close()
        moveTo(19f, 21f); horizontalLineTo(8f); verticalLineTo(7f); horizontalLineTo(19f); verticalLineTo(21f); close()
    }

    val SimCard: ImageVector = icon("SimCard") {
        moveTo(20f, 4f)
        curveTo(20f, 2.9f, 19.1f, 2f, 18f, 2f)
        horizontalLineTo(10f); lineTo(4f, 8f); verticalLineTo(20f)
        curveTo(4f, 21.1f, 4.9f, 22f, 6f, 22f)
        horizontalLineTo(18f)
        curveTo(19.1f, 22f, 20f, 21.1f, 20f, 20f)
        verticalLineTo(4f); close()
        moveTo(9f, 19f); horizontalLineTo(7f); verticalLineTo(17f); horizontalLineTo(9f); verticalLineTo(19f); close()
        moveTo(17f, 19f); horizontalLineTo(15f); verticalLineTo(17f); horizontalLineTo(17f); verticalLineTo(19f); close()
        moveTo(9f, 15f); horizontalLineTo(7f); verticalLineTo(11f); horizontalLineTo(9f); verticalLineTo(15f); close()
        moveTo(13f, 19f); horizontalLineTo(11f); verticalLineTo(15f); horizontalLineTo(13f); verticalLineTo(19f); close()
        moveTo(13f, 13f); horizontalLineTo(11f); verticalLineTo(11f); horizontalLineTo(13f); verticalLineTo(13f); close()
        moveTo(17f, 15f); horizontalLineTo(15f); verticalLineTo(11f); horizontalLineTo(17f); verticalLineTo(15f); close()
    }

    val CallMade: ImageVector = icon("CallMade", autoMirror = true) {
        moveTo(9f, 5f); verticalLineTo(7f); horizontalLineTo(15.59f)
        lineTo(4f, 18.59f); lineTo(5.41f, 20f); lineTo(17f, 8.41f)
        verticalLineTo(15f); horizontalLineTo(19f); verticalLineTo(5f); close()
    }

    val CallReceived: ImageVector = icon("CallReceived", autoMirror = true) {
        moveTo(20f, 5.41f); lineTo(18.59f, 4f); lineTo(7f, 15.59f)
        verticalLineTo(9f); horizontalLineTo(5f); verticalLineTo(19f)
        horizontalLineTo(15f); verticalLineTo(17f); horizontalLineTo(8.41f); close()
    }

    val Dialpad: ImageVector = icon("Dialpad") {
        for ((x, y) in listOf(6f to 3f, 12f to 3f, 18f to 3f, 6f to 9f, 12f to 9f, 18f to 9f, 6f to 15f, 12f to 15f, 18f to 15f, 12f to 21f)) {
            moveTo(x, y - 2f)
            arcTo(2f, 2f, 0f, true, true, x, y + 2f)
            arcTo(2f, 2f, 0f, true, true, x, y - 2f)
            close()
        }
    }

    val Backspace: ImageVector = icon("Backspace", autoMirror = true) {
        moveTo(22f, 3f); horizontalLineTo(7f)
        curveTo(6.31f, 3f, 5.77f, 3.35f, 5.41f, 3.88f); lineTo(0f, 12f)
        lineTo(5.41f, 20.11f); curveTo(5.77f, 20.64f, 6.31f, 21f, 7f, 21f); horizontalLineTo(22f)
        curveTo(23.1f, 21f, 24f, 20.1f, 24f, 19f); verticalLineTo(5f)
        curveTo(24f, 3.9f, 23.1f, 3f, 22f, 3f); close()
        moveTo(19f, 15.59f); lineTo(17.59f, 17f); lineTo(14f, 13.41f)
        lineTo(10.41f, 17f); lineTo(9f, 15.59f); lineTo(12.59f, 12f)
        lineTo(9f, 8.41f); lineTo(10.41f, 7f); lineTo(14f, 10.59f)
        lineTo(17.59f, 7f); lineTo(19f, 8.41f); lineTo(15.41f, 12f); close()
    }

    val CallEnd: ImageVector = icon("CallEnd") {
        moveTo(12f, 9f); curveTo(10.4f, 9f, 8.85f, 9.25f, 7.4f, 9.72f); verticalLineTo(12.82f)
        curveTo(7.4f, 13.21f, 7.17f, 13.56f, 6.84f, 13.72f)
        curveTo(5.86f, 14.21f, 4.97f, 14.84f, 4.17f, 15.57f)
        curveTo(3.99f, 15.75f, 3.75f, 15.86f, 3.47f, 15.86f)
        curveTo(3.19f, 15.86f, 2.94f, 15.75f, 2.76f, 15.57f); lineTo(0.28f, 13.09f)
        curveTo(0.1f, 12.91f, 0f, 12.66f, 0f, 12.38f)
        curveTo(0f, 12.1f, 0.1f, 11.85f, 0.28f, 11.67f)
        curveTo(3.34f, 8.78f, 7.46f, 7f, 12f, 7f); reflectiveCurveTo(20.66f, 8.78f, 23.72f, 11.67f)
        curveTo(23.9f, 11.85f, 24f, 12.1f, 24f, 12.38f)
        curveTo(24f, 12.66f, 23.9f, 12.91f, 23.72f, 13.09f); lineTo(21.24f, 15.57f)
        curveTo(21.06f, 15.75f, 20.81f, 15.86f, 20.53f, 15.86f)
        curveTo(20.25f, 15.86f, 20.01f, 15.75f, 19.82f, 15.57f)
        curveTo(19.03f, 14.83f, 18.13f, 14.21f, 17.15f, 13.72f)
        curveTo(16.82f, 13.56f, 16.59f, 13.22f, 16.59f, 12.82f); verticalLineTo(9.72f)
        curveTo(15.15f, 9.25f, 13.6f, 9f, 12f, 9f); close()
    }

    val Mic: ImageVector = icon("Mic") {
        moveTo(12f, 14f); curveTo(13.66f, 14f, 15f, 12.66f, 15f, 11f); verticalLineTo(5f)
        curveTo(15f, 3.34f, 13.66f, 2f, 12f, 2f); reflectiveCurveTo(9f, 3.34f, 9f, 5f); verticalLineTo(11f)
        curveTo(9f, 12.66f, 10.34f, 14f, 12f, 14f); close()
        moveTo(17f, 11f); curveTo(17f, 13.76f, 14.76f, 16f, 12f, 16f); reflectiveCurveTo(7f, 13.76f, 7f, 11f)
        horizontalLineTo(5f); curveTo(5f, 14.53f, 7.61f, 17.43f, 11f, 17.92f); verticalLineTo(21f)
        horizontalLineTo(13f); verticalLineTo(17.92f)
        curveTo(16.39f, 17.43f, 19f, 14.53f, 19f, 11f); horizontalLineTo(17f); close()
    }

    val MicOff: ImageVector = icon("MicOff") {
        moveTo(19f, 11f); horizontalLineTo(17.3f)
        curveTo(17.3f, 11.74f, 17.14f, 12.43f, 16.87f, 13.05f); lineTo(18.1f, 14.28f)
        curveTo(18.66f, 13.3f, 19f, 12.19f, 19f, 11f); close()
        moveTo(14.98f, 11.17f); curveTo(14.98f, 11.11f, 15f, 11.06f, 15f, 11f); verticalLineTo(5f)
        curveTo(15f, 3.34f, 13.66f, 2f, 12f, 2f); reflectiveCurveTo(9f, 3.34f, 9f, 5f)
        verticalLineTo(5.18f); lineTo(14.98f, 11.17f); close()
        moveTo(4.27f, 3f); lineTo(3f, 4.27f); lineTo(9.01f, 10.28f); verticalLineTo(11f)
        curveTo(9.01f, 12.66f, 10.34f, 14f, 12f, 14f)
        curveTo(12.22f, 14f, 12.44f, 13.97f, 12.65f, 13.92f); lineTo(14.31f, 15.58f)
        curveTo(13.6f, 15.91f, 12.81f, 16.1f, 12f, 16.1f)
        curveTo(9.24f, 16.1f, 6.7f, 14f, 6.7f, 11f); horizontalLineTo(5f)
        curveTo(5f, 14.41f, 7.72f, 17.23f, 11f, 17.72f); verticalLineTo(21f)
        horizontalLineTo(13f); verticalLineTo(17.72f)
        curveTo(13.91f, 17.59f, 14.77f, 17.27f, 15.54f, 16.82f)
        lineTo(19.73f, 21f); lineTo(21f, 19.73f); lineTo(4.27f, 3f); close()
    }

    val VolumeUp: ImageVector = icon("VolumeUp", autoMirror = true) {
        moveTo(3f, 9f); verticalLineTo(15f); horizontalLineTo(7f)
        lineTo(12f, 20f); verticalLineTo(4f); lineTo(7f, 9f); horizontalLineTo(3f); close()
        moveTo(16.5f, 12f); curveTo(16.5f, 10.23f, 15.48f, 8.71f, 14f, 7.97f); verticalLineTo(16.02f)
        curveTo(15.48f, 15.29f, 16.5f, 13.77f, 16.5f, 12f); close()
        moveTo(14f, 3.23f); verticalLineTo(5.29f)
        curveTo(16.89f, 6.15f, 19f, 8.83f, 19f, 12f); reflectiveCurveTo(16.89f, 17.85f, 14f, 18.71f)
        verticalLineTo(20.77f); curveTo(18.01f, 19.86f, 21f, 16.28f, 21f, 12f)
        reflectiveCurveTo(18.01f, 4.14f, 14f, 3.23f); close()
    }

    val QrCode: ImageVector = icon("QrCode") {
        moveTo(3f, 11f); horizontalLineTo(11f); verticalLineTo(3f); horizontalLineTo(3f); verticalLineTo(11f); close()
        moveTo(5f, 5f); horizontalLineTo(9f); verticalLineTo(9f); horizontalLineTo(5f); verticalLineTo(5f); close()
        moveTo(3f, 21f); horizontalLineTo(11f); verticalLineTo(13f); horizontalLineTo(3f); verticalLineTo(21f); close()
        moveTo(5f, 15f); horizontalLineTo(9f); verticalLineTo(19f); horizontalLineTo(5f); verticalLineTo(15f); close()
        moveTo(13f, 3f); verticalLineTo(11f); horizontalLineTo(21f); verticalLineTo(3f); horizontalLineTo(13f); close()
        moveTo(19f, 9f); horizontalLineTo(15f); verticalLineTo(5f); horizontalLineTo(19f); verticalLineTo(9f); close()
        moveTo(13f, 13f); horizontalLineTo(15f); verticalLineTo(15f); horizontalLineTo(13f); verticalLineTo(13f); close()
        moveTo(15f, 15f); horizontalLineTo(17f); verticalLineTo(17f); horizontalLineTo(15f); verticalLineTo(15f); close()
        moveTo(13f, 17f); horizontalLineTo(15f); verticalLineTo(19f); horizontalLineTo(13f); verticalLineTo(17f); close()
        moveTo(17f, 13f); horizontalLineTo(19f); verticalLineTo(15f); horizontalLineTo(17f); verticalLineTo(13f); close()
        moveTo(19f, 15f); horizontalLineTo(21f); verticalLineTo(17f); horizontalLineTo(19f); verticalLineTo(15f); close()
        moveTo(17f, 17f); horizontalLineTo(19f); verticalLineTo(19f); horizontalLineTo(17f); verticalLineTo(17f); close()
        moveTo(15f, 19f); horizontalLineTo(17f); verticalLineTo(21f); horizontalLineTo(15f); verticalLineTo(19f); close()
        moveTo(19f, 19f); horizontalLineTo(21f); verticalLineTo(21f); horizontalLineTo(19f); verticalLineTo(19f); close()
    }

    val FlashlightOn: ImageVector = icon("FlashlightOn") {
        moveTo(6f, 2f); horizontalLineTo(18f); verticalLineTo(5f); horizontalLineTo(6f); verticalLineTo(2f); close()
        moveTo(6f, 7f); lineTo(9f, 11f); verticalLineTo(22f); horizontalLineTo(15f); verticalLineTo(11f)
        lineTo(18f, 7f); horizontalLineTo(6f); close()
        moveTo(12f, 15.5f)
        arcTo(1.5f, 1.5f, 0f, true, true, 12f, 12.5f)
        arcTo(1.5f, 1.5f, 0f, true, true, 12f, 15.5f); close()
    }

    val FlashlightOff: ImageVector = icon("FlashlightOff") {
        moveTo(18f, 5f); verticalLineTo(2f); horizontalLineTo(6f); verticalLineTo(3.17f); lineTo(7.83f, 5f); close()
        moveTo(16f, 11f); lineTo(18f, 7f); horizontalLineTo(9.83f); lineTo(15f, 12.17f); close()
        moveTo(2.81f, 2.81f); lineTo(1.39f, 4.22f); lineTo(9f, 11.83f); verticalLineTo(22f)
        horizontalLineTo(15f); verticalLineTo(17.83f); lineTo(19.78f, 22.61f); lineTo(21.19f, 21.19f); close()
    }

    val Photo: ImageVector = icon("Photo") {
        moveTo(21f, 19f); verticalLineTo(5f)
        curveTo(21f, 3.9f, 20.1f, 3f, 19f, 3f); horizontalLineTo(5f)
        curveTo(3.9f, 3f, 3f, 3.9f, 3f, 5f); verticalLineTo(19f)
        curveTo(3f, 20.1f, 3.9f, 21f, 5f, 21f); horizontalLineTo(19f)
        curveTo(20.1f, 21f, 21f, 20.1f, 21f, 19f); close()
        moveTo(8.5f, 13.5f); lineTo(11f, 16.51f); lineTo(14.5f, 12f)
        lineTo(19f, 18f); horizontalLineTo(5f); lineTo(8.5f, 13.5f); close()
    }

    val Keyboard: ImageVector = icon("Keyboard") {
        moveTo(20f, 5f); horizontalLineTo(4f)
        curveTo(2.9f, 5f, 2f, 5.9f, 2f, 7f); verticalLineTo(17f)
        curveTo(2f, 18.1f, 2.9f, 19f, 4f, 19f); horizontalLineTo(20f)
        curveTo(21.1f, 19f, 22f, 18.1f, 22f, 17f); verticalLineTo(7f)
        curveTo(22f, 5.9f, 21.1f, 5f, 20f, 5f); close()
        moveTo(11f, 8f); horizontalLineTo(13f); verticalLineTo(10f); horizontalLineTo(11f); close()
        moveTo(11f, 11f); horizontalLineTo(13f); verticalLineTo(13f); horizontalLineTo(11f); close()
        moveTo(8f, 8f); horizontalLineTo(10f); verticalLineTo(10f); horizontalLineTo(8f); close()
        moveTo(8f, 11f); horizontalLineTo(10f); verticalLineTo(13f); horizontalLineTo(8f); close()
        moveTo(5f, 11f); horizontalLineTo(7f); verticalLineTo(13f); horizontalLineTo(5f); close()
        moveTo(5f, 8f); horizontalLineTo(7f); verticalLineTo(10f); horizontalLineTo(5f); close()
        moveTo(8f, 14f); horizontalLineTo(16f); verticalLineTo(16f); horizontalLineTo(8f); close()
        moveTo(14f, 11f); horizontalLineTo(16f); verticalLineTo(13f); horizontalLineTo(14f); close()
        moveTo(14f, 8f); horizontalLineTo(16f); verticalLineTo(10f); horizontalLineTo(14f); close()
        moveTo(17f, 11f); horizontalLineTo(19f); verticalLineTo(13f); horizontalLineTo(17f); close()
        moveTo(17f, 8f); horizontalLineTo(19f); verticalLineTo(10f); horizontalLineTo(17f); close()
    }
}

/** The colours of the app's windows: the system's own where it has them, light or dark as it is. */
@Composable
internal fun TelrioTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = isSystemInDarkTheme()
    val colors = when {
        Build.VERSION.SDK_INT >= 31 -> if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = colors, content = content)
}

@Composable
internal fun Header(title: String, back: (() -> Unit)? = null, actions: @Composable RowScope.() -> Unit = {}) {
    TopAppBar(
        title = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
        navigationIcon = { if (back != null) IconAction(Icons.AutoMirrored.Filled.ArrowBack, T.back, back) },
        actions = actions,
        windowInsets = WindowInsets(0),
    )
}

@Composable
internal fun IconAction(icon: ImageVector, label: String, action: () -> Unit) {
    IconButton(onClick = action) { Icon(icon, label) }
}

@Composable
internal fun EmptyList(icon: ImageVector, label: String) {
    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically)) {
        Icon(icon, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(label, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
internal fun LineMenu(
    state: ClientState,
    sender: ReadyLine?,
    select: (ReadyLine) -> Unit,
    title: String? = null,
    offlineLabel: String = "",
) {
    var expanded by remember { mutableStateOf(false) }
    val lines = state.lines
    val canChoose = lines.size > 1 || (sender == null && lines.isNotEmpty())
    val label = (if (title != null) sender?.pill else sender?.dialerPill)
        ?: if (offlineLabel.isNotEmpty()) "$offlineLabel · ${T.offline}" else T.noReadyLine
    Box {
        TextButton(onClick = { expanded = true }, enabled = canChoose,
            colors = ButtonDefaults.textButtonColors(disabledContentColor = MaterialTheme.colorScheme.onSurface)) {
            Column(Modifier.weight(1f, fill = false)) {
                if (title != null) Text(title, style = MaterialTheme.typography.titleMedium, maxLines = 1)
                Text(
                    label,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (sender != null) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (canChoose) Icon(Icons.Default.ArrowDropDown, T.chooseLine)
        }
        DropdownMenu(expanded, onDismissRequest = { expanded = false }) {
            for (line in lines) {
                DropdownMenuItem(
                    text = {
                        Column {
                            Text(line.menuTitle)
                            Text(line.menuSubtitle, style = MaterialTheme.typography.bodySmall)
                        }
                    },
                    trailingIcon = { if (sender == line) Icon(Icons.Default.Check, T.chosen) },
                    onClick = { expanded = false; select(line) },
                )
            }
        }
    }
}

internal class Selection<Key> {
    var active by mutableStateOf(false)
        private set
    var keys by mutableStateOf(emptySet<Key>())
        private set
    var deleting by mutableStateOf(emptySet<Key>())

    fun start() { active = true }

    fun toggle(key: Key) = toggle(setOf(key))

    /** What is selected as one (the calls of a row): all of it, or none of it when all of it is. */
    fun toggle(some: Set<Key>) {
        active = true
        keys = if (keys.containsAll(some)) keys - some else keys + some
    }

    fun all(visible: Set<Key>) { keys = if (keys.containsAll(visible)) emptySet() else visible }

    fun finish() {
        active = false
        keys = emptySet()
        deleting = emptySet()
    }
}

@Composable
internal fun <Key> Selection<Key>.Toolbar(visible: Set<Key>) {
    BackHandler(onBack = ::finish)
    val selected = keys.intersect(visible)
    TopAppBar(
        title = { Text(T.selectedCount.fill("n" to selected.size)) },
        navigationIcon = { IconAction(Icons.Default.Close, T.done, ::finish) },
        actions = {
            TextButton(onClick = { all(visible) }) { Text(if (selected.size == visible.size) T.deselectAll else T.selectAll) }
            IconButton(onClick = { deleting = selected }, enabled = selected.isNotEmpty()) { Icon(Icons.Default.Delete, T.delete) }
        },
        windowInsets = WindowInsets(0),
    )
}

/** What a selection is of, for what is asked before it is deleted. */
internal enum class Deleting { Threads, Messages, Calls }

@Composable
internal fun <Key> Selection<Key>.ConfirmDelete(what: Deleting, delete: (Set<Key>) -> Boolean) {
    if (deleting.isEmpty()) return
    val n = deleting.size
    val (title, confirm) = when (what) {
        Deleting.Threads -> {
            val peer = (deleting.singleOrNull() as? ThreadKey)?.peerNumber
            if (peer != null) T.deleteThreadTitle.fill("peer" to peer) to T.deleteThreadConfirm
            else T.deleteThreadsTitle.fill("n" to n) to T.deleteThreadsConfirm.fill("n" to n)
        }
        Deleting.Messages ->
            if (n == 1) T.deleteSmsTitle to T.deleteSmsConfirm
            else T.deleteSmsTitleN.fill("n" to n) to T.deleteSmsConfirmN.fill("n" to n)
        Deleting.Calls ->
            if (n == 1) T.deleteCallTitle to T.deleteCallConfirm
            else T.deleteCallsTitle.fill("n" to n) to T.deleteCallsConfirm.fill("n" to n)
    }
    AlertDialog(
        onDismissRequest = { deleting = emptySet() },
        title = { Text(title) },
        text = { Text(if (what == Deleting.Threads) T.deleteThreadsNote else T.deleteNote) },
        dismissButton = { TextButton(onClick = { deleting = emptySet() }) { Text(T.cancel) } },
        confirmButton = {
            TextButton(onClick = {
                if (delete(deleting)) finish() else deleting = emptySet()
            }) { Text(confirm, color = MaterialTheme.colorScheme.error) }
        },
    )
}

internal fun copySensitiveText(context: Context, value: String) {
    val clip = ClipData.newPlainText("Telrio", value)
    clip.description.extras = PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    }
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
}
