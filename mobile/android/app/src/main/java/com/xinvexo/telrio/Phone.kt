package com.xinvexo.telrio

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.DpOffset
import androidx.compose.ui.unit.dp

private enum class CallMenuStage { Root, Message, Dial }

/** Which way a call went, as a small mark: out, in, or in and not answered. */
@Composable
private fun CallKindMark(kind: CallKind) {
    // Green for a call that was made: a colour the theme has no name for.
    val made = if (isSystemInDarkTheme()) Color(0xFF30D158) else Color(0xFF248A3D)
    Icon(
        imageVector = if (kind == CallKind.Outbound) TelrioIcons.CallMade else TelrioIcons.CallReceived,
        contentDescription = null,
        modifier = Modifier.size(14.dp),
        tint = when (kind) {
            CallKind.Missed -> MaterialTheme.colorScheme.error
            CallKind.Outbound -> made
            CallKind.Inbound -> MaterialTheme.colorScheme.onSurfaceVariant
        },
    )
}

@Composable
internal fun Phone(
    store: TelrioStore,
    showDialer: () -> Unit,
    openDetail: (ThreadKey) -> Unit,
    openMessage: (ThreadKey) -> Unit,
) {
    val state = store.state
    var missedOnly by rememberSaveable { mutableStateOf(false) }
    // The calls selected: a row is, when all of its calls are.
    val selection = remember { Selection<Long>() }
    val groups = if (missedOnly) state.callGroups.missed else state.callGroups.all
    if (selection.active) selection.Toolbar(remember(groups) { groups.flatMapTo(HashSet(), CallGroup::seqs) })
    else Header(T.recents) {
        if (groups.isNotEmpty()) TextButton(onClick = selection::start) { Text(T.select) }
        if (state.callGroups.all.isNotEmpty() || missedOnly) {
            TextButton(onClick = { missedOnly = !missedOnly }) { Text(if (missedOnly) T.filterAll else T.missedOnly) }
        }
    }
    Box(Modifier.fillMaxSize()) {
        if (groups.isEmpty()) EmptyList(Icons.Default.Phone, if (missedOnly) T.noMissedCalls else T.noCalls)
        LazyColumn(contentPadding = PaddingValues(top = 4.dp, bottom = 92.dp)) {
            items(groups, key = CallGroup::id, contentType = { "call_group" }) { group ->
                CallGroupRow(store, state, group, selection, openDetail, openMessage)
            }
        }
        if (!selection.active) FloatingActionButton(
            onClick = showDialer, modifier = Modifier.align(Alignment.BottomEnd).padding(20.dp),
        ) { Icon(TelrioIcons.Dialpad, T.openKeypad) }
    }
    selection.ConfirmDelete(Deleting.Calls, store::deleteCalls)
}

/**
 * A row: the number, then which way its newest calls went (three of them at the most), how
 * many there are when there is more than one, and the card.
 */
@Composable
private fun CallGroupRow(
    store: TelrioStore,
    state: ClientState,
    group: CallGroup,
    selection: Selection<Long>,
    openDetail: (ThreadKey) -> Unit,
    openMessage: (ThreadKey) -> Unit,
) {
    val density = LocalDensity.current
    var open by remember { mutableStateOf(false) }
    var stage by remember { mutableStateOf(CallMenuStage.Root) }
    var pressX by remember { mutableFloatStateOf(0f) }
    val newest = group.calls.first()
    val seqs = group.seqs
    val rowBg by animateColorAsState(
        targetValue = if (open) MaterialTheme.colorScheme.surfaceContainerHighest else Color.Transparent,
        animationSpec = tween(durationMillis = 140),
        label = "callRowBg",
    )
    Box(Modifier.padding(horizontal = 8.dp, vertical = 1.dp)) {
        ListItem(
            colors = ListItemDefaults.colors(containerColor = rowBg),
            modifier = Modifier
                .clip(MaterialTheme.shapes.large)
                .pointerInput(Unit) {
                    awaitEachGesture {
                        pressX = awaitFirstDown(requireUnconsumed = false).position.x
                    }
                }
                .combinedClickable(
                    onLongClick = {
                        if (selection.active) {
                            selection.toggle(seqs)
                        } else {
                            stage = CallMenuStage.Root
                            open = true
                        }
                    },
                    onClick = {
                        if (selection.active) selection.toggle(seqs)
                        else store.dial(group.peerNumber, state.senderFor(group.lineKey))
                    },
                ),
            leadingContent = if (selection.active) {
                { Checkbox(selection.keys.containsAll(seqs), null) }
            } else null,
            headlineContent = {
                Text(
                    group.peerNumber,
                    color = if (newest.kind == CallKind.Missed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            },
            supportingContent = {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    group.calls.take(3).forEach { CallKindMark(it.kind) }
                    Text(
                        if (group.calls.size > 1) "(${group.calls.size}) ${group.lineLabel}" else group.lineLabel,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            },
            trailingContent = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        store.client.timeLabel(newest.timestampSec),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (!selection.active) {
                        IconButton(
                            onClick = { openDetail(group.thread) },
                            modifier = Modifier.size(36.dp),
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                T.callDetails,
                                modifier = Modifier.size(20.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            },
        )

        val menuOffsetX = (with(density) { pressX.toDp() } - 110.dp).coerceAtLeast(8.dp)
        DropdownMenu(
            expanded = open,
            onDismissRequest = { open = false },
            offset = DpOffset(menuOffsetX, (-2).dp),
            shape = MaterialTheme.shapes.large,
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
            tonalElevation = 3.dp,
            shadowElevation = 6.dp,
        ) {
            // The lines there are, the one of the row's card first.
            val orderedLines = remember(state.lines, group.lineKey) {
                val idx = state.lines.indexOfFirst { it.threadLineKey == group.lineKey }
                if (idx <= 0) state.lines
                else buildList(state.lines.size) {
                    add(state.lines[idx])
                    state.lines.forEachIndexed { i, s -> if (i != idx) add(s) }
                }
            }
            Crossfade(
                targetState = stage,
                animationSpec = tween(durationMillis = 110),
                label = "callMenuStage",
            ) { currentStage ->
                Column(Modifier.width(244.dp).heightIn(min = 152.dp)) {
                    if (currentStage == CallMenuStage.Root) {
                        DropdownMenuItem(
                            text = { Text(T.tabMessages) },
                            leadingIcon = { Icon(TelrioIcons.Chat, null, Modifier.size(20.dp)) },
                            trailingIcon = if (orderedLines.isNotEmpty()) {
                                { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null) }
                            } else null,
                            onClick = {
                                if (orderedLines.isNotEmpty()) {
                                    stage = CallMenuStage.Message
                                } else {
                                    open = false
                                    openMessage(group.thread)
                                }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(T.call) },
                            leadingIcon = { Icon(Icons.Default.Phone, null, Modifier.size(20.dp)) },
                            trailingIcon = if (orderedLines.isNotEmpty()) {
                                { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null) }
                            } else null,
                            onClick = {
                                if (orderedLines.isNotEmpty()) {
                                    stage = CallMenuStage.Dial
                                } else {
                                    open = false
                                    store.dial(group.peerNumber, state.senderFor(group.lineKey))
                                }
                            },
                        )
                        HorizontalDivider(Modifier.padding(vertical = 4.dp))
                        DropdownMenuItem(
                            text = { Text(T.delete, color = MaterialTheme.colorScheme.error) },
                            leadingIcon = { Icon(Icons.Default.Delete, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.error) },
                            onClick = {
                                open = false
                                selection.deleting = seqs
                            },
                        )
                    } else {
                        val dialing = currentStage == CallMenuStage.Dial
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .height(40.dp)
                                .clickable { stage = CallMenuStage.Root }
                                .padding(horizontal = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                Icons.AutoMirrored.Filled.ArrowBack,
                                T.back,
                                Modifier.size(18.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                if (dialing) T.call else T.tabMessages,
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        HorizontalDivider(Modifier.padding(bottom = 2.dp))
                        for (option in orderedLines) {
                            val preferred = option.threadLineKey == group.lineKey
                            DropdownMenuItem(
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                                text = {
                                    Column {
                                        Text(
                                            option.menuTitle,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = if (preferred) FontWeight.SemiBold else FontWeight.Normal,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            option.menuSubtitle,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                },
                                trailingIcon = if (preferred) {
                                    { Icon(Icons.Default.Check, T.chosen, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary) }
                                } else null,
                                onClick = {
                                    open = false
                                    if (dialing) store.dial(group.peerNumber, option)
                                    else openMessage(option.thread(group.peerNumber))
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * A number's own page: every call there was between it and a card, and what can be done about
 * the number.
 */
@Composable
internal fun CallDetails(
    store: TelrioStore,
    key: ThreadKey,
    back: () -> Unit,
    openMessage: (ThreadKey) -> Unit,
) {
    val state = store.state
    val context = LocalContext.current
    val clipboard = context.getSystemService(ClipboardManager::class.java)
    val deleting = remember(key) { Selection<Long>() }
    var numberMenu by remember { mutableStateOf(false) }
    val rows = remember(state.callGroups.all, key) { state.callGroups.all.filter { it.thread == key } }
    val calls = remember(rows) { rows.flatMap(CallGroup::calls) }
    val lineLabel = rows.firstOrNull()?.lineLabel.orEmpty()
    // The page goes with the last of its calls.
    LaunchedEffect(calls.isEmpty()) {
        if (calls.isEmpty()) back()
    }

    Header(T.callDetails, back = back) {
        IconAction(Icons.Default.Delete, T.delete) {
            deleting.deleting = calls.mapTo(HashSet(), CallItem::seq)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item(key = "header", contentType = "header") {
            Surface(
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Box {
                            Text(
                                key.peerNumber,
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.combinedClickable(
                                    onClick = {},
                                    onLongClick = { numberMenu = true },
                                ),
                            )
                            DropdownMenu(numberMenu, onDismissRequest = { numberMenu = false }) {
                                DropdownMenuItem(
                                    text = { Text(T.copyNumber) },
                                    onClick = {
                                        clipboard?.setPrimaryClip(ClipData.newPlainText(T.phoneNumber, key.peerNumber))
                                        numberMenu = false
                                    },
                                )
                            }
                        }
                        if (lineLabel.isNotEmpty()) {
                            Text(
                                lineLabel,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        FilledTonalButton(onClick = { openMessage(key) }, modifier = Modifier.weight(1f)) {
                            Icon(TelrioIcons.Chat, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(T.tabMessages)
                        }
                        Button(
                            onClick = { store.dial(key.peerNumber, state.senderFor(key.lineIccid)) },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.Phone, null, Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(T.call)
                        }
                    }
                }
            }
        }

        items(calls, key = CallItem::seq, contentType = { "call" }) { call ->
            var rowMenu by remember { mutableStateOf(false) }
            Box {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(MaterialTheme.shapes.medium)
                        .combinedClickable(
                            onClick = {},
                            onLongClick = { rowMenu = true },
                        ),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CallKindMark(call.kind)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            store.client.timeLabel(call.timestampSec),
                            style = MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            call.status,
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (call.kind == CallKind.Missed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                DropdownMenu(rowMenu, onDismissRequest = { rowMenu = false }) {
                    DropdownMenuItem(
                        text = { Text(T.delete, color = MaterialTheme.colorScheme.error) },
                        leadingIcon = {
                            Icon(Icons.Default.Delete, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.error)
                        },
                        onClick = {
                            rowMenu = false
                            deleting.deleting = setOf(call.seq)
                        },
                    )
                }
            }
        }
    }

    deleting.ConfirmDelete(Deleting.Calls, store::deleteCalls)
}

@Composable
internal fun Dialer(store: TelrioStore, dismiss: () -> Unit) {
    val state = store.state
    var number by remember { mutableStateOf("") }
    var menu by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val clipboard = context.getSystemService(ClipboardManager::class.java)
    fun paste(append: Boolean) {
        val text = clipboard.primaryClip?.getItemAt(0)?.text?.toString().orEmpty()
        val cleaned = store.client.dialNumber(text)
        if (cleaned.isBlank()) store.notice(T.clipboardNoNumber)
        else number = if (append) number + cleaned.removePrefix("+") else cleaned
        menu = false
    }
    Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.weight(1f)) {
            LineMenu(state, state.selected, { store.client.selectLine(it.deviceId, it.iccid) })
        }
        IconAction(Icons.Default.Close, T.closeKeypad, dismiss)
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
        Box(Modifier.fillMaxWidth().height(86.dp), contentAlignment = Alignment.Center) {
            if (number.isEmpty()) {
                if (clipboard.hasPrimaryClip()) TextButton(onClick = { paste(false) }) { Text(T.pasteNumber) }
            } else {
                Text(number, modifier = Modifier.combinedClickable(onClick = {}, onLongClick = { menu = true }),
                    style = if (number.length < 14) MaterialTheme.typography.headlineLarge else MaterialTheme.typography.titleLarge,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            DropdownMenu(menu, { menu = false }) {
                DropdownMenuItem(text = { Text(T.copyNumber) }, onClick = {
                    clipboard.setPrimaryClip(ClipData.newPlainText(T.phoneNumber, number))
                    menu = false
                })
                DropdownMenuItem(text = { Text(T.pasteReplace) }, onClick = { paste(false) })
                DropdownMenuItem(text = { Text(T.pasteAppend) }, onClick = { paste(true) })
                DropdownMenuItem(text = { Text(T.clearInput) }, onClick = { menu = false; number = "" })
            }
        }
        Keypad(plus = { number = if (number.endsWith("0")) number.dropLast(1) + "+" else number + "+" }) { number += it }
        Box(Modifier.widthIn(max = 340.dp).fillMaxWidth().padding(top = 24.dp)) {
            FilledIconButton(
                onClick = { if (store.dial(number, state.selected)) dismiss() },
                enabled = number.any { it != '+' }, modifier = Modifier.align(Alignment.Center).size(72.dp),
            ) { Icon(Icons.Default.Phone, T.call, Modifier.size(32.dp)) }
            if (number.isNotEmpty()) Box(
                modifier = Modifier.align(Alignment.CenterEnd).size(64.dp).clip(CircleShape).combinedClickable(
                    role = Role.Button, onClick = { number = number.dropLast(1) }, onLongClick = { number = "" },
                ), contentAlignment = Alignment.Center,
            ) { Icon(TelrioIcons.Backspace, T.deleteDigit) }
        }
    }
}

@Composable
internal fun Keypad(plus: (() -> Unit)? = null, press: (Char) -> Unit) {
    val letters = listOf("", "", "ABC", "DEF", "GHI", "JKL", "MNO", "PQRS", "TUV", "WXYZ")
    Column(Modifier.widthIn(max = 340.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        for (row in listOf("123", "456", "789", "*0#")) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                for (digit in row) {
                    val sub = if (digit == '0' && plus != null) "+" else digit.digitToIntOrNull()?.let { letters[it] }.orEmpty()
                    Surface(shape = CircleShape, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
                        Column(Modifier.size(74.dp).combinedClickable(
                            role = Role.Button, onClick = { press(digit) }, onLongClick = if (digit == '0') plus else null,
                        ), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                            Text(digit.toString(), style = MaterialTheme.typography.headlineMedium)
                            Text(sub.ifEmpty { " " }, style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}
