@file:OptIn(ExperimentalMaterial3Api::class)

package com.xinvexo.telrio

import android.content.Context
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

@Composable
internal fun Messages(store: TelrioStore) {
    val state = store.state
    val selection = remember { Selection<ThreadKey>() }
    var query by rememberSaveable { mutableStateOf("") }
    var composing by rememberSaveable { mutableStateOf(false) }
    val searching = query.isNotBlank()
    var hits by remember { mutableStateOf(emptyList<SearchHit>()) }
    LaunchedEffect(query, state.threads) {
        hits = emptyList()
        if (searching) {
            delay(180)
            val raw = store.client.search(query.trim())
            hits = withContext(Dispatchers.Default) { wire.decodeFromString<List<SearchHit>>(raw) }
        }
    }
    BackHandler(searching) { query = "" }
    if (selection.active) selection.Toolbar(state.threads.mapTo(mutableSetOf(), Conversation::key))
    else {
        Header(T.tabMessages) {
            if (!searching) {
                if (state.threads.isNotEmpty()) TextButton(onClick = selection::start) { Text(T.select) }
                IconAction(Icons.Default.Edit, T.newMessage) { composing = true }
            }
        }
        TextField(
            query, { query = it }, Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
            singleLine = true, shape = CircleShape, placeholder = { Text(T.search) },
            colors = TextFieldDefaults.colors(
                focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
            leadingIcon = { Icon(Icons.Default.Search, null) },
            trailingIcon = { if (query.isNotEmpty()) IconAction(Icons.Default.Close, T.clearSearch) { query = "" } },
        )
    }
    when {
        searching && hits.isEmpty() -> EmptyList(Icons.Default.Search, T.noResults)
        searching -> LazyColumn {
            items(
                hits,
                key = { "${it.threadKey.lineIccid}:${it.threadKey.peerNumber}:${it.matchedSeq ?: -1L}" },
                contentType = { "hit" },
            ) { hit ->
                MessageRow(
                    store = store,
                    peerNumber = hit.threadKey.peerNumber,
                    snippet = hit.snippet,
                    timestampSec = hit.timestampSec,
                    sending = false,
                    unreadCount = if (hit.matchedSeq == null) hit.unreadCount else 0,
                    lineLabel = hit.lineLabel.ifEmpty { hit.lineNumber },
                    otp = null,
                    checked = null,
                    onClick = { store.openThread(hit.threadKey, hit.matchedSeq) },
                )
            }
        }
        state.threads.isEmpty() && state.pending.isEmpty() -> EmptyList(TelrioIcons.Chat, T.noMessages)
        else -> {
            val unsynced = remember(state.pending, state.threads) {
                state.pending.filter { sms -> state.threads.none { sms.matches(it.key) } }
            }
            LazyColumn {
                items(unsynced, key = { "pending-${it.reqId}" }, contentType = { "pending_thread" }) { sms ->
                    ListItem(
                        modifier = Modifier.combinedClickable(onClick = { store.openThread(sms.key) }),
                        headlineContent = { Text(sms.peerNumber) },
                        supportingContent = { Text(sms.text, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        trailingContent = { Text(T.sending) },
                    )
                }
                items(
                    state.threads,
                    key = { "${it.lineIccid}:${it.peerNumber}" },
                    contentType = { "thread" },
                ) { thread ->
                    val key = thread.key
                    val sending = state.pending.lastOrNull { it.matches(key) }
                    MessageRow(
                        store = store,
                        peerNumber = key.peerNumber,
                        snippet = sending?.text ?: thread.lastText,
                        timestampSec = thread.lastTimestampSec,
                        sending = sending != null,
                        unreadCount = thread.unreadCount,
                        lineLabel = thread.lineLabel.ifEmpty { thread.lineNumber },
                        otp = if (selection.active) null else thread.latestOtp,
                        checked = if (selection.active) (key in selection.keys) else null,
                        onClick = { if (selection.active) selection.toggle(key) else store.openThread(key) },
                        onLongClick = { selection.toggle(key) },
                    )
                }
            }
        }
    }
    selection.ConfirmDelete(Deleting.Threads, store::deleteThreads)
    if (composing) NewMessage(store) { composing = false }
}

@Composable
private fun MessageRow(
    store: TelrioStore,
    peerNumber: String,
    snippet: String,
    timestampSec: Long,
    sending: Boolean,
    unreadCount: Int,
    lineLabel: String,
    otp: String?,
    checked: Boolean?,
    onClick: () -> Unit,
    onLongClick: (() -> Unit)? = null,
) {
    val unread = unreadCount > 0
    ListItem(
        modifier = Modifier.combinedClickable(onClick = onClick, onLongClick = onLongClick),
        leadingContent = checked?.let { isChecked -> { Checkbox(isChecked, null) } },
        headlineContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    peerNumber,
                    Modifier.weight(1f),
                    fontWeight = if (unread) FontWeight.Bold else FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    if (sending) T.sending else store.client.timeLabel(timestampSec),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = if (unread || sending) FontWeight.SemiBold else FontWeight.Normal,
                    color = if (unread || sending) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        supportingContent = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        snippet,
                        Modifier.weight(1f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        fontWeight = if (unread) FontWeight.Medium else FontWeight.Normal,
                        color = if (unread) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (unread) {
                        Spacer(Modifier.width(8.dp))
                        Badge(
                            containerColor = MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onPrimary,
                        ) {
                            Text(unreadCount.toString())
                        }
                    }
                }
                if (lineLabel.isNotEmpty() || otp != null) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            lineLabel,
                            Modifier.weight(1f),
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        otp?.let { CopyCode(it, store) }
                    }
                }
            }
        },
    )
}

private fun copy(context: Context, store: TelrioStore, value: String) {
    copySensitiveText(context, value)
    if (Build.VERSION.SDK_INT < 33) store.notice(T.copied)
}

@Composable
private fun CopyCode(code: String, store: TelrioStore) {
    val context = LocalContext.current
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.clickable { copy(context, store, code) },
    ) {
        Row(Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(5.dp)) {
            Icon(TelrioIcons.ContentCopy, T.copyCode, Modifier.size(14.dp))
            Text(code, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun Composer(text: String, edit: (String) -> Unit, available: Boolean, send: () -> Unit) {
    val canSend = available && text.isNotBlank()
    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 8.dp),
    ) {
        Row(
            modifier = Modifier.padding(start = 4.dp, end = 6.dp, top = 2.dp, bottom = 2.dp),
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            TextField(
                value = text,
                onValueChange = edit,
                modifier = Modifier.weight(1f),
                placeholder = { Text(T.composeHint) },
                maxLines = 5,
                colors = TextFieldDefaults.colors(
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent,
                    disabledContainerColor = Color.Transparent,
                    focusedIndicatorColor = Color.Transparent,
                    unfocusedIndicatorColor = Color.Transparent,
                    disabledIndicatorColor = Color.Transparent,
                ),
            )
            FilledIconButton(
                onClick = send,
                enabled = canSend,
                modifier = Modifier
                    .padding(bottom = 6.dp)
                    .size(40.dp),
            ) {
                Icon(Icons.AutoMirrored.Filled.Send, T.send, modifier = Modifier.size(19.dp))
            }
        }
    }
}

@Composable
private fun NewMessage(store: TelrioStore, dismiss: () -> Unit) {
    val state = store.state
    var recipient by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var chosen by remember { mutableStateOf<ReadyLine?>(null) }
    val sender = chosen?.takeIf { it in state.lines } ?: state.selected
    val peer = remember(recipient) { store.client.recipient(recipient) }
    val focus = remember { FocusRequester() }
    ModalBottomSheet(onDismissRequest = dismiss, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().fillMaxHeight(0.94f).imePadding()) {
            Row(Modifier.padding(horizontal = 16.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(T.newMessage, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                IconAction(Icons.Default.Close, T.cancel, dismiss)
            }
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(T.to, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                TextField(
                    value = recipient,
                    onValueChange = { recipient = it },
                    modifier = Modifier.weight(1f).focusRequester(focus),
                    placeholder = { Text(T.recipientHint) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                    isError = recipient.isNotEmpty() && peer.isBlank(),
                    singleLine = true,
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = Color.Transparent,
                        unfocusedContainerColor = Color.Transparent,
                        errorContainerColor = Color.Transparent,
                        focusedIndicatorColor = Color.Transparent,
                        unfocusedIndicatorColor = Color.Transparent,
                        errorIndicatorColor = Color.Transparent,
                    ),
                )
            }
            HorizontalDivider(Modifier.padding(start = 16.dp))
            Row(Modifier.padding(horizontal = 16.dp, vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(T.from, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.width(4.dp))
                LineMenu(state, sender, { chosen = it })
            }
            HorizontalDivider()
            Spacer(Modifier.weight(1f))
            Composer(body, { body = it }, peer.isNotBlank() && state.connected && sender != null) {
                if (sender != null) {
                    dismiss()
                    store.send(sender, peer, body)
                }
            }
        }
        LaunchedEffect(Unit) { focus.requestFocus() }
    }
}

@Composable
internal fun ColumnScope.ConversationView(store: TelrioStore, key: ThreadKey) {
    val state = store.state
    val selection = remember(key) { Selection<Long>() }
    val threads = remember(key) { Selection<ThreadKey>() }
    var toggledOtp by remember(key) { mutableStateOf(emptySet<Long>()) }
    var chosen by remember(key) { mutableStateOf<ReadyLine?>(null) }
    val sender = chosen?.takeIf { it in state.lines } ?: state.senderFor(key.lineIccid)
    val offlineLabel = remember(state.threads, key) {
        state.threads.firstOrNull { it.key == key }?.lineLabel.orEmpty()
    }
    val messages = state.page.messages
    val reversedMessages = remember(messages) { messages.asReversed() }
    val pending = remember(state.pending, key) { state.pending.filter { it.matches(key) } }
    val reversedPending = remember(pending) { pending.asReversed() }
    var more by remember { mutableStateOf(false) }
    val scroll = rememberLazyListState()
    val target = state.highlight
    val targetIndex = if (target != null) messages.indexOfLast { it.seq == target } else -1
    LaunchedEffect(key, target, targetIndex >= 0) {
        if (targetIndex >= 0) scroll.scrollToItem(messages.lastIndex - targetIndex + pending.size)
    }
    LaunchedEffect(messages.lastOrNull()?.seq, pending.lastOrNull()?.reqId) {
        if (target == null && (pending.isNotEmpty() || scroll.firstVisibleItemIndex <= 1)) scroll.scrollToItem(0)
    }
    if (selection.active) selection.Toolbar(messages.mapTo(mutableSetOf(), Message::seq))
    else TopAppBar(
        windowInsets = WindowInsets(0),
        navigationIcon = { IconAction(Icons.AutoMirrored.Filled.ArrowBack, T.back, store::closeThread) },
        title = { LineMenu(state, sender, { chosen = it }, key.peerNumber, offlineLabel) },
        actions = {
            IconAction(Icons.Default.Phone, T.call) { store.dial(key.peerNumber, sender) }
            Box {
                IconAction(Icons.Default.MoreVert, T.more) { more = true }
                DropdownMenu(more, { more = false }) {
                    if (messages.isNotEmpty()) DropdownMenuItem(text = { Text(T.selectMessages) },
                        onClick = { more = false; selection.start() })
                    DropdownMenuItem(text = { Text(T.deleteThreadConfirm) }, onClick = { more = false; threads.deleting = setOf(key) })
                }
            }
        },
    )
    LazyColumn(Modifier.fillMaxWidth().weight(1f), state = scroll, reverseLayout = true,
        contentPadding = PaddingValues(14.dp), verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.Top)) {
        items(reversedPending, key = { "pending-${it.reqId}" }, contentType = { "pending" }) { sms ->
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.End) {
                Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.primaryContainer) {
                    Text(sms.text, Modifier.padding(14.dp))
                }
                Text("${sms.lineLabel} · ${T.sending}", style = MaterialTheme.typography.labelMedium)
            }
        }
        items(reversedMessages, key = Message::seq, contentType = { "message" }) { message ->
            val collapseByDefault = state.prefs?.collapseOtpBody ?: true
            val showOriginal = if (collapseByDefault) message.seq in toggledOtp else message.seq !in toggledOtp
            Bubble(store, message, selection, message.seq == target, showOriginal) {
                toggledOtp = if (message.seq in toggledOtp) toggledOtp - message.seq else toggledOtp + message.seq
            }
        }
        if (state.page.hasOlder) item(key = "older", contentType = "older") {
            TextButton(onClick = store::older) { Text(T.loadOlder) }
        }
    }
    if (!selection.active) Composer(state.draft, store::editDraft, state.connected && sender != null) {
        if (sender != null) store.send(sender, key.peerNumber, state.draft)
    }
    selection.ConfirmDelete(Deleting.Messages, store::deleteSms)
    threads.ConfirmDelete(Deleting.Threads) { keys ->
        store.deleteThreads(keys).also { ok -> if (ok) store.closeThread() }
    }
}

@Composable
private fun Bubble(
    store: TelrioStore,
    message: Message,
    selection: Selection<Long>,
    highlighted: Boolean,
    showOriginal: Boolean,
    toggleOriginal: () -> Unit,
) {
    val mine = message.direction == "out"
    val context = LocalContext.current
    var menu by remember { mutableStateOf(false) }
    val inboundOtp = if (!mine) message.otpCode else null
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        if (selection.active) Checkbox(message.seq in selection.keys, { selection.toggle(message.seq) })
        Column(Modifier.weight(1f), horizontalAlignment = if (mine) Alignment.End else Alignment.Start) {
            Box {
                Surface(
                    modifier = Modifier.widthIn(max = 300.dp).combinedClickable(
                        onClick = { if (selection.active) selection.toggle(message.seq) },
                        onLongClick = { if (selection.active) selection.toggle(message.seq) else menu = true },
                    ),
                    shape = MaterialTheme.shapes.large,
                    color = if (mine) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                    border = if (highlighted) BorderStroke(2.dp, MaterialTheme.colorScheme.primary) else null,
                ) {
                    if (inboundOtp != null) {
                        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Surface(shape = CircleShape, color = MaterialTheme.colorScheme.primaryContainer) {
                                    Text(
                                        T.code,
                                        Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    )
                                }
                                Spacer(Modifier.weight(1f))
                                if (!selection.active) {
                                    Text(
                                        if (showOriginal) T.hideOriginal else T.showOriginal,
                                        Modifier.clickable(onClick = toggleOriginal).padding(horizontal = 4.dp, vertical = 2.dp),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                }
                            }
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    inboundOtp,
                                    Modifier.weight(1f),
                                    style = MaterialTheme.typography.headlineSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                                if (!selection.active) CopyCode(inboundOtp, store)
                            }
                            if (showOriginal) {
                                HorizontalDivider()
                                Text(
                                    message.text,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    } else {
                        Text(message.text, Modifier.padding(horizontal = 16.dp, vertical = 12.dp))
                    }
                }
                DropdownMenu(menu, { menu = false }) {
                    DropdownMenuItem(text = { Text(T.copyMessage) }, onClick = { menu = false; copy(context, store, message.text) })
                    message.otpCode?.let { code ->
                        DropdownMenuItem(text = { Text(T.copyCode) }, onClick = { menu = false; copy(context, store, code) })
                    }
                    DropdownMenuItem(text = { Text(T.selectMessages) }, onClick = { menu = false; selection.toggle(message.seq) })
                    DropdownMenuItem(text = { Text(T.deleteMessage) }, onClick = { menu = false; selection.deleting = setOf(message.seq) })
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("${message.lineLabel.ifEmpty { message.lineNumber }} · ${store.client.timeLabel(message.timestampSec)}",
                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (!selection.active && inboundOtp == null) message.otpCode?.let { CopyCode(it, store) }
            }
        }
    }
}
