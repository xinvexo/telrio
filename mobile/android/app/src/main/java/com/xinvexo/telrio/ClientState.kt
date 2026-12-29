package com.xinvexo.telrio

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNamingStrategy

@OptIn(ExperimentalSerializationApi::class)
internal val wire = Json {
    namingStrategy = JsonNamingStrategy.SnakeCase
    ignoreUnknownKeys = true
}

@Serializable
internal data class Preferences(
    val hubHost: String = "",
    val hubPort: Int = 9472,
    val hubTls: Boolean = false,
    val token: String = "",
    val clientName: String = "Android",
    val collapseOtpBody: Boolean = true,
    val enableP2pMedia: Boolean = true,
    val selectedDeviceId: String = "",
    val selectedLineIccid: String = "",
)

/** The release a program can become, and what the user is asked before it does. */
@Serializable
internal data class Release(val version: String, val confirmTitle: String, val confirmBody: String)

/**
 * A program's version and where it stands with the releases: a row among what else is known
 * of the program. [action] is the one thing that can be done about it as things stand:
 * `check` (look at the releases again), `upgrade` (become [newer]), or nothing.
 */
@Serializable
internal data class Software(
    val version: String = "",
    val status: String = "",
    val tone: String = "idle",
    val progressPercent: Int? = null,
    val newer: Release? = null,
    val action: String? = null,
)

@Serializable
internal data class Connection(
    val badgeText: String = "",
    val isSessionActive: Boolean = false,
    val statusNotice: String? = null,
    /** The hub's, for as long as the hub says so. */
    val software: Software? = null,
)

@Serializable
internal data class Line(
    val iccid: String,
    val registered: Boolean,
)

@Serializable
internal data class ReadyLine(
    val deviceId: String,
    val iccid: String,
    val number: String,
    val slotSelector: String,
    val threadLineKey: String,
    val pill: String,
    val dialerPill: String,
    val menuTitle: String,
    val menuSubtitle: String,
    val isDefault: Boolean,
) {
    fun thread(peer: String) = ThreadKey(threadLineKey, peer)
}

@Serializable
internal data class Battery(val percent: Int, val tempC: Int, val charging: Boolean)

@Serializable
internal data class Device(
    val deviceId: String,
    val deviceName: String,
    val deviceModel: String,
    val online: Boolean,
    val hasCellular: Boolean,
    val flightMode: Boolean,
    val battery: Battery?,
    val lines: List<Line>,
)

@Serializable
internal data class SimCard(
    val iccid: String,
    val name: String,
    val nickname: String = "",
    val defaultName: String = "",
    val number: String,
    val provider: String,
    val mode: String,
    val isEsim: Boolean = false,
    val isCurrent: Boolean,
    val canVolte: Boolean,
    val canSwitchProfile: Boolean,
    /** Where the line stands, in the core's words and the app's language ("VoWiFi ready", ...). */
    val status: String,
    /** "off", "ready", "pending" or "failed". */
    val tone: String,
    /** What the line waits for, or why it failed; empty when there is nothing to add. */
    val detail: String,
)

@Serializable
internal data class EsimInstall(
    val smdp: String,
    val iccid: String,
    val status: String,
    val stepDone: Int,
    val stepTotal: Int,
)

@Serializable
internal data class EsimPreview(
    val smdp: String,
    val provider: String,
    val profileName: String,
    val iccid: String,
    val confirmationCodeRequired: Boolean,
    val confirmationHint: String,
)

@Serializable
internal data class EsimAdd(
    val deviceId: String,
    val stage: String,
    val smdp: String = "",
    val matchingCode: String = "",
    val preview: EsimPreview? = null,
    val install: EsimInstall? = null,
    val canSubmit: Boolean = false,
    val canCancel: Boolean = true,
)

@Serializable
internal data class Projection(
    val basebandLabel: String,
    val currentCardLabel: String,
    val currentCardWithTail: String,
    val readyLineCount: Int,
    val isEuicc: Boolean = false,
    val euiccEid: String? = null,
    val esimInstall: EsimInstall? = null,
    val esimAdd: EsimAdd? = null,
    val isSlotFault: Boolean,
    val temporarilyBorrowingCard: Boolean = false,
    /** The node's. */
    val software: Software,
    val cards: List<SimCard>,
    val emptyNotice: String?,
)

@Serializable
internal data class CardOp(val deviceId: String, val iccid: String, val statusLabel: String)

@Serializable
internal data class PendingSms(
    val reqId: Long,
    val deviceId: String,
    val lineIccid: String,
    val peerNumber: String,
    val lineLabel: String,
    val text: String,
    val timestampSec: Long,
) {
    val key get() = ThreadKey(lineIccid, peerNumber)

    fun matches(target: ThreadKey): Boolean =
        peerNumber == target.peerNumber &&
            (lineIccid.isEmpty() || target.lineIccid.isEmpty() || lineIccid == target.lineIccid)
}

@Serializable
internal data class Ops(val pendingCardOp: CardOp?, val pendingSms: List<PendingSms>)

@Serializable
internal data class ThreadKey(val lineIccid: String, val peerNumber: String)

@Serializable
internal data class SearchHit(
    val threadKey: ThreadKey,
    val matchedSeq: Long?,
    val lineLabel: String,
    val lineNumber: String,
    val snippet: String,
    val timestampSec: Long,
    val unreadCount: Int,
)

@Serializable
internal data class Conversation(
    val lineIccid: String,
    val lineLabel: String,
    val peerNumber: String,
    val lastText: String,
    val lastTimestampSec: Long,
    val lastSeq: Long,
    val unreadCount: Int,
    val latestOtp: String? = null,
    val lineNumber: String = "",
) {
    val key get() = ThreadKey(lineIccid, peerNumber)
}

@Serializable
internal data class Message(
    val seq: Long,
    val deviceId: String,
    val lineIccid: String,
    val lineNumber: String,
    val lineLabel: String,
    val peerNumber: String,
    val text: String,
    val direction: String,
    val timestampSec: Long,
    val otpCode: String? = null,
) {
    val key get() = ThreadKey(lineIccid.ifEmpty { lineNumber.ifEmpty { lineLabel.ifEmpty { deviceId } } }, peerNumber)
}

@Serializable
internal data class Page(val messages: List<Message> = emptyList(), val hasOlder: Boolean = false)

@Serializable
internal data class Call(
    /** The core's own name for the call: a dial keeps it when the node names the call. */
    val viewId: Long,
    val deviceId: String,
    val callId: String,
    val lineLabel: String,
    val lineNumber: String,
    val startedUnixSec: Long,
    val sampleRate: String,
    val peerNumber: String,
    val phase: String,
    val direction: String,
    val muted: Boolean,
    val claimedByOther: String?,
    val unclaimedActive: Boolean,
    /** How the call's voice travels, while this client is the one that carries it. */
    val path: CallPath?,
) {
    val remote get() = claimedByOther != null || unclaimedActive
    val incoming get() = direction == "inbound" && phase == "ringing"

    /** Kept while it has no way for its voice: the link is being brought up again. */
    val voiceless get() = path?.via == "down"

    /** That it is, to follow the call's status wherever that is said. */
    val voicelessNote get() = if (voiceless) " · ${T.callReconnecting}" else ""

    /**
     * Media transport badge (reconnecting warning or direct P2P RTT; empty when relayed via hub).
     */
    val pathNote get() = voicelessNote + path?.rttMs?.let { " · P2P ${it}ms" }.orEmpty()
}

/** The way of a call's voice: `direct` (with its round trip), `hub`, or `down` (none at present). */
@Serializable
internal data class CallPath(val via: String, val rttMs: Long? = null)

@Serializable
internal enum class CallKind {
    @SerialName("outbound") Outbound,
    @SerialName("inbound") Inbound,
    @SerialName("missed") Missed,
}

/** A call of the history, with what became of it in words. */
@Serializable
internal data class CallItem(val seq: Long, val kind: CallKind, val timestampSec: Long, val status: String)

/**
 * A row of the call history: calls that follow one another between one card and one number,
 * newest first. There is at least one.
 */
@Serializable
internal data class CallGroup(
    val lineKey: String,
    val lineLabel: String,
    val peerNumber: String,
    val calls: List<CallItem>,
) {
    /** Its oldest call's number: a call that joins the row leaves it the row it was. */
    val id get() = calls.last().seq
    val seqs get() = calls.mapTo(HashSet(), CallItem::seq)

    /** The card and the number, as the conversation between them is known. */
    val thread get() = ThreadKey(lineKey, peerNumber)
}

/** The call history in rows: all of it, and the missed calls by themselves. */
@Serializable
internal data class CallGroups(
    val all: List<CallGroup> = emptyList(),
    val missed: List<CallGroup> = emptyList(),
)

@Serializable
internal data class DevicePatch(val replaceAll: Boolean, val upserted: List<Device>, val removedDeviceIds: List<String>)

@Serializable
internal data class SmsPatch(
    val reset: Boolean,
    val upsertedThreads: List<Conversation>,
    val removedThreads: List<ThreadKey>,
    val upsertedMessages: List<Message>,
    val removedSeqs: List<Long>,
    val unreadTotal: Int,
)

@Serializable
internal data class Calls(val activeCall: Call? = null, val liveCalls: List<Call> = emptyList()) {
    /** The call the call page is of: the one in front, unless another client carries it. */
    val stage: Call? get() = activeCall?.takeIf { !it.remote }

    /** The calls that are this client's own, by the core's names for them. */
    val own: Set<Long> get() = liveCalls.filterNot(Call::remote).mapTo(HashSet(), Call::viewId)
}

/** What the core has to say besides its state: release packages ready to install. */
@Serializable
internal data class CoreEvent(
    val event: String,
    val path: String? = null,
)

@Serializable
internal data class Patch(
    val prefs: Preferences? = null,
    val devices: DevicePatch? = null,
    val sms: SmsPatch? = null,
    val calls: CallGroups? = null,
    val liveCalls: Calls? = null,
    val pendingOps: Ops? = null,
    /** The app's own. */
    val app: Software? = null,
)

@Serializable
internal data class Feedback(val reqId: Long, val ok: Boolean, val toast: String?)

@Serializable
internal data class Update(
    val patch: Patch,
    val connection: Connection?,
    val connected: Boolean?,
    val cards: Map<String, Projection>,
    val lines: List<ReadyLine>? = null,
    val feedback: List<Feedback>,
    val inboundSms: List<Message> = emptyList(),
    val events: List<CoreEvent> = emptyList(),
    val audioMode: Int,
)

internal data class ClientState(
    val prefs: Preferences? = null,
    val connection: Connection = Connection(),
    val connected: Boolean = false,
    /** The app's pages are on screen (`MainActivity`). */
    val visible: Boolean = false,
    /** The call page is (`CallActivity`): a window of its own, the one a locked screen shows. */
    val callShown: Boolean = false,
    /** The calls of this client's own that have had the call page before the user. */
    val callsSeen: Set<Long> = emptySet(),
    val keepAlive: Boolean = true,
    val batteryUnrestricted: Boolean = false,
    val devices: Map<String, Device> = emptyMap(),
    val projections: Map<String, Projection> = emptyMap(),
    val lines: List<ReadyLine> = emptyList(),
    val cardOp: CardOp? = null,
    val threads: List<Conversation> = emptyList(),
    val unread: Int = 0,
    val callGroups: CallGroups = CallGroups(),
    val calls: Calls = Calls(),
    val app: Software = Software(),
    val thread: ThreadKey? = null,
    val page: Page = Page(),
    val pending: List<PendingSms> = emptyList(),
    val highlight: Long? = null,
    val draft: String = "",
    val speaker: Boolean = false,
) {
    val selected: ReadyLine? get() = lines.firstOrNull(ReadyLine::isDefault) ?: lines.firstOrNull()

    /** Something of the app is on screen: its pages or the call page. */
    val onScreen get() = visible || callShown

    /**
     * A call has become this client's own before the user's eyes and has not had the call
     * page yet: the page is on its way to them. Until it is there the app's pages stay as
     * they are: they say nothing of the call, and a second tap is not a second dial.
     */
    val raising get() = onScreen && !callsSeen.containsAll(calls.own)

    /** Where the call page is before the user in place of the pages, its calls are seen. */
    fun seeing() = if (callShown && !visible) copy(callsSeen = calls.own) else this

    fun senderFor(lineKey: String): ReadyLine? =
        if (lineKey.isEmpty()) selected
        else lines.firstOrNull {
            it.iccid == lineKey || it.slotSelector == lineKey || it.threadLineKey == lineKey ||
                it.pill == lineKey || (it.number.isNotEmpty() && it.number == lineKey)
        }

    fun applyUpdate(update: Update, reload: (ThreadKey) -> Page): ClientState {
        val patch = update.patch
        val devicesPatch = patch.devices
        val sms = patch.sms
        val nextCalls = patch.liveCalls ?: calls
        val hasLocalCall = nextCalls.activeCall?.let { !it.remote } == true || nextCalls.liveCalls.any { !it.remote }
        val nextDevices = devicesPatch?.let {
            (if (it.replaceAll) emptyMap() else devices - it.removedDeviceIds) + it.upserted.associateBy(Device::deviceId)
        } ?: devices
        return copy(
            prefs = patch.prefs ?: prefs,
            connection = update.connection ?: connection,
            connected = update.connected ?: connected,
            devices = nextDevices,
            projections = devicesPatch?.let {
                (if (it.replaceAll) emptyMap() else projections - it.removedDeviceIds) + update.cards
            } ?: projections,
            lines = update.lines ?: lines,
            cardOp = if (patch.pendingOps == null) cardOp else patch.pendingOps.pendingCardOp,
            unread = sms?.unreadTotal ?: unread,
            threads = sms?.let {
                merge(threads, it.reset, it.removedThreads, it.upsertedThreads, Conversation::key)
                    .sortedWith(compareByDescending(Conversation::lastTimestampSec).thenByDescending(Conversation::lastSeq))
            } ?: threads,
            callGroups = patch.calls ?: callGroups,
            calls = nextCalls,
            callsSeen = callsSeen intersect nextCalls.own,
            app = patch.app ?: app,
            speaker = speaker && hasLocalCall,
            page = when {
                thread == null || sms == null -> page
                sms.reset -> reload(thread)
                else -> {
                    val incoming = sms.upsertedMessages.filter { it.key == thread }
                    val messages = merge(page.messages, false, sms.removedSeqs, incoming, Message::seq)
                    if (messages.isEmpty() && page.hasOlder) reload(thread)
                    else page.copy(messages = messages.sortedBy(Message::seq))
                }
            },
            pending = patch.pendingOps?.pendingSms ?: pending,
        ).seeing()
    }
}

private fun <Item, Key> merge(
    current: List<Item>, reset: Boolean, removed: List<Key>, updates: List<Item>, key: (Item) -> Key,
): List<Item> {
    if (reset) return updates
    if (updates.isEmpty() && removed.isEmpty()) return current
    val replaced = removed.toMutableSet()
    updates.mapTo(replaced, key)
    return current.filterNot { key(it) in replaced } + updates
}
