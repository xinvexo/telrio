package com.xinvexo.telrio

import kotlinx.serialization.Serializable

/**
 * Localized UI string table fetched from `telrio-core` (`crates/telrio-core/src/text.rs`)
 * via `TelrioStore.useLanguage`.
 */
@Serializable
internal data class Texts(
    val tabMessages: String,
    val tabPhone: String,
    val tabDevices: String,
    val tabSettings: String,

    val select: String,
    val done: String,
    val selectAll: String,
    val deselectAll: String,
    val cancel: String,
    val save: String,
    val delete: String,
    val back: String,
    val more: String,
    val search: String,
    val clearSearch: String,
    val send: String,
    val copied: String,
    val copyValue: String,
    val selectedCount: String,
    val chosen: String,
    val online: String,
    val offline: String,

    val connUnconfiguredNotice: String,
    val notConnected: String,
    val server: String,
    val general: String,
    val serverConnection: String,
    val serverAddress: String,
    val serverAddressHint: String,
    val port: String,
    val serverTls: String,
    val accessToken: String,
    val accessTokenHint: String,
    val clientName: String,
    val connect: String,
    val disconnect: String,
    val p2pTitle: String,
    val collapseCodeTitle: String,
    val keepAlive: String,
    val appVersion: String,
    val serverVersion: String,
    val gatewayVersion: String,
    val checkUpdates: String,
    val updateBadge: String,
    val upgrade: String,
    val upgradeNow: String,

    val failDial: String,
    val failSendSms: String,
    val failure: String,
    val errNotConnected: String,
    val errInvalidNumber: String,
    val errNoReadyLine: String,

    val gateways: String,
    val gatewaysOnline: String,
    val gatewaysNone: String,
    val gatewaysNoneAbout: String,
    val gatewaysAfterConnect: String,
    val gateway: String,
    val gatewayGone: String,
    val lineOnlineOne: String,
    val linesOnline: String,
    val currentCard: String,
    val currentCardIs: String,
    val renameDevice: String,
    val restoreDefaultName: String,
    val deviceName: String,
    val deviceStatus: String,
    val connectionStatus: String,
    val deviceModel: String,
    val battery: String,
    val charging: String,
    val radio: String,
    val baseband: String,
    val borrowingCard: String,
    val cardsSection: String,
    val noCardInfo: String,
    val lineOffChoice: String,
    val lineMode: String,
    val switchTo: String,
    val switchEsim: String,
    val addEsim: String,
    val esimEid: String,
    val eidCopied: String,
    val scanQr: String,
    val scanQrPrompt: String,
    val torch: String,
    val photoAlbum: String,
    val chooseQrImage: String,
    val enterCodeManually: String,
    val manualEntryTitle: String,
    val esimSmdpAddress: String,
    val activationCode: String,
    val openSettings: String,
    val cameraPermissionNeeded: String,
    val esimPreviewCheck: String,
    val esimChecking: String,
    val esimConfirmInstall: String,
    val esimProvider: String,
    val esimProfileName: String,
    val esimSmdp: String,
    val confirmationCode: String,
    val renameEsim: String,
    val esimNicknameHint: String,
    val esimNicknameOrDefault: String,
    val deleteEsim: String,
    val deleteEsimConfirm: String,
    val cardFault: String,
    val cardReading: String,

    val newMessage: String,
    val sending: String,
    val noResults: String,
    val noMessages: String,
    val noReadyLine: String,
    val chooseLine: String,
    val to: String,
    val from: String,
    val recipientHint: String,
    val composeHint: String,
    val code: String,
    val showOriginal: String,
    val hideOriginal: String,
    val copyCode: String,
    val copiedCode: String,
    val copyMessage: String,
    val copyNumber: String,
    val selectMessages: String,
    val deleteMessage: String,
    val loadOlder: String,
    val unread: String,

    val deleteThreadTitle: String,
    val deleteThreadsTitle: String,
    val deleteThreadConfirm: String,
    val deleteThreadsConfirm: String,
    val deleteThreadsNote: String,
    val deleteSmsTitle: String,
    val deleteSmsTitleN: String,
    val deleteSmsConfirm: String,
    val deleteSmsConfirmN: String,
    val deleteCallTitle: String,
    val deleteCallsTitle: String,
    val deleteCallConfirm: String,
    val deleteCallsConfirm: String,
    val deleteNote: String,

    val recents: String,
    val filterAll: String,
    val missedOnly: String,
    val noMissedCalls: String,
    val noCalls: String,
    val call: String,
    val pasteNumber: String,
    val pasteReplace: String,
    val pasteAppend: String,
    val clearInput: String,
    val clipboardNoNumber: String,
    val phoneNumber: String,
    val openKeypad: String,
    val closeKeypad: String,
    val deleteDigit: String,
    val callDetails: String,

    val answer: String,
    val decline: String,
    val hangUp: String,
    val holdAndAnswer: String,
    val endAndAnswer: String,
    val mute: String,
    val keypad: String,
    val hideKeypad: String,
    val speaker: String,
    val earpiece: String,
    val minimize: String,
    val returnToCall: String,
    val takeOver: String,
    val callIncoming: String,
    val callRinging: String,
    val callDialing: String,
    val callInProgress: String,
    val callOn: String,
    val callHeld: String,
    val callReconnecting: String,
    val onHoldFor: String,
    val callWaiting: String,
    val callBetweenOwnLines: String,
    val unknownNumber: String,

    val micListenOnly: String,
    val micEnable: String,
    val micUnavailable: String,
    val audioStartFailed: String,
    val speakerFailed: String,
    val audioDeviceLost: String,

    val channelIncoming: String,
    val channelOngoing: String,
    val channelMessages: String,
) {
    /**
     * Formats a localized command failure message for client-side validation errors.
     */
    fun failed(what: String, why: String) = failure.fill("what" to what, "why" to why)
}

/** Set by `TelrioStore`, before anything is shown and whenever Android changes the app's language. */
internal lateinit var T: Texts

/**
 * Puts `args` into the places a sentence names in braces, as the core's `fill` does: what
 * fills a place is not read again for places of its own.
 */
internal fun String.fill(vararg args: Pair<String, Any?>): String {
    val said = StringBuilder(length + 16)
    var rest = 0
    while (true) {
        val open = indexOf('{', rest)
        if (open < 0) break
        said.append(this, rest, open)
        val close = indexOf('}', open + 1)
        val value = if (close < 0) null else args.firstOrNull { it.first == substring(open + 1, close) }
        if (value == null) {
            said.append('{')
            rest = open + 1
        } else {
            said.append(value.second)
            rest = close + 1
        }
    }
    return said.append(this, rest, length).toString()
}
