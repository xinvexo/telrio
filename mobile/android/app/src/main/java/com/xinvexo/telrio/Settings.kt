package com.xinvexo.telrio

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings as SystemSettings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

@Composable
private fun Section(label: String) {
    Text(
        label,
        Modifier.padding(start = 16.dp, top = 18.dp, bottom = 8.dp),
        color = MaterialTheme.colorScheme.primary,
        style = MaterialTheme.typography.titleSmall,
    )
}

@Composable
internal fun Devices(store: TelrioStore, open: (String) -> Unit, openSettings: () -> Unit) {
    val state = store.state
    var renameId by remember { mutableStateOf<String?>(null) }
    val devices = remember(state.devices) { state.devices.values.sortedBy(Device::deviceId) }
    val onlineCount = remember(devices) { devices.count(Device::online) }

    Header(T.tabDevices) {
        if (devices.isNotEmpty()) {
            Text(
                T.gatewaysOnline.fill("online" to onlineCount, "total" to devices.size),
                Modifier.padding(end = 16.dp),
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }

    if (devices.isEmpty()) {
        Column(
            Modifier.fillMaxSize().padding(horizontal = 32.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
        ) {
            Icon(TelrioIcons.SimCard, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                if (state.connection.isSessionActive) T.gatewaysNone else T.notConnected,
                style = MaterialTheme.typography.titleMedium,
                textAlign = TextAlign.Center,
            )
            Text(
                if (state.connection.isSessionActive) T.gatewaysNoneAbout else T.gatewaysAfterConnect,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            if (!state.connection.isSessionActive) {
                FilledTonalButton(onClick = openSettings) { Text(T.serverConnection) }
            }
        }
    } else {
        LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
            item(key = "sec-gw", contentType = "sec") { Section(T.gateways) }
            items(devices, key = Device::deviceId, contentType = { "device" }) { device ->
                val projection = state.projections[device.deviceId]
                val hasUpdate = projection?.software?.newer != null
                val count = device.lines.count(Line::registered)
                val isFault = device.online && projection?.isSlotFault == true && count == 0
                val status = when {
                    !device.online -> T.offline
                    isFault -> T.cardFault
                    count == 1 -> T.lineOnlineOne
                    else -> T.linesOnline.fill("n" to count)
                }
                val subtitle = listOfNotNull(
                    device.deviceModel.takeIf { it.isNotEmpty() && it != device.deviceName },
                    projection?.currentCardLabel?.takeIf(String::isNotEmpty)?.let { T.currentCardIs.fill("name" to it) },
                    device.battery?.let { bat -> if (bat.charging) "${bat.percent}% ${T.charging}" else "${bat.percent}%" },
                ).joinToString(" · ")
                ListItem(
                    modifier = Modifier.combinedClickable(
                        onClick = { open(device.deviceId) },
                        onLongClick = { renameId = device.deviceId },
                    ),
                    leadingContent = {
                        Icon(
                            TelrioIcons.SimCard,
                            null,
                            tint = when {
                                !device.online -> MaterialTheme.colorScheme.onSurfaceVariant
                                isFault -> MaterialTheme.colorScheme.error
                                else -> MaterialTheme.colorScheme.primary
                            },
                        )
                    },
                    headlineContent = {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(device.deviceName, Modifier.weight(1f, fill = false), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            if (hasUpdate) {
                                Text(
                                    T.updateBadge,
                                    color = MaterialTheme.colorScheme.primary,
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                        }
                    },
                    supportingContent = if (subtitle.isNotEmpty()) ({ Text(subtitle) }) else null,
                    trailingContent = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                status,
                                color = if (isFault) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null)
                        }
                    },
                )
            }
        }
    }
    state.devices[renameId]?.let { RenameDevice(store.client, it) { renameId = null } }
}

@Composable
internal fun Settings(store: TelrioStore, prefs: Preferences) {
    val state = store.state
    val connection = state.connection
    Header(T.tabSettings)
    LazyColumn(contentPadding = PaddingValues(bottom = 24.dp)) {
        item(key = "sec-server", contentType = "server") {
            Section(T.server)
            val notice = connection.statusNotice
                ?: T.connUnconfiguredNotice.takeIf { !connection.isSessionActive && prefs.hubHost.isBlank() }
            ListItem(
                headlineContent = { Text(T.serverConnection) },
                supportingContent = notice?.let { msg ->
                    {
                        Text(
                            msg,
                            color = if (connection.statusNotice != null) MaterialTheme.colorScheme.error
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                trailingContent = if (connection.badgeText.isNotEmpty()) {
                    {
                        Text(
                            connection.badgeText,
                            style = MaterialTheme.typography.labelLarge,
                            color = if (state.connected) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                } else null,
            )
            // The server's version is one more thing known of it, for as long as it says so.
            connection.software?.let {
                SoftwareRow(T.serverVersion, it, check = store.client::checkHubUpdates, upgrade = store.client::upgradeHub)
            }
            ServerForm(store, prefs)
        }

        item(key = "sec-general", contentType = "general") {
            HorizontalDivider(Modifier.padding(top = 16.dp))
            Section(T.general)
            ListItem(
                modifier = Modifier.clickable { store.client.setP2pMedia(!prefs.enableP2pMedia) },
                headlineContent = { Text(T.p2pTitle) },
                trailingContent = { Switch(checked = prefs.enableP2pMedia, onCheckedChange = store.client::setP2pMedia) },
            )
            ListItem(
                modifier = Modifier.clickable { store.client.setCollapseOtp(!prefs.collapseOtpBody) },
                headlineContent = { Text(T.collapseCodeTitle) },
                trailingContent = { Switch(checked = prefs.collapseOtpBody, onCheckedChange = store.client::setCollapseOtp) },
            )
            BackgroundKeepAliveToggle(store, state)
            SoftwareRow(T.appVersion, state.app, check = store.client::checkAppUpdate, upgrade = store.client::upgradeApp)
        }
    }
}

@SuppressLint("BatteryLife")
@Composable
private fun BackgroundKeepAliveToggle(store: TelrioStore, state: ClientState) {
    val context = LocalContext.current
    val active = state.keepAlive && state.batteryUnrestricted
    val batteryPrompt = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val granted = context.getSystemService(PowerManager::class.java)
            ?.isIgnoringBatteryOptimizations(context.packageName) == true
        store.setKeepAlive(granted)
    }
    fun toggle(enable: Boolean) {
        if (!enable) {
            store.setKeepAlive(false)
            return
        }
        val unrestricted = context.getSystemService(PowerManager::class.java)
            ?.isIgnoringBatteryOptimizations(context.packageName) == true
        if (unrestricted) {
            store.setKeepAlive(true)
        } else {
            val direct = Intent(
                SystemSettings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                Uri.parse("package:${context.packageName}"),
            )
            if (runCatching { batteryPrompt.launch(direct) }.isFailure) {
                runCatching { batteryPrompt.launch(Intent(SystemSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)) }
            }
        }
    }
    ListItem(
        modifier = Modifier.clickable { toggle(!active) },
        headlineContent = { Text(T.keepAlive) },
        trailingContent = { Switch(checked = active, onCheckedChange = ::toggle) },
    )
}

@Composable
private fun ServerForm(store: TelrioStore, prefs: Preferences) {
    val connection = store.state.connection
    val locked = connection.isSessionActive
    val focus = LocalFocusManager.current
    var host by rememberSaveable(prefs.hubHost) { mutableStateOf(prefs.hubHost) }
    var port by rememberSaveable(prefs.hubPort) { mutableStateOf(prefs.hubPort.toString()) }
    var tls by rememberSaveable(prefs.hubTls) { mutableStateOf(prefs.hubTls) }
    var token by rememberSaveable(prefs.token) { mutableStateOf(prefs.token) }
    var name by rememberSaveable(prefs.clientName) { mutableStateOf(prefs.clientName) }
    val check = remember(host, port, token) { store.client.validate(host, port, token) }
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedTextField(host, { host = it }, Modifier.weight(1f), enabled = !locked,
                label = { Text(T.serverAddress) }, placeholder = { Text(T.serverAddressHint) }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next))
            OutlinedTextField(port, { port = it }, Modifier.width(104.dp), enabled = !locked,
                label = { Text(T.port) }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Next))
        }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Text(T.serverTls, Modifier.weight(1f))
            Switch(checked = tls, enabled = !locked, onCheckedChange = { on ->
                // A port that is the default of the other way follows the switch.
                if (port.trim() == (if (on) "9472" else "443")) port = if (on) "443" else "9472"
                tls = on
            })
        }
        OutlinedTextField(token, { token = it }, Modifier.fillMaxWidth(), enabled = !locked,
            label = { Text(T.accessToken) }, placeholder = { Text(T.accessTokenHint) }, singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Next))
        OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), enabled = !locked,
            label = { Text(T.clientName) }, singleLine = true,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { focus.clearFocus() }))
        if (!locked) check.hint?.let {
            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }
        if (locked) {
            OutlinedButton(onClick = { focus.clearFocus(); store.client.disconnect() }, modifier = Modifier.fillMaxWidth()) {
                Text(T.disconnect, color = MaterialTheme.colorScheme.error)
            }
        } else {
            Button(enabled = check.valid, modifier = Modifier.fillMaxWidth(), onClick = {
                focus.clearFocus()
                store.client.connect(host.trim(), port.trim(), tls, token.trim(), name.trim())
            }) { Text(T.connect) }
        }
    }
}

@Composable
internal fun DeviceDetails(store: TelrioStore, deviceId: String, back: () -> Unit) {
    val context = LocalContext.current
    val state = store.state
    val device = state.devices[deviceId]
    val projection = state.projections[deviceId]
    var rename by remember { mutableStateOf(false) }
    Header(device?.deviceName ?: T.gateway, back)
    if (device == null) return EmptyList(TelrioIcons.SimCard, T.gatewayGone)
    LazyColumn(contentPadding = PaddingValues(bottom = 16.dp)) {
        item(key = "dev-status", contentType = "status") {
            Section(T.deviceStatus)
            ListItem(modifier = Modifier.clickable { rename = true }, headlineContent = { Text(T.deviceName) },
                supportingContent = { Text(device.deviceName) }, trailingContent = { Icon(Icons.Default.Edit, T.renameDevice) })
            Property(T.connectionStatus, if (device.online) T.online else T.offline)
            if (device.deviceModel.isNotBlank()) Property(T.deviceModel, device.deviceModel)
            projection?.software?.let {
                SoftwareRow(T.gatewayVersion, it, upgrade = { store.client.upgradeNode(deviceId) })
            }
            Property(T.currentCard, projection?.currentCardWithTail ?: T.cardReading)
            projection?.euiccEid?.takeIf(String::isNotEmpty)?.let { eid ->
                ListItem(
                    modifier = Modifier.clickable {
                        copySensitiveText(context, eid)
                        store.notice(T.eidCopied)
                    },
                    headlineContent = { Text(T.esimEid) },
                    trailingContent = {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                "…${eid.takeLast(8)}",
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Icon(TelrioIcons.ContentCopy, T.esimEid, Modifier.size(18.dp))
                        }
                    },
                )
            }
            device.battery?.let { battery ->
                val charging = if (battery.charging) " ${T.charging}" else ""
                Property(T.battery, "${battery.percent}%$charging · ${battery.tempC}°C")
            }
            Property(T.baseband, projection?.basebandLabel.orEmpty())
            if (device.hasCellular) {
                ListItem(headlineContent = { Text(T.radio) }, trailingContent = {
                    Switch(checked = !device.flightMode, enabled = device.online && state.connected,
                        onCheckedChange = { store.client.flightMode(deviceId, !it) })
                })
            }
            HorizontalDivider()
            Section(T.cardsSection.fill("n" to (projection?.readyLineCount ?: 0)))
            if (projection?.temporarilyBorrowingCard == true) {
                Text(
                    T.borrowingCard,
                    Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            projection?.esimInstall?.let { inst ->
                Box(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                    EsimInstallProgressBlock(inst, showSubtitle = true)
                }
            }
            if (projection?.cards.isNullOrEmpty()) ListItem(headlineContent = {
                Text(projection?.emptyNotice ?: T.noCardInfo)
            })
        }
        items(projection?.cards.orEmpty(), key = { it.iccid.ifEmpty { it.name } }, contentType = { "card" }) { card ->
            CardRow(store, device, card)
        }
        if (projection?.isEuicc == true) {
            item(key = "add-esim-btn", contentType = "action") {
                val canAdd = device.online && state.connected && projection.esimInstall == null
                Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)) {
                    FilledTonalButton(
                        onClick = { store.client.startAddEsim(deviceId) },
                        enabled = canAdd,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(TelrioIcons.QrCode, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(T.addEsim)
                    }
                }
            }
        }
    }
    if (rename) RenameDevice(store.client, device) { rename = false }
    projection?.esimAdd?.let { add ->
        AddEsimSheet(
            store = store,
            add = add,
            euiccEid = projection.euiccEid,
            fallbackInstall = projection.esimInstall,
        )
    }
}

/**
 * A program's version, among what else is known of the program: the version it runs, where it
 * stands with the releases when there is something to say, and the one thing that can be done
 * about it, which a tap on the row does: to look at the releases again, or, once the user has
 * agreed to it, to become the newer one.
 */
@Composable
private fun SoftwareRow(label: String, software: Software, check: () -> Unit = {}, upgrade: () -> Unit) {
    var asking by remember { mutableStateOf(false) }
    val statusColor = when (software.tone) {
        "ready", "available" -> MaterialTheme.colorScheme.primary
        "busy" -> MaterialTheme.colorScheme.tertiary
        "failed" -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val act = when (software.action) {
        "upgrade" -> ({ asking = true })
        "check" -> check
        else -> null
    }
    ListItem(
        modifier = if (act != null) Modifier.clickable(onClick = act) else Modifier,
        headlineContent = { Text(label) },
        supportingContent = if (software.status.isNotEmpty()) ({ Text(software.status, color = statusColor) }) else null,
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(software.version, style = MaterialTheme.typography.bodyLarge)
                when {
                    software.action == "upgrade" -> Text(
                        T.upgrade,
                        color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.labelLarge,
                    )
                    software.action == "check" -> Icon(Icons.Default.Refresh, T.checkUpdates, Modifier.size(18.dp))
                    software.tone == "busy" -> CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                }
            }
        },
    )
    val release = software.newer
    if (asking && release != null) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text(release.confirmTitle) },
            text = { Text(release.confirmBody) },
            dismissButton = { TextButton(onClick = { asking = false }) { Text(T.cancel) } },
            confirmButton = {
                TextButton(onClick = {
                    asking = false
                    upgrade()
                }) { Text(T.upgradeNow) }
            },
        )
    }
}

@Composable
private fun Property(label: String, value: String) {
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(24.dp)) {
        Text(label)
        Box(Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) {
            Text(value, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun RenameDevice(client: NativeClient, device: Device, dismiss: () -> Unit) {
    var name by remember(device.deviceId) { mutableStateOf(device.deviceName) }
    AlertDialog(onDismissRequest = dismiss, title = { Text(T.renameDevice) }, text = {
        Column {
            OutlinedTextField(name, { name = it }, singleLine = true, label = { Text(T.deviceName) })
            if (device.deviceModel.isNotEmpty() && device.deviceModel != device.deviceName) {
                TextButton(onClick = { client.rename(device.deviceId, ""); dismiss() }) { Text(T.restoreDefaultName) }
            }
        }
    }, dismissButton = { TextButton(onClick = dismiss) { Text(T.cancel) } }, confirmButton = {
        TextButton(onClick = { client.rename(device.deviceId, name.trim()); dismiss() }) { Text(T.save) }
    })
}

@Composable
private fun CardRow(store: TelrioStore, device: Device, card: SimCard) {
    val state = store.state
    // A command for this card that waits for its answer is work in progress on the row, and
    // looks like the line's own: what the line says once the answer is there (in the same
    // words, when it is told to change its access) follows on without a break.
    val op = state.cardOp?.takeIf { it.deviceId == device.deviceId && it.iccid == card.iccid }
    val installing = state.projections[device.deviceId]?.esimInstall != null
    val choosable = state.connected && device.online && card.iccid.isNotBlank()
    val enabled = choosable && state.cardOp == null && !installing
    var expanded by remember(card.iccid) { mutableStateOf(false) }
    var renamingEsim by remember(card.iccid) { mutableStateOf(false) }
    var deletingEsim by remember(card.iccid) { mutableStateOf(false) }
    val modes = listOf(T.lineOffChoice, "VoWiFi", "VoLTE")
    val current = when (card.mode) { "vowifi" -> 1; "volte" -> 2; else -> 0 }
    val label = op?.statusLabel ?: card.status
    val working = op != null || (device.online && card.tone == "pending")
    ListItem(
        modifier = if (card.isEsim && enabled) {
            Modifier.combinedClickable(onClick = {}, onLongClick = { expanded = true })
        } else {
            Modifier
        },
        headlineContent = { Text(card.name + if (card.isCurrent) " · ${T.currentCard}" else "") },
        supportingContent = {
            Column {
                Text(listOfNotNull(card.number, card.provider.takeIf { it != card.name },
                    card.iccid.takeIf { it.isNotEmpty() }?.let { "…${it.takeLast(6)}" })
                    .filter(String::isNotBlank).joinToString(" · "))
                if (op == null && card.detail.isNotBlank()) {
                    Text(card.detail, color = if (card.tone == "failed") MaterialTheme.colorScheme.error
                        else MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        },
        trailingContent = {
            Box {
                // The row of the command under way keeps its colours: only its choices wait.
                TextButton(enabled = enabled || op != null, onClick = { if (enabled) expanded = true }) {
                    AnimatedVisibility(working) {
                        Row {
                            CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(6.dp))
                        }
                    }
                    AnimatedContent(label, transitionSpec = { fadeIn() togetherWith fadeOut() }) { Text(it) }
                    if (enabled) Icon(Icons.Default.ArrowDropDown, T.lineMode)
                }
                DropdownMenu(expanded && enabled, onDismissRequest = { expanded = false }) {
                    for ((index, mode) in modes.withIndex()) {
                        if (index == 2 && !card.canVolte) continue
                        DropdownMenuItem(text = { Text(mode) }, enabled = index != current,
                            trailingIcon = { if (index == current) Icon(Icons.Default.Check, T.chosen) },
                            onClick = {
                                expanded = false
                                store.client.setLineMode(device.deviceId, card.iccid, index)
                            })
                    }
                    if (card.canSwitchProfile) DropdownMenuItem(text = { Text(T.switchEsim) }, onClick = {
                        expanded = false
                        store.client.switchEsim(device.deviceId, card.iccid)
                    })
                    if (card.isEsim) {
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text(T.renameEsim) },
                            onClick = {
                                expanded = false
                                renamingEsim = true
                            },
                        )
                        if (card.nickname.isNotEmpty()) {
                            DropdownMenuItem(
                                text = { Text(T.restoreDefaultName) },
                                onClick = {
                                    expanded = false
                                    store.client.renameEsim(device.deviceId, card.iccid, "")
                                },
                            )
                        }
                        DropdownMenuItem(
                            text = { Text(T.deleteEsim, color = MaterialTheme.colorScheme.error) },
                            onClick = {
                                expanded = false
                                deletingEsim = true
                            },
                        )
                    }
                }
            }
        },
    )

    if (renamingEsim) {
        var nickname by remember(card.iccid) { mutableStateOf(card.nickname.ifEmpty { card.name }) }
        val hint = if (card.defaultName.isNotEmpty()) {
            T.esimNicknameOrDefault.fill("name" to card.defaultName)
        } else {
            T.esimNicknameHint
        }
        AlertDialog(
            onDismissRequest = { renamingEsim = false },
            title = { Text(T.renameEsim) },
            text = {
                OutlinedTextField(
                    value = nickname,
                    onValueChange = { nickname = it },
                    singleLine = true,
                    placeholder = { Text(hint) },
                )
            },
            dismissButton = { TextButton(onClick = { renamingEsim = false }) { Text(T.cancel) } },
            confirmButton = {
                TextButton(onClick = {
                    store.client.renameEsim(device.deviceId, card.iccid, nickname.trim())
                    renamingEsim = false
                }) { Text(T.save) }
            },
        )
    }

    if (deletingEsim) {
        val display = card.name.ifBlank { card.iccid }
        AlertDialog(
            onDismissRequest = { deletingEsim = false },
            title = { Text(T.deleteEsim) },
            text = { Text(T.deleteEsimConfirm.fill("name" to display)) },
            dismissButton = { TextButton(onClick = { deletingEsim = false }) { Text(T.cancel) } },
            confirmButton = {
                TextButton(onClick = {
                    store.client.deleteEsim(device.deviceId, card.iccid)
                    deletingEsim = false
                }) { Text(T.deleteEsim, color = MaterialTheme.colorScheme.error) }
            },
        )
    }
}
