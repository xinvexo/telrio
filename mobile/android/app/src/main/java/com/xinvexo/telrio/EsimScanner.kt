@file:OptIn(ExperimentalMaterial3Api::class)

package com.xinvexo.telrio

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.net.Uri
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.provider.Settings
import android.util.Size
import android.view.HapticFeedbackConstants
import android.view.Surface
import android.view.TextureView
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size as ComposeSize
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.io.IOException
import java.nio.ByteBuffer
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun EsimInstallProgressBlock(inst: EsimInstall, showSubtitle: Boolean) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
            Text(inst.status, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            if (inst.stepTotal > 0) {
                Text(
                    "${inst.stepDone}/${inst.stepTotal}",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (showSubtitle) {
            Text(
                if (inst.iccid.isEmpty()) inst.smdp else "${inst.smdp} · …${inst.iccid.takeLast(6)}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (inst.stepTotal > 0) {
            LinearProgressIndicator(
                progress = { inst.stepDone.toFloat() / inst.stepTotal.toFloat() },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
internal fun AddEsimSheet(
    store: TelrioStore,
    add: EsimAdd,
    euiccEid: String?,
    fallbackInstall: EsimInstall?,
) {
    val context = LocalContext.current
    val view = LocalView.current
    val focus = LocalFocusManager.current
    val scope = rememberCoroutineScope()

    val hasCamera = remember(context) { context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) }
    var isManualMode by rememberSaveable(add.deviceId) { mutableStateOf(!hasCamera) }
    var smdpText by rememberSaveable(add.deviceId) { mutableStateOf(add.smdp) }
    var matchingCodeText by rememberSaveable(add.deviceId) { mutableStateOf(add.matchingCode) }
    var confirmationCode by rememberSaveable(add.deviceId, add.preview?.iccid) { mutableStateOf("") }
    var torchOn by remember { mutableStateOf(false) }
    var flashSupported by remember { mutableStateOf(false) }
    var decodingImage by remember { mutableStateOf(false) }

    LaunchedEffect(add.smdp, add.matchingCode) {
        if (add.smdp.isNotEmpty() && smdpText != add.smdp) smdpText = add.smdp
        if (add.matchingCode.isNotEmpty() && matchingCodeText != add.matchingCode) matchingCodeText = add.matchingCode
    }

    var hasCameraPermission by remember(context) {
        mutableStateOf(context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    LaunchedEffect(store.state.visible, context) {
        if (store.state.visible) {
            hasCameraPermission = context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        } else {
            torchOn = false
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasCameraPermission = it
    }
    var requestedCamera by rememberSaveable(add.deviceId) { mutableStateOf(false) }
    if (add.preview == null && !isManualMode && hasCamera && !hasCameraPermission && !requestedCamera) {
        SideEffect {
            requestedCamera = true
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    val latestDeviceId by rememberUpdatedState(add.deviceId)
    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        val deviceId = latestDeviceId
        torchOn = false
        decodingImage = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { previewEsimFromImageUri(context, store.client, deviceId, uri) }
            } finally {
                decodingImage = false
            }
        }
    }

    val checking = add.stage == "checking" || decodingImage
    fun editManual(raw: String, fromSmdp: Boolean) {
        val split = store.client.splitEsimLpa(raw)
        if (split != null) {
            smdpText = split.first
            matchingCodeText = split.second
        } else if (fromSmdp) {
            smdpText = raw
        } else {
            matchingCodeText = raw
        }
    }

    Dialog(
        onDismissRequest = {
            if (add.canCancel) {
                torchOn = false
                store.client.cancelAddEsim(add.deviceId)
            }
        },
        properties = DialogProperties(
            dismissOnBackPress = false,
            dismissOnClickOutside = false,
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        BackHandler {
            if (add.preview == null && isManualMode && hasCamera && add.canCancel && !checking) {
                focus.clearFocus()
                isManualMode = false
            } else if (add.canCancel) {
                torchOn = false
                store.client.cancelAddEsim(add.deviceId)
            }
        }

        val preview = add.preview
        when {
            preview != null -> ConfirmInstallPage(
                store = store,
                add = add,
                preview = preview,
                euiccEid = euiccEid,
                fallbackInstall = fallbackInstall,
                confirmationCode = confirmationCode,
                onConfirmationCodeChange = { confirmationCode = it },
            )
            isManualMode -> ManualEntryPage(
                store = store,
                add = add,
                hasCamera = hasCamera,
                checking = checking,
                smdpText = smdpText,
                matchingCodeText = matchingCodeText,
                onSmdpChange = { editManual(it, true) },
                onMatchingCodeChange = { editManual(it, false) },
                onBackToScanner = { focus.clearFocus(); isManualMode = false },
                onPickImage = { imagePicker.launch("image/*") },
            )
            else -> FullScreenScannerPage(
                store = store,
                add = add,
                hasCameraPermission = hasCameraPermission,
                checking = checking,
                torchOn = torchOn,
                flashSupported = flashSupported,
                onFlashSupported = { flashSupported = it },
                onToggleTorch = {
                    torchOn = !torchOn
                    view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                },
                onMatched = {
                    torchOn = false
                    view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                },
                onPickImage = { torchOn = false; imagePicker.launch("image/*") },
                onSwitchManual = { torchOn = false; isManualMode = true },
                onOpenSettings = {
                    runCatching {
                        context.startActivity(
                            Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.fromParts("package", context.packageName, null),
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                        )
                    }
                },
            )
        }
    }
}

@Composable
private fun FloatingCapsuleCta(title: String, busy: Boolean = false, enabled: Boolean, onClick: () -> Unit) {
    Box(
        Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .imePadding()
            .padding(horizontal = 20.dp, vertical = 10.dp),
    ) {
        Button(
            onClick = onClick,
            enabled = enabled,
            modifier = Modifier.fillMaxWidth().height(50.dp),
            shape = CircleShape,
        ) {
            if (busy) {
                CircularProgressIndicator(
                    Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary,
                )
                Spacer(Modifier.width(10.dp))
            }
            Text(title, style = MaterialTheme.typography.titleSmall)
        }
    }
}

@Composable
private fun FullScreenScannerPage(
    store: TelrioStore,
    add: EsimAdd,
    hasCameraPermission: Boolean,
    checking: Boolean,
    torchOn: Boolean,
    flashSupported: Boolean,
    onFlashSupported: (Boolean) -> Unit,
    onToggleTorch: () -> Unit,
    onMatched: () -> Unit,
    onPickImage: () -> Unit,
    onSwitchManual: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    val active = hasCameraPermission && add.canSubmit && !checking && store.state.visible

    Box(Modifier.fillMaxSize().background(Color.Black)) {
        if (hasCameraPermission) {
            Camera2QrScanner(
                client = store.client,
                deviceId = add.deviceId,
                paused = !active,
                torchOn = torchOn && active,
                modifier = Modifier.fillMaxSize(),
                onFlashSupported = onFlashSupported,
                onMatched = onMatched,
            )
        }

        ScannerViewfinderOverlay(
            prompt = T.scanQrPrompt,
            permissionDenied = !hasCameraPermission,
            checking = checking,
            checkingSmdp = add.smdp,
            onOpenSettings = onOpenSettings,
        )

        Column(Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding()) {
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Surface(
                    onClick = { if (add.canCancel) store.client.cancelAddEsim(add.deviceId) },
                    enabled = add.canCancel,
                    shape = CircleShape,
                    color = Color.White.copy(alpha = 0.16f),
                    border = BorderStroke(0.75.dp, Color.White.copy(alpha = 0.2f)),
                    modifier = Modifier.size(42.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(Icons.Default.Close, T.cancel, tint = Color.White, modifier = Modifier.size(20.dp))
                    }
                }
                Text(
                    T.addEsim,
                    Modifier.weight(1f),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.White,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.size(42.dp))
            }

            Spacer(Modifier.weight(1f))

            Column(
                Modifier.fillMaxWidth().padding(horizontal = 24.dp).padding(bottom = 26.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(18.dp),
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(56.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (hasCameraPermission && flashSupported) {
                        ScannerRoundControl(
                            icon = if (torchOn) TelrioIcons.FlashlightOn else TelrioIcons.FlashlightOff,
                            label = T.torch,
                            lit = torchOn,
                            enabled = active,
                            onClick = onToggleTorch,
                        )
                    }
                    ScannerRoundControl(
                        icon = TelrioIcons.Photo,
                        label = T.photoAlbum,
                        lit = false,
                        enabled = add.canSubmit && !checking,
                        onClick = onPickImage,
                    )
                }

                Surface(
                    onClick = onSwitchManual,
                    enabled = add.canSubmit && !checking,
                    shape = CircleShape,
                    color = Color.White.copy(alpha = 0.16f),
                    border = BorderStroke(0.75.dp, Color.White.copy(alpha = 0.22f)),
                ) {
                    Row(
                        Modifier.padding(horizontal = 22.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(TelrioIcons.Keyboard, null, tint = Color.White, modifier = Modifier.size(18.dp))
                        Text(T.enterCodeManually, style = MaterialTheme.typography.labelLarge, color = Color.White)
                    }
                }
            }
        }
    }
}

@Composable
private fun ScannerRoundControl(icon: ImageVector, label: String, lit: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Surface(
            onClick = onClick,
            enabled = enabled,
            shape = CircleShape,
            color = if (lit) Color.White else Color.White.copy(alpha = 0.16f),
            border = if (lit) null else BorderStroke(0.75.dp, Color.White.copy(alpha = 0.22f)),
            modifier = Modifier.size(56.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(icon, label, tint = if (lit) Color.Black else Color.White, modifier = Modifier.size(23.dp))
            }
        }
        Text(label, style = MaterialTheme.typography.labelSmall, color = Color.White.copy(alpha = if (enabled) 0.88f else 0.45f))
    }
}

@Composable
private fun ScannerViewfinderOverlay(
    prompt: String,
    permissionDenied: Boolean,
    checking: Boolean,
    checkingSmdp: String,
    onOpenSettings: () -> Unit,
) {
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val sideDp = min(max(maxWidth.value - 112f, 212f), 256f).dp
        val centerYOffset = (maxHeight * 0.44f) - (maxHeight * 0.5f)

        Canvas(Modifier.fillMaxSize().graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen }) {
            val side = sideDp.toPx()
            val r = 28.dp.toPx()
            val arm = 28.dp.toPx()
            val d = r * 2f
            val cy = size.height * 0.44f
            val l = (size.width - side) * 0.5f
            val t = cy - side * 0.5f
            val ri = l + side
            val b = t + side

            drawRect(Color.Black.copy(alpha = 0.48f))
            drawRoundRect(Color.Transparent, Offset(l, t), ComposeSize(side, side), CornerRadius(r, r), blendMode = BlendMode.Clear)
            drawRoundRect(Color.White.copy(alpha = 0.16f), Offset(l, t), ComposeSize(side, side), CornerRadius(r, r), style = Stroke(1.dp.toPx()))

            val brackets = Path().apply {
                for ((sx, sy, arc, startDeg, exy) in listOf(
                    Quint(l, t + r + arm, Rect(l, t, l + d, t + d), 180f, Offset(l + r + arm, t)),
                    Quint(ri - r - arm, t, Rect(ri - d, t, ri, t + d), 270f, Offset(ri, t + r + arm)),
                    Quint(ri, b - r - arm, Rect(ri - d, b - d, ri, b), 0f, Offset(ri - r - arm, b)),
                    Quint(l + r + arm, b, Rect(l, b - d, l + d, b), 90f, Offset(l, b - r - arm)),
                )) {
                    moveTo(sx, sy)
                    arcTo(arc, startDeg, 90f, false)
                    lineTo(exy.x, exy.y)
                }
            }
            drawPath(brackets, Color.White, style = Stroke(3.5.dp.toPx(), cap = StrokeCap.Round))
        }

        Box(Modifier.align(Alignment.Center).offset(y = centerYOffset).size(sideDp), contentAlignment = Alignment.Center) {
            if (permissionDenied) {
                Column(
                    Modifier.padding(18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(TelrioIcons.QrCode, null, tint = Color.White.copy(alpha = 0.85f), modifier = Modifier.size(30.dp))
                    Text(T.cameraPermissionNeeded, style = MaterialTheme.typography.bodySmall, color = Color.White.copy(alpha = 0.85f), textAlign = TextAlign.Center)
                    Button(
                        onClick = onOpenSettings,
                        colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Color.Black),
                        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                    ) { Text(T.openSettings, style = MaterialTheme.typography.labelMedium) }
                }
            } else if (checking) {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = Color(0xCC1E1F24),
                    border = BorderStroke(0.75.dp, Color.White.copy(alpha = 0.16f)),
                    modifier = Modifier.padding(16.dp),
                ) {
                    Column(
                        Modifier.padding(horizontal = 20.dp, vertical = 18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        CircularProgressIndicator(Modifier.size(26.dp), strokeWidth = 2.5.dp, color = Color.White)
                        Text(T.esimChecking, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = Color.White, textAlign = TextAlign.Center)
                        if (checkingSmdp.isNotEmpty()) {
                            Text(checkingSmdp, style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace, color = Color.White.copy(alpha = 0.72f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }

        if (!permissionDenied) {
            Text(
                prompt,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = Color.White.copy(alpha = 0.88f),
                textAlign = TextAlign.Center,
                modifier = Modifier.align(Alignment.Center).offset(y = centerYOffset + sideDp * 0.5f + 28.dp).padding(horizontal = 32.dp),
            )
        }
    }
}

private data class Quint(val sx: Float, val sy: Float, val arc: Rect, val startDeg: Float, val end: Offset)

@Composable
private fun ManualEntryPage(
    store: TelrioStore,
    add: EsimAdd,
    hasCamera: Boolean,
    checking: Boolean,
    smdpText: String,
    matchingCodeText: String,
    onSmdpChange: (String) -> Unit,
    onMatchingCodeChange: (String) -> Unit,
    onBackToScanner: () -> Unit,
    onPickImage: () -> Unit,
) {
    val focus = LocalFocusManager.current
    val canPreview = add.canSubmit && !checking && smdpText.isNotBlank()
    val mono = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (hasCamera) T.manualEntryTitle else T.addEsim, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                navigationIcon = {
                    if (hasCamera) {
                        IconButton(onClick = onBackToScanner, enabled = add.canCancel && !checking) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, T.scanQr)
                        }
                    } else {
                        IconButton(onClick = { store.client.cancelAddEsim(add.deviceId) }, enabled = add.canCancel) {
                            Icon(Icons.Default.Close, T.cancel)
                        }
                    }
                },
                actions = {
                    if (hasCamera) {
                        TextButton(onClick = { store.client.cancelAddEsim(add.deviceId) }, enabled = add.canCancel) {
                            Text(T.cancel)
                        }
                    }
                },
            )
        },
        bottomBar = {
            FloatingCapsuleCta(
                title = if (checking) T.esimChecking else T.esimPreviewCheck,
                busy = checking,
                enabled = canPreview,
            ) {
                focus.clearFocus()
                store.client.previewEsimManual(add.deviceId, smdpText, matchingCodeText)
            }
        },
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            OutlinedTextField(
                value = smdpText,
                onValueChange = onSmdpChange,
                modifier = Modifier.fillMaxWidth(),
                enabled = !checking,
                singleLine = true,
                label = { Text(T.esimSmdpAddress) },
                placeholder = { Text("smdp.example.com") },
                trailingIcon = if (smdpText.isNotEmpty() && !checking) ({
                    IconButton(onClick = { onSmdpChange("") }) { Icon(Icons.Default.Close, null) }
                }) else null,
                textStyle = mono,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
                keyboardActions = KeyboardActions(onNext = { focus.moveFocus(FocusDirection.Down) }),
            )

            OutlinedTextField(
                value = matchingCodeText,
                onValueChange = onMatchingCodeChange,
                modifier = Modifier.fillMaxWidth(),
                enabled = !checking,
                singleLine = true,
                label = { Text(T.activationCode) },
                trailingIcon = if (matchingCodeText.isNotEmpty() && !checking) ({
                    IconButton(onClick = { onMatchingCodeChange("") }) { Icon(Icons.Default.Close, null) }
                }) else null,
                textStyle = mono,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = {
                    focus.clearFocus()
                    if (canPreview) store.client.previewEsimManual(add.deviceId, smdpText, matchingCodeText)
                }),
            )

            OutlinedButton(
                onClick = onPickImage,
                enabled = add.canSubmit && !checking,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(TelrioIcons.Photo, null, Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(T.chooseQrImage)
            }
        }
    }
}

@Composable
private fun ConfirmInstallPage(
    store: TelrioStore,
    add: EsimAdd,
    preview: EsimPreview,
    euiccEid: String?,
    fallbackInstall: EsimInstall?,
    confirmationCode: String,
    onConfirmationCodeChange: (String) -> Unit,
) {
    val focus = LocalFocusManager.current
    val installing = add.stage == "installing"
    val canInstall = add.canSubmit && (!preview.confirmationCodeRequired || confirmationCode.isNotBlank())

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(T.addEsim, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                navigationIcon = {
                    IconButton(onClick = { store.client.cancelAddEsim(add.deviceId) }, enabled = add.canCancel) {
                        Icon(Icons.Default.Close, T.cancel)
                    }
                },
            )
        },
        bottomBar = {
            FloatingCapsuleCta(title = T.esimConfirmInstall, enabled = canInstall) {
                focus.clearFocus()
                store.client.installEsim(add.deviceId, confirmationCode)
            }
        },
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (preview.provider.isNotEmpty()) PreviewMetaRow(T.esimProvider, preview.provider, mono = false)
                    if (preview.profileName.isNotEmpty()) PreviewMetaRow(T.esimProfileName, preview.profileName, mono = false)
                    PreviewMetaRow("ICCID", preview.iccid, mono = true)
                    PreviewMetaRow(T.esimSmdp, preview.smdp, mono = true)
                    if (!euiccEid.isNullOrBlank()) PreviewMetaRow(T.esimEid, "…${euiccEid.takeLast(8)}", mono = true)
                }
            }

            OutlinedTextField(
                value = confirmationCode,
                onValueChange = onConfirmationCodeChange,
                modifier = Modifier.fillMaxWidth(),
                enabled = !installing,
                singleLine = true,
                label = { Text(T.confirmationCode) },
                placeholder = { Text(preview.confirmationHint) },
                textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = {
                    focus.clearFocus()
                    if (canInstall) store.client.installEsim(add.deviceId, confirmationCode)
                }),
            )

            (add.install ?: fallbackInstall)?.let { inst ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Box(Modifier.padding(16.dp)) {
                        EsimInstallProgressBlock(inst, showSubtitle = false)
                    }
                }
            }
        }
    }
}

@Composable
private fun PreviewMetaRow(label: String, value: String, mono: Boolean) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Box(Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) {
            Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = if (mono) FontFamily.Monospace else null, textAlign = TextAlign.End)
        }
    }
}

private suspend fun previewEsimFromImageUri(context: Context, client: NativeClient, deviceId: String, uri: Uri) {
    val reject = { client.previewEsimRgba(deviceId, ByteBuffer.allocateDirect(0), 0, 0, 0) }
    val bitmap = try {
        ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.contentResolver, uri)) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val longest = max(info.size.width, info.size.height)
            if (longest > 2400) {
                decoder.setTargetSize(
                    (info.size.width * 2400L / longest).toInt().coerceAtLeast(1),
                    (info.size.height * 2400L / longest).toInt().coerceAtLeast(1),
                )
            }
        }
    } catch (_: IOException) {
        currentCoroutineContext().ensureActive(); return reject()
    } catch (_: SecurityException) {
        currentCoroutineContext().ensureActive(); return reject()
    } catch (_: IllegalArgumentException) {
        currentCoroutineContext().ensureActive(); return reject()
    }
    val rgba = if (bitmap.config == Bitmap.Config.ARGB_8888) bitmap else {
        bitmap.copy(Bitmap.Config.ARGB_8888, false).also { bitmap.recycle() }
            ?: run { currentCoroutineContext().ensureActive(); return reject() }
    }
    try {
        val pixels = ByteBuffer.allocateDirect(rgba.byteCount)
        rgba.copyPixelsToBuffer(pixels)
        pixels.flip()
        currentCoroutineContext().ensureActive()
        client.previewEsimRgba(deviceId, pixels, rgba.width, rgba.height, rgba.rowBytes)
    } finally {
        rgba.recycle()
    }
}

@Composable
private fun Camera2QrScanner(
    client: NativeClient,
    deviceId: String,
    paused: Boolean,
    torchOn: Boolean,
    modifier: Modifier = Modifier,
    onFlashSupported: (Boolean) -> Unit,
    onMatched: () -> Unit,
) {
    val context = LocalContext.current
    val latestMatched by rememberUpdatedState(onMatched)
    val latestFlash by rememberUpdatedState(onFlashSupported)
    key(context, client, deviceId) {
        AndroidView(
            modifier = modifier,
            factory = { ctx -> QrCameraView(ctx, client, deviceId, { latestFlash(it) }, { latestMatched() }) },
            update = { it.setPaused(paused); it.setTorch(torchOn) },
            onRelease = { it.release() },
        )
    }
}

private class QrCameraView(
    context: Context,
    private val client: NativeClient,
    private val deviceId: String,
    private val onFlashSupported: (Boolean) -> Unit,
    private val onMatched: () -> Unit,
) : TextureView(context), TextureView.SurfaceTextureListener {
    private val mainHandler = Handler(context.mainLooper)
    private val thread = HandlerThread("telrio-qr-cam").apply { start() }
    private val camHandler = Handler(thread.looper)

    @Volatile private var paused = true
    @Volatile private var released = false
    @Volatile private var torchEnabled = false
    @Volatile private var viewW = 0
    @Volatile private var viewH = 0
    @Volatile private var displayRotationDeg = 0
    private var flashAvailable = false
    private var lastScanElapsedMs = 0L

    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var previewBuilder: CaptureRequest.Builder? = null
    private var imageReader: ImageReader? = null
    private var previewSurface: Surface? = null
    private var chosenSize = Size(1280, 720)
    private var sensorOrientation = 90

    init { surfaceTextureListener = this }

    fun setPaused(next: Boolean) {
        if (released || paused == next) return
        paused = next
        if (next) {
            torchEnabled = false
            camHandler.post(::closeCameraOnly)
        } else {
            val surface = surfaceTexture ?: return
            camHandler.post { openCameraIfNeeded(surface) }
        }
    }

    fun setTorch(enabled: Boolean) {
        if (released || torchEnabled == enabled) return
        torchEnabled = enabled
        camHandler.post(::applyRepeatingRequest)
    }

    fun release() {
        if (released) return
        released = true
        paused = true
        torchEnabled = false
        surfaceTextureListener = null
        camHandler.post { closeCameraOnly(); thread.quitSafely() }
    }

    override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) {
        if (!released && !paused) camHandler.post { openCameraIfNeeded(surface) }
    }

    override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) {
        mainHandler.post { applyCenterCropTransform(width, height) }
    }

    override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
        camHandler.post(::closeCameraOnly)
        return true
    }

    override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit

    @SuppressLint("MissingPermission")
    private fun openCameraIfNeeded(surfaceTexture: SurfaceTexture) {
        if (released || paused || imageReader != null || surfaceTexture.isReleased) return
        if (context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        val manager = context.getSystemService(CameraManager::class.java) ?: return
        val camId = runCatching {
            manager.cameraIdList.firstOrNull { id ->
                manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: manager.cameraIdList.firstOrNull()
        }.getOrNull() ?: return

        val chars = runCatching { manager.getCameraCharacteristics(camId) }.getOrNull() ?: return
        sensorOrientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        flashAvailable = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
        mainHandler.post { if (!released) onFlashSupported(flashAvailable) }

        val map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
        val yuvSizes = map?.getOutputSizes(ImageFormat.YUV_420_888).orEmpty()
        val texSizes = map?.getOutputSizes(SurfaceTexture::class.java).orEmpty()
        val candidates = yuvSizes.filter { yuv -> texSizes.any { it.width == yuv.width && it.height == yuv.height } }
            .ifEmpty { yuvSizes.toList() }
        if (candidates.isNotEmpty()) {
            chosenSize = candidates.minBy { abs(it.width - 1280) + abs(it.height - 720) }
        }

        mainHandler.post { if (!released) applyCenterCropTransform(width, height) }
        surfaceTexture.setDefaultBufferSize(chosenSize.width, chosenSize.height)
        val pSurface = Surface(surfaceTexture).also { previewSurface = it }
        val reader = ImageReader.newInstance(chosenSize.width, chosenSize.height, ImageFormat.YUV_420_888, 2).also {
            it.setOnImageAvailableListener(::processFrame, camHandler)
            imageReader = it
        }

        runCatching {
            manager.openCamera(
                camId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        if (released || paused || imageReader !== reader) return camera.close()
                        cameraDevice = camera
                        startPreviewSession(camera, pSurface, reader.surface)
                    }
                    override fun onDisconnected(camera: CameraDevice) {
                        if (imageReader === reader) closeCameraOnly()
                        camera.close()
                    }
                    override fun onError(camera: CameraDevice, error: Int) = onDisconnected(camera)
                },
                camHandler,
            )
        }.onFailure { closeCameraOnly() }
    }

    private fun startPreviewSession(camera: CameraDevice, pSurface: Surface, readerSurface: Surface) {
        runCatching {
            @Suppress("DEPRECATION")
            camera.createCaptureSession(
                listOf(pSurface, readerSurface),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(session: CameraCaptureSession) {
                        if (released || paused || cameraDevice !== camera) return session.close()
                        captureSession = session
                        runCatching {
                            previewBuilder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                                addTarget(pSurface)
                                addTarget(readerSurface)
                                set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                            }
                            applyRepeatingRequest()
                        }.onFailure { closeCameraOnly() }
                    }
                    override fun onConfigureFailed(session: CameraCaptureSession) {
                        session.close()
                        if (cameraDevice === camera) closeCameraOnly()
                    }
                },
                camHandler,
            )
        }.onFailure { closeCameraOnly() }
    }

    private fun applyRepeatingRequest() {
        val session = captureSession ?: return
        val builder = previewBuilder ?: return
        runCatching {
            val mode = if (torchEnabled && flashAvailable && !paused) CaptureRequest.FLASH_MODE_TORCH else CaptureRequest.FLASH_MODE_OFF
            builder.set(CaptureRequest.FLASH_MODE, mode)
            session.setRepeatingRequest(builder.build(), null, camHandler)
        }
    }

    private fun processFrame(reader: ImageReader) {
        if (reader !== imageReader) return
        val image = runCatching { reader.acquireLatestImage() }.getOrNull() ?: return
        val matched = image.use { img ->
            if (paused || released) return
            val now = SystemClock.elapsedRealtime()
            if (now - lastScanElapsedMs < 120L) return
            lastScanElapsedMs = now
            val y = img.planes[0]
            val stride = y.rowStride
            val rawW = img.width
            val rawH = img.height
            val vw = viewW.toFloat()
            val vh = viewH.toFloat()
            if (vw > 0f && vh > 0f && rawW >= 21 && rawH >= 21) {
                val rot = (sensorOrientation - displayRotationDeg + 360) % 360
                val swapped = rot % 180 != 0
                val bufW = (if (swapped) rawH else rawW).toFloat()
                val bufH = (if (swapped) rawW else rawH).toFloat()
                val scale = max(vw / bufW, vh / bufH)
                val density = resources.displayMetrics.density.coerceAtLeast(1f)
                val rSide = (min(max(vw / density - 112f, 212f), 256f) + 16f) * density / scale
                val ny = (((vh * 0.44f - vh * 0.5f) / scale + bufH * 0.5f) / bufH).coerceIn(0f, 1f)
                val (ucx, ucy) = when (rot) {
                    90 -> ny * rawW to 0.5f * rawH
                    180 -> 0.5f * rawW to (1f - ny) * rawH
                    270 -> (1f - ny) * rawW to 0.5f * rawH
                    else -> 0.5f * rawW to ny * rawH
                }
                val cropSide = rSide.toInt().coerceIn(21, min(rawW, rawH))
                val x0 = (ucx.toInt() - cropSide / 2).coerceIn(0, rawW - cropSide)
                val y0 = (ucy.toInt() - cropSide / 2).coerceIn(0, rawH - cropSide)
                val offset = y0 * stride + x0
                val len = (cropSide - 1) * stride + cropSide
                val dup = y.buffer.duplicate()
                if (offset >= 0 && offset + len <= dup.capacity()) {
                    dup.position(offset)
                    dup.limit(offset + len)
                    client.scanEsimLuma(deviceId, dup.slice(), cropSide, cropSide, stride)
                } else {
                    false
                }
            } else {
                client.scanEsimLuma(deviceId, y.buffer.slice(), rawW, rawH, stride)
            }
        }
        if (matched && !paused && !released) {
            paused = true
            torchEnabled = false
            closeCameraOnly()
            mainHandler.post { if (!released) onMatched() }
        }
    }

    private fun applyCenterCropTransform(viewWidth: Int, viewHeight: Int) {
        if (viewWidth <= 0 || viewHeight <= 0) return
        viewW = viewWidth
        viewH = viewHeight
        @Suppress("DEPRECATION")
        displayRotationDeg = when (context.getSystemService(WindowManager::class.java)?.defaultDisplay?.rotation) {
            Surface.ROTATION_90 -> 90
            Surface.ROTATION_180 -> 180
            Surface.ROTATION_270 -> 270
            else -> 0
        }
        val swapped = (sensorOrientation - displayRotationDeg + 360) % 180 != 0
        val bufW = (if (swapped) chosenSize.height else chosenSize.width).toFloat()
        val bufH = (if (swapped) chosenSize.width else chosenSize.height).toFloat()
        val (vw, vh) = viewWidth.toFloat() to viewHeight.toFloat()
        val scale = max(vw / bufW, vh / bufH)
        setTransform(Matrix().apply { setScale((bufW * scale) / vw, (bufH * scale) / vh, vw / 2f, vh / 2f) })
    }

    private fun closeCameraOnly() {
        previewBuilder = null
        runCatching { captureSession?.close() }; captureSession = null
        runCatching { cameraDevice?.close() }; cameraDevice = null
        runCatching { imageReader?.close() }; imageReader = null
        runCatching { previewSurface?.release() }; previewSurface = null
    }
}
