import AVFoundation
import PhotosUI
import SwiftUI
import UIKit

/// Shared determinate/indeterminate eSIM download & APDU write progress row.
struct EsimInstallProgressRow: View {
    let inst: ProjectedEsimInstallModel
    var showSubtitle: Bool = true

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                ProgressView()
                    .controlSize(.small)
                Text(inst.status)
                    .font(.subheadline.weight(.medium))
                Spacer()
                if inst.step_total > 0 {
                    Text("\(inst.step_done)/\(inst.step_total)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .contentTransition(.numericText(value: Double(inst.step_done)))
                        .animation(.snappy(duration: 0.25), value: inst.step_done)
                }
            }
            if showSubtitle {
                Text(inst.iccid.isEmpty ? inst.smdp : "\(inst.smdp) · …\(inst.iccid.suffix(6))")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }
            if inst.step_total > 0 {
                ProgressView(value: Double(inst.step_done), total: Double(inst.step_total))
            }
        }
        .padding(.vertical, 3)
    }
}

private func scannerApertureRect(in size: CGSize) -> CGRect {
    let side = min(max(size.width - 116, 212), 256)
    return CGRect(
        x: (size.width - side) * 0.5,
        y: size.height * 0.44 - side * 0.5,
        width: side,
        height: side
    )
}

struct AddEsimSheet: View {
    private enum FocusField: Hashable {
        case smdp, matchingCode, confirmationCode
    }

    let deviceId: String
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ObservedObject private var store = TelrioStore.shared

    private let hasCameraHardware: Bool
    @State private var isManualMode: Bool
    @State private var smdpText = ""
    @State private var matchingCodeText = ""
    @State private var confirmationText = ""
    @State private var isTorchOn = false
    @State private var torchSupported = false
    @State private var showingPhotoPicker = false
    @State private var pickedPhoto: PhotosPickerItem?
    @State private var isDecodingPhoto = false
    @State private var cameraPermission: AVAuthorizationStatus = AVCaptureDevice.authorizationStatus(for: .video)
    @FocusState private var focusedField: FocusField?

    init(deviceId: String) {
        self.deviceId = deviceId
        #if targetEnvironment(simulator)
        let hasCam = false
        #else
        let hasCam = AVCaptureDevice.default(for: .video) != nil
        #endif
        self.hasCameraHardware = hasCam
        _isManualMode = State(initialValue: !hasCam)
    }

    private var projection: DeviceCardProjectionModel? { store.deviceProjections[deviceId] }
    private var add: ProjectedEsimAddModel? { projection?.esim_add }

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if let current = add {
                if let preview = current.preview {
                    confirmView(add: current, preview: preview)
                } else if isManualMode {
                    manualEntryView(add: current)
                } else {
                    scannerView(add: current)
                }
            }
        }
        .overlay(alignment: .top) { ToastBannerOverlay() }
        .animation(.snappy(duration: 0.25), value: store.toastMessage)
        .photosPicker(isPresented: $showingPhotoPicker, selection: $pickedPhoto, matching: .images)
        .onAppear {
            if let s = add?.smdp, !s.isEmpty { smdpText = s }
            if let c = add?.matching_code, !c.isEmpty { matchingCodeText = c }
            refreshCameraPermission(requestIfNeeded: !isManualMode)
        }
        .onChange(of: add?.smdp) { _, next in
            if let next, !next.isEmpty, smdpText != next { smdpText = next }
        }
        .onChange(of: add?.matching_code) { _, next in
            if let next, !next.isEmpty, matchingCodeText != next { matchingCodeText = next }
        }
        .onChange(of: isManualMode) { _, manual in
            if manual {
                isTorchOn = false
            } else {
                focusedField = nil
                refreshCameraPermission(requestIfNeeded: true)
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                cameraPermission = AVCaptureDevice.authorizationStatus(for: .video)
            } else {
                isTorchOn = false
            }
        }
        .task(id: pickedPhoto) {
            guard let item = pickedPhoto else { return }
            isTorchOn = false
            isDecodingPhoto = true
            defer {
                isDecodingPhoto = false
                pickedPhoto = nil
            }
            let data = try? await item.loadTransferable(type: Data.self)
            guard !Task.isCancelled else { return }
            await store.previewEsimImageData(deviceId: deviceId, data: data)
            guard !Task.isCancelled else { return }
            store.pumpFromCore()
            if add?.stage == "checking" {
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            }
        }
    }

    private func manualBinding(isSmdp: Bool) -> Binding<String> {
        Binding(
            get: { isSmdp ? smdpText : matchingCodeText },
            set: { raw in
                if let split = TelrioStore.splitEsimLpa(raw) {
                    smdpText = split.smdp
                    matchingCodeText = split.code
                } else if isSmdp {
                    smdpText = raw
                } else {
                    matchingCodeText = raw
                }
            }
        )
    }

    private func refreshCameraPermission(requestIfNeeded: Bool) {
        guard hasCameraHardware else { return }
        let current = AVCaptureDevice.authorizationStatus(for: .video)
        cameraPermission = current
        if current == .notDetermined && requestIfNeeded {
            Task {
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                cameraPermission = granted ? .authorized : .denied
            }
        }
    }

    // MARK: - Full-Screen Hardware QR Scanner

    @ViewBuilder
    private func scannerView(add: ProjectedEsimAddModel) -> some View {
        let checking = add.stage == "checking"
        let active = cameraPermission == .authorized
            && add.can_submit && !checking
            && !showingPhotoPicker && !isDecodingPhoto && pickedPhoto == nil
            && scenePhase == .active

        ZStack {
            Color.black.ignoresSafeArea()

            if hasCameraHardware && cameraPermission == .authorized {
                NativeQrCameraView(
                    deviceId: deviceId,
                    isScanningActive: active,
                    isTorchOn: $isTorchOn,
                    torchSupported: $torchSupported
                )
                .id(deviceId)
                .ignoresSafeArea()
            }

            ScannerApertureOverlay(
                prompt: T.scan_qr_prompt,
                checking: checking || isDecodingPhoto,
                checkingSmdp: add.smdp,
                permissionDenied: cameraPermission == .denied || cameraPermission == .restricted,
                canOpenSettings: cameraPermission == .denied
            )

            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Button {
                        isTorchOn = false
                        store.cancelAddEsim(deviceId: deviceId)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 15, weight: .bold))
                            .foregroundStyle(.white)
                            .frame(width: 36, height: 36)
                            .background(Color.white.opacity(0.16), in: Circle())
                            .overlay(Circle().strokeBorder(Color.white.opacity(0.2), lineWidth: 0.75))
                            .frame(width: 44, height: 44)
                    }
                    .disabled(!add.can_cancel)
                    .opacity(add.can_cancel ? 1.0 : 0.4)
                    .accessibilityLabel(T.cancel)

                    Spacer(minLength: 4)
                    Text(T.add_esim).font(.headline).foregroundStyle(.white)
                    Spacer(minLength: 4)
                    Color.clear.frame(width: 44, height: 44)
                }
                .padding(.horizontal, 14)
                .padding(.top, 8)

                Spacer(minLength: 0)

                VStack(spacing: 18) {
                    HStack(spacing: 56) {
                        if torchSupported && cameraPermission == .authorized {
                            scannerToolButton(
                                icon: isTorchOn ? "flashlight.on.fill" : "flashlight.off.fill",
                                label: T.torch,
                                lit: isTorchOn,
                                enabled: active
                            ) {
                                isTorchOn.toggle()
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            }
                        }
                        scannerToolButton(
                            icon: "photo.on.rectangle",
                            label: T.photo_album,
                            lit: false,
                            enabled: add.can_submit && !isDecodingPhoto
                        ) {
                            isTorchOn = false
                            showingPhotoPicker = true
                        }
                    }

                    Button {
                        isTorchOn = false
                        withAnimation(reduceMotion ? nil : .snappy(duration: 0.24)) {
                            isManualMode = true
                        }
                    } label: {
                        Label(T.enter_code_manually, systemImage: "keyboard")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 22)
                            .padding(.vertical, 12)
                            .background(Color.white.opacity(0.16), in: Capsule())
                            .overlay(Capsule().strokeBorder(Color.white.opacity(0.22), lineWidth: 0.75))
                    }
                    .disabled(!add.can_submit || isDecodingPhoto)
                    .opacity(add.can_submit && !isDecodingPhoto ? 1.0 : 0.45)
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 26)
            }
        }
        .environment(\.colorScheme, .dark)
    }

    private func scannerToolButton(
        icon: String,
        label: String,
        lit: Bool,
        enabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(spacing: 7) {
                Image(systemName: icon)
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(lit ? .black : .white)
                    .frame(width: 56, height: 56)
                    .background(lit ? Color.white : Color.white.opacity(0.16), in: Circle())
                    .overlay(Circle().strokeBorder(Color.white.opacity(lit ? 0 : 0.22), lineWidth: 0.75))
                Text(label)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.white.opacity(0.88))
            }
        }
        .buttonStyle(.plain)
        .disabled(!enabled)
        .opacity(enabled ? 1.0 : 0.45)
    }

    // MARK: - Manual Two-Field Entry

    @ViewBuilder
    private func manualEntryView(add: ProjectedEsimAddModel) -> some View {
        let checking = add.stage == "checking"
        let busy = checking || isDecodingPhoto
        let canPreview = add.can_submit && !busy
            && !smdpText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

        NavigationStack {
            Form {
                Section {
                    manualFieldRow(
                        label: T.esim_smdp_address,
                        placeholder: "smdp.example.com",
                        text: manualBinding(isSmdp: true),
                        field: .smdp,
                        keyboard: .URL,
                        submit: .next,
                        disabled: checking
                    ) { focusedField = .matchingCode }

                    manualFieldRow(
                        label: T.activation_code,
                        placeholder: "",
                        text: manualBinding(isSmdp: false),
                        field: .matchingCode,
                        keyboard: .asciiCapable,
                        submit: .go,
                        disabled: checking
                    ) {
                        if canPreview {
                            focusedField = nil
                            store.previewEsimManual(deviceId: deviceId, smdp: smdpText, matchingCode: matchingCodeText)
                        }
                    }
                }

                Section {
                    Button {
                        focusedField = nil
                        showingPhotoPicker = true
                    } label: {
                        Label(T.choose_qr_image, systemImage: "photo.on.rectangle")
                    }
                    .disabled(!add.can_submit || busy)
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle(hasCameraHardware ? T.manual_entry_title : T.add_esim)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if hasCameraHardware {
                    ToolbarItem(placement: .topBarLeading) {
                        Button {
                            focusedField = nil
                            withAnimation(reduceMotion ? nil : .snappy(duration: 0.24)) {
                                isManualMode = false
                            }
                        } label: {
                            Label(T.scan_qr, systemImage: "qrcode.viewfinder")
                                .labelStyle(.titleAndIcon)
                        }
                        .disabled(!add.can_cancel || checking)
                    }
                }
                ToolbarItem(placement: hasCameraHardware ? .topBarTrailing : .cancellationAction) {
                    ToolbarCloseButton(disabled: !add.can_cancel) {
                        store.cancelAddEsim(deviceId: deviceId)
                    }
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                FloatingPrimaryButton(
                    title: busy ? T.esim_checking : T.esim_preview_check,
                    busy: busy,
                    enabled: canPreview
                ) {
                    focusedField = nil
                    store.previewEsimManual(deviceId: deviceId, smdp: smdpText, matchingCode: matchingCodeText)
                }
            }
            .onAppear {
                if smdpText.isEmpty { focusedField = .smdp }
            }
        }
    }

    private func manualFieldRow(
        label: String,
        placeholder: String,
        text: Binding<String>,
        field: FocusField,
        keyboard: UIKeyboardType,
        submit: SubmitLabel,
        disabled: Bool,
        onSubmit: @escaping () -> Void
    ) -> some View {
        HStack(spacing: 10) {
            Text(label)
            TextField(placeholder, text: text)
                .font(.subheadline.monospaced())
                .multilineTextAlignment(.trailing)
                .keyboardType(keyboard)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($focusedField, equals: field)
                .submitLabel(submit)
                .onSubmit(onSubmit)
                .disabled(disabled)
            if !text.wrappedValue.isEmpty && !disabled {
                Button {
                    text.wrappedValue = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(T.clear_input)
            }
        }
    }

    // MARK: - Profile Confirmation & Write Progress

    @ViewBuilder
    private func confirmView(add: ProjectedEsimAddModel, preview: ProjectedEsimPreviewModel) -> some View {
        let busy = add.stage == "installing"
        let installProgress = add.install ?? projection?.esim_install
        let canInstall = add.can_submit
            && (!preview.confirmation_code_required
                || !confirmationText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        NavigationStack {
            Form {
                Section {
                    if !preview.provider.isEmpty {
                        LabeledContent(T.esim_provider, value: preview.provider)
                    }
                    if !preview.profile_name.isEmpty {
                        LabeledContent(T.esim_profile_name, value: preview.profile_name)
                    }
                    LabeledContent("ICCID") {
                        Text(preview.iccid)
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    LabeledContent(T.esim_smdp) {
                        Text(preview.smdp)
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    if let eid = projection?.euicc_eid, !eid.isEmpty {
                        LabeledContent(T.esim_eid) {
                            Text("…\(eid.suffix(8))")
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section {
                    HStack(spacing: 10) {
                        Text(T.confirmation_code)
                        TextField(preview.confirmation_hint, text: $confirmationText)
                            .font(.subheadline.monospaced())
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .focused($focusedField, equals: .confirmationCode)
                            .submitLabel(.go)
                            .onSubmit {
                                if canInstall {
                                    focusedField = nil
                                    store.installEsim(deviceId: deviceId, confirmationCode: confirmationText)
                                }
                            }
                            .disabled(busy)
                    }
                }

                if let inst = installProgress {
                    Section {
                        EsimInstallProgressRow(inst: inst, showSubtitle: false)
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle(T.add_esim)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    ToolbarCloseButton(disabled: !add.can_cancel) {
                        store.cancelAddEsim(deviceId: deviceId)
                    }
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                FloatingPrimaryButton(
                    title: T.esim_confirm_install,
                    enabled: canInstall
                ) {
                    focusedField = nil
                    store.installEsim(deviceId: deviceId, confirmationCode: confirmationText)
                }
            }
            .onAppear {
                if preview.confirmation_code_required && confirmationText.isEmpty {
                    focusedField = .confirmationCode
                }
            }
        }
    }
}

private struct ScannerApertureOverlay: View {
    let prompt: String
    let checking: Bool
    let checkingSmdp: String
    let permissionDenied: Bool
    let canOpenSettings: Bool

    var body: some View {
        GeometryReader { geo in
            let rect = scannerApertureRect(in: geo.size)
            let side = rect.width

            ZStack {
                Path { path in
                    path.addRect(CGRect(origin: .zero, size: geo.size))
                    path.addRoundedRect(in: rect, cornerSize: CGSize(width: 28, height: 28))
                }
                .fill(Color.black.opacity(0.52), style: FillStyle(eoFill: true))

                RoundedRectangle(cornerRadius: 28, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
                    .frame(width: side, height: side)
                    .position(x: rect.midX, y: rect.midY)

                ScannerCornerBrackets(rect: rect, radius: 28, arm: 28)
                    .stroke(Color.white, style: StrokeStyle(lineWidth: 3.5, lineCap: .round))

                if permissionDenied {
                    VStack(spacing: 12) {
                        Image(systemName: "camera.fill")
                            .font(.system(size: 28, weight: .semibold))
                            .foregroundStyle(.white.opacity(0.85))
                        Text(T.camera_permission_needed)
                            .font(.footnote)
                            .foregroundStyle(.white.opacity(0.85))
                            .multilineTextAlignment(.center)
                        if canOpenSettings, let url = URL(string: UIApplication.openSettingsURLString) {
                            Button(T.open_settings) { UIApplication.shared.open(url) }
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.black)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 8)
                                .background(Color.white, in: Capsule())
                        }
                    }
                    .padding(20)
                    .frame(width: side - 16)
                    .position(x: rect.midX, y: rect.midY)
                } else if checking {
                    VStack(spacing: 10) {
                        ProgressView().tint(.white)
                        Text(T.esim_checking)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.white)
                            .multilineTextAlignment(.center)
                        if !checkingSmdp.isEmpty {
                            Text(checkingSmdp)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.white.opacity(0.72))
                                .lineLimit(1)
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 18)
                    .frame(maxWidth: side - 24)
                    .background(Color(white: 0.12, opacity: 0.9), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                    .position(x: rect.midX, y: rect.midY)
                }

                if !permissionDenied {
                    Text(prompt)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white.opacity(0.88))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                        .position(x: rect.midX, y: rect.maxY + 28)
                        .allowsHitTesting(false)
                }
            }
        }
        .ignoresSafeArea()
    }
}

private struct ScannerCornerBrackets: Shape {
    let rect: CGRect
    let radius: CGFloat
    let arm: CGFloat

    func path(in _: CGRect) -> Path {
        var p = Path()
        let r = min(radius, min(rect.width, rect.height) * 0.25)
        let a = min(arm, min(rect.width, rect.height) * 0.35)
        let corners: [(CGPoint, CGPoint, Double, Double, CGPoint)] = [
            (CGPoint(x: rect.minX, y: rect.minY + r + a), CGPoint(x: rect.minX + r, y: rect.minY + r), 180, 270, CGPoint(x: rect.minX + r + a, y: rect.minY)),
            (CGPoint(x: rect.maxX - r - a, y: rect.minY), CGPoint(x: rect.maxX - r, y: rect.minY + r), 270, 360, CGPoint(x: rect.maxX, y: rect.minY + r + a)),
            (CGPoint(x: rect.maxX, y: rect.maxY - r - a), CGPoint(x: rect.maxX - r, y: rect.maxY - r), 0, 90, CGPoint(x: rect.maxX - r - a, y: rect.maxY)),
            (CGPoint(x: rect.minX + r + a, y: rect.maxY), CGPoint(x: rect.minX + r, y: rect.maxY - r), 90, 180, CGPoint(x: rect.minX, y: rect.maxY - r - a)),
        ]
        for (start, center, sDeg, eDeg, end) in corners {
            p.move(to: start)
            p.addArc(center: center, radius: r, startAngle: .degrees(sDeg), endAngle: .degrees(eDeg), clockwise: false)
            p.addLine(to: end)
        }
        return p
    }
}

/// Hardware `AVCaptureSession` + `AVCaptureMetadataOutput` QR scanner on a single serial queue:
/// - Torch configuration runs asynchronously on the same device instance without main-thread locks.
/// - Recognition is restricted strictly to `scannerApertureRect` (ISP `rectOfInterest` + screen center).
private struct NativeQrCameraView: UIViewRepresentable {
    let deviceId: String
    let isScanningActive: Bool
    @Binding var isTorchOn: Bool
    @Binding var torchSupported: Bool

    func makeCoordinator() -> Coordinator {
        Coordinator(deviceId: deviceId, isTorchOn: $isTorchOn, torchSupported: $torchSupported)
    }

    func makeUIView(context: Context) -> PreviewUIView {
        let view = PreviewUIView()
        context.coordinator.attach(to: view)
        return view
    }

    func updateUIView(_ uiView: PreviewUIView, context: Context) {
        context.coordinator.sync(
            deviceId: deviceId,
            isTorchOn: $isTorchOn,
            torchSupported: $torchSupported,
            active: isScanningActive,
            torch: isScanningActive && isTorchOn
        )
    }

    static func dismantleUIView(_ uiView: PreviewUIView, coordinator: Coordinator) {
        uiView.onLayout = nil
        uiView.previewLayer.session = nil
        coordinator.stop()
    }

    final class PreviewUIView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
        var onLayout: (() -> Void)?

        override init(frame: CGRect) {
            super.init(frame: frame)
            backgroundColor = .black
            isOpaque = true
            previewLayer.backgroundColor = UIColor.black.cgColor
            previewLayer.videoGravity = .resizeAspectFill
            previewLayer.opacity = 0
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError() }

        override func layoutSubviews() {
            super.layoutSubviews()
            onLayout?()
        }
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        private var deviceId: String
        private var isTorchOn: Binding<Bool>
        private var torchSupported: Binding<Bool>

        private weak var previewView: PreviewUIView?
        private let session = AVCaptureSession()
        private let metadataOutput = AVCaptureMetadataOutput()
        private let queue = DispatchQueue(label: "com.xinvexo.telrio.qr-session", qos: .userInitiated)

        private var captureDevice: AVCaptureDevice?
        private var configured = false
        private var activeOnMain = false
        private var requestedActive: Bool?
        private var requestedTorch: Bool?

        init(deviceId: String, isTorchOn: Binding<Bool>, torchSupported: Binding<Bool>) {
            self.deviceId = deviceId
            self.isTorchOn = isTorchOn
            self.torchSupported = torchSupported
        }

        func attach(to view: PreviewUIView) {
            previewView = view
            view.previewLayer.session = session
            view.onLayout = { [weak self] in self?.syncRoi() }
        }

        func sync(
            deviceId: String,
            isTorchOn: Binding<Bool>,
            torchSupported: Binding<Bool>,
            active: Bool,
            torch: Bool
        ) {
            self.deviceId = deviceId
            self.isTorchOn = isTorchOn
            self.torchSupported = torchSupported
            activeOnMain = active
            guard requestedActive != active || requestedTorch != torch else { return }
            requestedActive = active
            requestedTorch = torch

            queue.async { [weak self] in
                guard let self else { return }
                if active {
                    self.configureIfNeeded()
                    if !self.session.isRunning {
                        self.session.startRunning()
                        DispatchQueue.main.async { [weak self] in self?.revealPreview() }
                    }
                    self.setHardwareTorch(torch)
                } else {
                    self.setHardwareTorch(false)
                    if self.session.isRunning {
                        self.session.stopRunning()
                    }
                }
            }
        }

        func stop() {
            activeOnMain = false
            requestedActive = false
            requestedTorch = false
            queue.async { [weak self] in
                guard let self else { return }
                self.setHardwareTorch(false)
                if self.session.isRunning {
                    self.session.stopRunning()
                }
            }
        }

        private func configureIfNeeded() {
            guard !configured else { return }
            configured = true
            session.beginConfiguration()
            if session.canSetSessionPreset(.hd1920x1080) {
                session.sessionPreset = .hd1920x1080
            }

            let device = AVCaptureDevice.default(.builtInTripleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(.builtInDualWideCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                ?? AVCaptureDevice.default(for: .video)

            if let device,
               let input = try? AVCaptureDeviceInput(device: device),
               session.canAddInput(input) {
                session.addInput(input)
                captureDevice = device
                if (try? device.lockForConfiguration()) != nil {
                    if device.isFocusModeSupported(.continuousAutoFocus) {
                        device.focusMode = .continuousAutoFocus
                    }
                    if device.isAutoFocusRangeRestrictionSupported {
                        device.autoFocusRangeRestriction = .near
                    }
                    device.unlockForConfiguration()
                }
                if session.canAddOutput(metadataOutput) {
                    session.addOutput(metadataOutput)
                    metadataOutput.setMetadataObjectsDelegate(self, queue: .main)
                    if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
                        metadataOutput.metadataObjectTypes = [.qr]
                    }
                }
                let hasTorch = device.hasTorch && device.isTorchAvailable
                DispatchQueue.main.async { [weak self] in
                    if self?.torchSupported.wrappedValue != hasTorch {
                        self?.torchSupported.wrappedValue = hasTorch
                    }
                }
            }
            session.commitConfiguration()
        }

        private func setHardwareTorch(_ on: Bool) {
            guard let device = captureDevice, device.hasTorch else { return }
            let target: AVCaptureDevice.TorchMode = (on && session.isRunning) ? .on : .off
            guard device.torchMode != target, device.isTorchModeSupported(target) else { return }
            if (try? device.lockForConfiguration()) != nil {
                if target == .on {
                    try? device.setTorchModeOn(level: min(0.85, AVCaptureDevice.maxAvailableTorchLevel))
                } else {
                    device.torchMode = .off
                }
                device.unlockForConfiguration()
            }
        }

        private func revealPreview() {
            syncRoi()
            guard let layer = previewView?.previewLayer, layer.opacity < 1 else { return }
            CATransaction.begin()
            CATransaction.setAnimationDuration(0.18)
            layer.opacity = 1
            CATransaction.commit()
        }

        private func syncRoi() {
            guard let view = previewView, view.bounds.width > 0, view.bounds.height > 0 else { return }
            let roi = view.previewLayer.metadataOutputRectConverted(
                fromLayerRect: scannerApertureRect(in: view.bounds.size)
            )
            guard roi.width > 0.01, roi.height > 0.01 else { return }
            queue.async { [weak self] in self?.metadataOutput.rectOfInterest = roi }
        }

        func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            MainActor.assumeIsolated {
                guard activeOnMain,
                      let view = previewView,
                      view.bounds.width > 0,
                      view.bounds.height > 0 else { return }

                let aperture = scannerApertureRect(in: view.bounds.size)
                for obj in metadataObjects {
                    guard let readable = obj as? AVMetadataMachineReadableCodeObject,
                          readable.type == .qr,
                          let payload = readable.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
                          !payload.isEmpty,
                          let transformed = view.previewLayer.transformedMetadataObject(for: readable)
                              as? AVMetadataMachineReadableCodeObject,
                          aperture.contains(CGPoint(x: transformed.bounds.midX, y: transformed.bounds.midY)) else {
                        continue
                    }

                    if TelrioStore.shared.scanEsimQrPayload(deviceId: deviceId, payload: payload) {
                        if isTorchOn.wrappedValue { isTorchOn.wrappedValue = false }
                        stop()
                        UINotificationFeedbackGenerator().notificationOccurred(.success)
                        return
                    }
                }
            }
        }
    }
}
