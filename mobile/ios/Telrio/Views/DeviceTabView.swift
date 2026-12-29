import SwiftUI
import UIKit

struct DeviceTabView: View {
    private enum Destination: Hashable {
        case device(String)
    }

    var openSettings: () -> Void = {}

    @ObservedObject private var store = TelrioStore.shared
    @State private var renameTarget: DeviceModel? = nil
    @State private var renameText = ""
    @State private var navPath: [Destination] = []

    var body: some View {
        let onlineCount = store.devices.filter(\.online).count
        NavigationStack(path: $navPath) {
            Group {
                if store.devices.isEmpty {
                    if !store.connectionView.is_session_active {
                        ContentUnavailableView {
                            Label(T.not_connected, systemImage: "network.slash")
                        } description: {
                            Text(T.gateways_after_connect)
                        } actions: {
                            Button(T.server_connection, action: openSettings)
                                .buttonStyle(.borderedProminent)
                        }
                    } else {
                        ContentUnavailableView(
                            T.gateways_none,
                            systemImage: "simcard.2",
                            description: Text(T.gateways_none_about)
                        )
                    }
                } else {
                    Form {
                        Section {
                            ForEach(store.devices) { dev in
                                let hasCustomName = !dev.device_model.isEmpty && dev.device_name != dev.device_model
                                NavigationLink(value: Destination.device(dev.device_id)) {
                                    DeviceSummaryRow(
                                        dev: dev,
                                        projection: store.deviceProjections[dev.device_id],
                                        hasUpdate: store.deviceProjections[dev.device_id]?.software.newer != nil
                                    )
                                }
                                .swipeActions(edge: .trailing) {
                                    Button {
                                        renameText = dev.device_name
                                        renameTarget = dev
                                    } label: {
                                        Label(T.rename_device, systemImage: "pencil")
                                    }
                                    .tint(Color.accentColor)
                                }
                                .contextMenu {
                                    Button {
                                        renameText = dev.device_name
                                        renameTarget = dev
                                    } label: {
                                        Label(T.rename_ask, systemImage: "pencil")
                                    }
                                    if hasCustomName {
                                        Button {
                                            store.renameDevice(deviceId: dev.device_id, name: "")
                                        } label: {
                                            Label(T.restore_default_name, systemImage: "arrow.uturn.backward")
                                        }
                                    }
                                }
                            }
                        } header: {
                            HStack {
                                Text(T.gateways)
                                Spacer()
                                Text(T.gateways_online.fill(["online": onlineCount, "total": store.devices.count]))
                                    .monospacedDigit()
                            }
                        }
                    }
                }
            }
            .navigationTitle(T.tab_devices)
            .toolbar(navPath.isEmpty ? .visible : .hidden, for: .tabBar)
            .navigationDestination(for: Destination.self) { destination in
                switch destination {
                case .device(let deviceId):
                    DeviceSimDetailView(deviceId: deviceId)
                }
            }
            .alert(
                T.rename_device,
                isPresented: Binding(
                    get: { renameTarget != nil },
                    set: { if !$0 { renameTarget = nil } }
                ),
                presenting: renameTarget
            ) { target in
                TextField(renameHint(model: target.device_model), text: $renameText)
                Button(T.save) {
                    store.renameDevice(deviceId: target.device_id, name: renameText)
                    renameTarget = nil
                }
                Button(T.cancel, role: .cancel) {
                    renameTarget = nil
                }
            }
        }
    }
}

struct SettingsTabView: View {
    private enum Field: Hashable {
        case host
        case port
        case token
        case clientName
    }

    @ObservedObject private var store = TelrioStore.shared
    @State private var hubHost = ""
    @State private var hubPort = "9472"
    @State private var hubTls = false
    @State private var token = ""
    @State private var clientName = "iPhone"
    @State private var didSeed = false
    @FocusState private var focusedField: Field?

    private var statusTint: Color {
        switch store.connection {
        case .connected: return .green
        case .connecting, .reconnecting, .kicked: return .orange
        case .authFailed: return .red
        case .unconfigured, .disconnected: return .gray
        }
    }

    private var isConnecting: Bool {
        switch store.connection {
        case .connecting, .reconnecting: return true
        default: return false
        }
    }

    var body: some View {
        let locked = store.connectionView.is_session_active
        let trimmedHost = hubHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPort = hubPort.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsedPort = UInt16(trimmedPort).flatMap { $0 > 0 ? $0 : nil }
        let validation = TelrioStore.validateServerInputs(
            host: trimmedHost,
            port: trimmedPort,
            token: trimmedToken
        )
        let serverFooter: (text: String, color: Color)? = {
            if !locked, let hint = validation.hint {
                return (hint, .orange)
            }
            if let notice = store.connectionView.status_notice {
                if case .authFailed = store.connection {
                    return (notice, .red)
                }
                return (notice, .orange)
            }
            if store.connection == .unconfigured {
                return (T.conn_unconfigured_notice, .secondary)
            }
            return nil
        }()

        NavigationStack {
            Form {
                Section {
                    HStack(spacing: 10) {
                        Text(T.server_connection)
                        Spacer(minLength: 8)
                        if isConnecting {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Text(store.connectionView.badge_text)
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 9)
                            .padding(.vertical, 4)
                            .background(statusTint.opacity(0.14), in: Capsule())
                            .foregroundStyle(statusTint == .gray ? .secondary : statusTint)
                    }

                    // The server's version is one more thing known of it, for as long as it
                    // says so.
                    if let software = store.connectionView.software {
                        SoftwareRow(
                            label: T.server_version,
                            software: software,
                            check: { store.checkHubUpdates() },
                            upgrade: { store.upgradeHub() }
                        )
                    }

                    HStack {
                        Text(T.server_address)
                            .foregroundStyle(.primary)
                        TextField(T.server_address_hint, text: $hubHost)
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                            .submitLabel(.next)
                            .onSubmit { focusedField = .port }
                            .focused($focusedField, equals: .host)
                            .disabled(locked)
                    }

                    HStack {
                        Text(T.port)
                            .foregroundStyle(.primary)
                        TextField(hubTls ? "443" : "9472", text: $hubPort)
                            .multilineTextAlignment(.trailing)
                            .monospacedDigit()
                            .keyboardType(.numberPad)
                            .focused($focusedField, equals: .port)
                            .disabled(locked)
                    }

                    Toggle(T.server_tls, isOn: Binding(
                        get: { hubTls },
                        set: { on in
                            if hubPort.trimmingCharacters(in: .whitespacesAndNewlines) == (on ? "9472" : "443") {
                                hubPort = on ? "443" : "9472"
                            }
                            hubTls = on
                        }
                    ))
                    .disabled(locked)

                    HStack {
                        Text(T.access_token)
                            .foregroundStyle(.primary)
                        SecureField(T.access_token_hint, text: $token)
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .submitLabel(.next)
                            .onSubmit { focusedField = .clientName }
                            .focused($focusedField, equals: .token)
                            .disabled(locked)
                    }

                    HStack {
                        Text(T.client_name)
                            .foregroundStyle(.primary)
                        TextField("iPhone", text: $clientName)
                            .multilineTextAlignment(.trailing)
                            .submitLabel(.done)
                            .onSubmit { focusedField = nil }
                            .focused($focusedField, equals: .clientName)
                            .disabled(locked)
                    }

                    if locked {
                        Button(role: .destructive) {
                            focusedField = nil
                            store.disconnectServer()
                        } label: {
                            Text(T.disconnect)
                                .fontWeight(.semibold)
                                .frame(maxWidth: .infinity)
                        }
                    } else {
                        Button {
                            focusedField = nil
                            if let port = parsedPort {
                                store.connectServer(
                                    host: trimmedHost,
                                    port: port,
                                    tls: hubTls,
                                    token: trimmedToken,
                                    clientName: clientName
                                )
                            }
                        } label: {
                            Text(T.connect)
                                .fontWeight(.semibold)
                                .frame(maxWidth: .infinity)
                        }
                        .disabled(!validation.canConnect)
                    }
                } header: {
                    Text(T.server)
                } footer: {
                    if let footer = serverFooter {
                        Text(footer.text)
                            .foregroundStyle(footer.color)
                    }
                }

                Section(T.general) {
                    Toggle(T.p2p_title, isOn: Binding(
                        get: { store.prefs?.enable_p2p_media ?? true },
                        set: { store.setEnableP2pMedia($0) }
                    ))

                    Toggle(T.collapse_code_title, isOn: Binding(
                        get: { store.prefs?.collapse_otp_body ?? true },
                        set: { store.setCollapseOtpBody($0) }
                    ))
                }
            }
            .navigationTitle(T.tab_settings)
            .scrollDismissesKeyboard(.interactively)
            .toolbar {
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button(T.done) {
                        focusedField = nil
                    }
                }
            }
            .onAppear {
                seedFromPrefsIfNeeded(store.prefs)
            }
            .onChange(of: store.prefs) { _, next in
                seedFromPrefsIfNeeded(next)
            }
        }
    }

    private func seedFromPrefsIfNeeded(_ p: ClientPrefsModel?) {
        guard !didSeed, let p else { return }
        if !p.hub_host.isEmpty {
            hubHost = p.hub_host
            hubPort = String(p.hub_port)
            hubTls = p.hub_tls
        }
        if !p.token.isEmpty { token = p.token }
        if !p.client_name.isEmpty { clientName = p.client_name }
        didSeed = true
    }
}

/// Placeholder hint for the node rename text field (leaving it blank restores the default model name).
private func renameHint(model: String) -> String {
    model.isEmpty ? T.device_name_or_default : T.device_name_or_model.fill(["model": model])
}

/// Placeholder hint for the eSIM profile nickname field (leaving it blank restores the carrier default).
private func esimNicknameHint(defaultName: String) -> String {
    defaultName.isEmpty
        ? T.esim_nickname_hint
        : T.esim_nickname_or_default.fill(["name": defaultName])
}

private struct DeviceSummaryRow: View {
    let dev: DeviceModel
    let projection: DeviceCardProjectionModel?
    var hasUpdate: Bool = false

    private var subtitle: String {
        var parts: [String] = []
        if !dev.device_model.isEmpty && dev.device_model != dev.device_name {
            parts.append(dev.device_model)
        }
        if let cur = projection?.current_card_label, !cur.isEmpty {
            parts.append(T.current_card_is.fill(["name": cur]))
        }
        if let bat = dev.battery {
            parts.append(bat.charging ? "\(bat.percent)% \(T.charging)" : "\(bat.percent)%")
        }
        return parts.joined(separator: " · ")
    }

    private var statusSummary: String {
        guard dev.online else { return T.offline }
        if projection?.is_slot_fault == true && dev.onlineLineCount == 0 {
            return T.card_fault
        }
        let ready = dev.onlineLineCount
        return ready == 1 ? T.line_online_one : T.lines_online.fill(["n": ready])
    }

    var body: some View {
        let isFault = projection?.is_slot_fault == true && dev.onlineLineCount == 0
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(dev.online ? Color.accentColor : Color.gray.opacity(0.35))
                    .frame(width: 32, height: 32)
                Image(systemName: "simcard.2.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(dev.device_name)
                        .font(.body.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if hasUpdate {
                        Text(T.update_badge)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.15), in: Capsule())
                            .foregroundStyle(Color.accentColor)
                    }
                }
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            HStack(spacing: 5) {
                Circle()
                    .fill(dev.online ? (isFault ? Color.orange : Color.green) : Color.gray)
                    .frame(width: 7, height: 7)
                Text(statusSummary)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}

struct DeviceSimDetailView: View {
    let deviceId: String
    @ObservedObject private var store = TelrioStore.shared
    @State private var showingRenameAlert = false
    @State private var renameText = ""
    @State private var renameEsimTarget: ProjectedCardRowModel? = nil
    @State private var esimNicknameText = ""
    @State private var deleteEsimTarget: ProjectedCardRowModel? = nil

    private var device: DeviceModel? {
        store.devices.first(where: { $0.device_id == deviceId })
    }

    private var projection: DeviceCardProjectionModel? {
        store.deviceProjections[deviceId]
    }

    var body: some View {
        Group {
            if let dev = device {
                let proj = projection
                let cards = proj?.cards ?? []
                let hasCustomName = !dev.device_model.isEmpty && dev.device_name != dev.device_model
                Form {
                    Section(T.device_status) {
                        Button {
                            renameText = dev.device_name
                            showingRenameAlert = true
                        } label: {
                            HStack(spacing: 6) {
                                Text(T.device_name)
                                    .foregroundStyle(.primary)
                                Spacer(minLength: 8)
                                Text(dev.device_name)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                Image(systemName: "pencil")
                                    .font(.footnote)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        LabeledContent(T.connection_status) {
                            Text(dev.online ? T.online : T.offline)
                                .foregroundStyle(dev.online ? .green : .secondary)
                        }
                        if !dev.device_model.isEmpty {
                            LabeledContent(T.device_model, value: dev.device_model)
                        }
                        if let software = proj?.software {
                            SoftwareRow(
                                label: T.gateway_version,
                                software: software,
                                upgrade: { store.upgradeNode(deviceId: dev.device_id) }
                            )
                        }
                        LabeledContent(T.current_card, value: proj?.current_card_with_tail ?? T.card_reading)
                        if let eid = proj?.euicc_eid, !eid.isEmpty {
                            Button {
                                UIPasteboard.general.string = eid
                                store.toastMessage = T.eid_copied
                            } label: {
                                HStack(spacing: 6) {
                                    Text(T.esim_eid)
                                        .foregroundStyle(.primary)
                                    Spacer(minLength: 8)
                                    Text("…\(eid.suffix(8))")
                                        .font(.subheadline.monospaced())
                                        .foregroundStyle(.secondary)
                                    Image(systemName: "doc.on.doc")
                                        .font(.footnote)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                        if let bat = dev.battery {
                            LabeledContent(
                                T.battery,
                                value: "\(bat.percent)%\(bat.charging ? " \(T.charging)" : "") · \(bat.temp_c)°C"
                            )
                        }
                        LabeledContent(T.baseband, value: proj?.baseband_label ?? "")
                        if dev.has_cellular {
                            Toggle(
                                T.radio,
                                isOn: Binding(
                                    get: { !dev.flight_mode },
                                    set: { radioOn in
                                        store.setFlightMode(deviceId: dev.device_id, flightMode: !radioOn)
                                    }
                                )
                            )
                            .disabled(!dev.online)
                        }
                    }

                    Section {
                        if let inst = proj?.esim_install {
                            EsimInstallProgressRow(inst: inst)
                        }

                        if cards.isEmpty {
                            if proj?.empty_is_error == true {
                                Label(
                                    proj?.empty_notice ?? T.bb_card_fault,
                                    systemImage: "exclamationmark.triangle.fill"
                                )
                                .font(.subheadline)
                                .foregroundStyle(.red)
                            } else {
                                Text(proj?.empty_notice ?? T.no_card_info)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                        } else {
                            ForEach(cards) { card in
                                cardRow(dev: dev, card: card)
                            }
                        }

                        if proj?.is_euicc == true {
                            Button {
                                store.startAddEsim(deviceId: dev.device_id)
                            } label: {
                                Label(T.add_esim, systemImage: "qrcode.viewfinder")
                            }
                            .disabled(!dev.online || proj?.esim_install != nil)
                        }
                    } header: {
                        Text(T.cards_section.fill(["n": proj?.ready_line_count ?? dev.onlineLineCount]))
                    } footer: {
                        if proj?.temporarily_borrowing_card == true {
                            Text(T.borrowing_card)
                        }
                    }
                }
                .navigationTitle(dev.device_name)
                .navigationBarTitleDisplayMode(.inline)
                .fullScreenCover(
                    isPresented: Binding(
                        get: { proj?.esim_add != nil },
                        set: { if !$0 { store.cancelAddEsim(deviceId: dev.device_id) } }
                    )
                ) {
                    AddEsimSheet(deviceId: dev.device_id)
                        .presentationBackground(.black)
                }
                .alert(T.rename_device, isPresented: $showingRenameAlert) {
                    TextField(renameHint(model: dev.device_model), text: $renameText)
                    Button(T.save) {
                        store.renameDevice(deviceId: dev.device_id, name: renameText)
                    }
                    if hasCustomName {
                        Button(T.restore_default) {
                            store.renameDevice(deviceId: dev.device_id, name: "")
                        }
                    }
                    Button(T.cancel, role: .cancel) {}
                }
                .alert(
                    T.rename_esim,
                    isPresented: Binding(
                        get: { renameEsimTarget != nil },
                        set: { if !$0 { renameEsimTarget = nil } }
                    ),
                    presenting: renameEsimTarget
                ) { target in
                    TextField(esimNicknameHint(defaultName: target.default_name), text: $esimNicknameText)
                    Button(T.save) {
                        store.renameEsim(deviceId: dev.device_id, iccid: target.iccid, nickname: esimNicknameText)
                        renameEsimTarget = nil
                    }
                    if !target.nickname.isEmpty {
                        Button(T.restore_default_name) {
                            store.renameEsim(deviceId: dev.device_id, iccid: target.iccid, nickname: "")
                            renameEsimTarget = nil
                        }
                    }
                    Button(T.cancel, role: .cancel) {
                        renameEsimTarget = nil
                    }
                }
                .alert(
                    T.delete_esim,
                    isPresented: Binding(
                        get: { deleteEsimTarget != nil },
                        set: { if !$0 { deleteEsimTarget = nil } }
                    ),
                    presenting: deleteEsimTarget
                ) { target in
                    Button(T.delete_esim, role: .destructive) {
                        store.deleteEsim(deviceId: dev.device_id, iccid: target.iccid)
                        deleteEsimTarget = nil
                    }
                    Button(T.cancel, role: .cancel) {
                        deleteEsimTarget = nil
                    }
                } message: { target in
                    Text(T.delete_esim_confirm.fill(["name": target.name.isEmpty ? target.iccid : target.name]))
                }
            } else {
                ContentUnavailableView(T.gateway_gone, systemImage: "simcard")
            }
        }
    }

    @ViewBuilder
    private func cardRow(dev: DeviceModel, card: ProjectedCardRowModel) -> some View {
        // A command for this card that waits for its answer is work in progress on the row,
        // and looks like the line's own: what the line says once the answer is there (in the
        // same words, when it is told to change its access) follows on without a break.
        let deviceOp = store.pendingCardOp.flatMap { $0.device_id == dev.device_id ? $0 : nil }
        let rowOp = deviceOp.flatMap { $0.iccid == card.iccid ? $0 : nil }
        let tone = rowOp == nil ? card.tone : "pending"
        let statusText = rowOp?.status_label ?? card.status
        // Map projected semantic line tone to indicator color.
        let dotColor: Color = {
            switch tone {
            case "ready": return .green
            case "pending": return .orange
            case "failed": return .red
            default: return .gray
            }
        }()
        let metaText: String = {
            var parts: [String] = []
            if !card.number.isEmpty { parts.append(card.number) }
            if !card.provider.isEmpty && card.provider != card.name { parts.append(card.provider) }
            if !card.iccid.isEmpty { parts.append("…\(card.iccid.suffix(6))") }
            return parts.joined(separator: " · ")
        }()
        let canChoose = !card.iccid.isEmpty && dev.online
        let busy = deviceOp != nil || store.deviceProjections[dev.device_id]?.esim_install != nil
        let canManageEsim = card.is_esim && canChoose && !busy

        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 8, height: 8)
                Text(card.name)
                    .font(.body.weight(.semibold))
                if card.is_current {
                    Text(T.current_card)
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.15), in: Capsule())
                        .foregroundStyle(Color.accentColor)
                }
                Spacer()

                if canChoose {
                    Menu {
                        Picker(
                            T.line_mode,
                            selection: Binding(
                                get: { card.modeCode },
                                set: { nextMode in
                                    store.setLineMode(deviceId: dev.device_id, iccid: card.iccid, modeCode: nextMode)
                                }
                            )
                        ) {
                            Text(T.line_off_choice).tag(UInt8(0))
                            Text("VoWiFi").tag(UInt8(1))
                            if card.can_volte {
                                Text("VoLTE").tag(UInt8(2))
                            }
                        }
                        if card.can_switch_profile {
                            Section {
                                Button {
                                    store.switchEsim(deviceId: dev.device_id, iccid: card.iccid)
                                } label: {
                                    Label(T.switch_to, systemImage: "simcard.fill")
                                }
                            }
                        }
                        if card.is_esim {
                            Section {
                                esimMenuItems(dev: dev, card: card)
                            }
                        }
                    } label: {
                        LineStatusCapsule(text: statusText, tone: tone, choosable: !busy)
                            // A command for another card of this gateway is under way.
                            .opacity(!busy || rowOp != nil ? 1.0 : 0.45)
                    }
                    .disabled(busy)
                } else {
                    Text(card.status)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if !metaText.isEmpty {
                Text(metaText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 16)
            }

            if rowOp == nil && !card.detail.isEmpty {
                Text(card.detail)
                    .font(.caption2)
                    .foregroundStyle(card.tone == "failed" ? .red : .secondary)
                    .padding(.leading, 16)
            }
        }
        .padding(.vertical, 3)
        .animation(.snappy(duration: 0.25), value: statusText)
        .animation(.snappy(duration: 0.25), value: tone)
        .contextMenu {
            if canManageEsim {
                esimMenuItems(dev: dev, card: card)
            }
        }
        .swipeActions(edge: .trailing) {
            if canManageEsim {
                Button(role: .destructive) { deleteEsimTarget = card } label: {
                    Label(T.delete_esim, systemImage: "trash")
                }
                Button {
                    esimNicknameText = card.nickname.isEmpty ? card.name : card.nickname
                    renameEsimTarget = card
                } label: {
                    Label(T.rename_esim, systemImage: "pencil")
                }
                .tint(Color.accentColor)
            }
        }
    }

    @ViewBuilder
    private func esimMenuItems(dev: DeviceModel, card: ProjectedCardRowModel) -> some View {
        Button {
            esimNicknameText = card.nickname.isEmpty ? card.name : card.nickname
            renameEsimTarget = card
        } label: {
            Label(T.rename_esim, systemImage: "pencil")
        }
        if !card.nickname.isEmpty {
            Button {
                store.renameEsim(deviceId: dev.device_id, iccid: card.iccid, nickname: "")
            } label: {
                Label(T.restore_default_name, systemImage: "arrow.uturn.backward")
            }
        }
        Button(role: .destructive) { deleteEsimTarget = card } label: {
            Label(T.delete_esim, systemImage: "trash")
        }
    }
}

/// Capsule badge displaying line registration status, activity spinner, and mode picker chevron.
private struct LineStatusCapsule: View {
    let text: String
    let tone: String
    let choosable: Bool

    var body: some View {
        HStack(spacing: 5) {
            if tone == "pending" {
                ProgressView()
                    .controlSize(.mini)
                    .transition(.opacity.combined(with: .scale(scale: 0.6)))
            }
            Text(text)
                .contentTransition(.opacity)
            if choosable {
                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption2)
                    .transition(.opacity)
            }
        }
        .font(.caption.weight(.semibold))
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(Color(.tertiarySystemFill), in: Capsule())
        .foregroundStyle(tone == "ready" ? .green : .secondary)
    }
}

/// A program's version, among what else is known of the program: the version it runs, where
/// it stands with the releases when there is something to say, and the one thing that can
/// be done about it, which a tap on the row does: to look at the releases again, or, once
/// the user has agreed to it, to become the newer one.
private struct SoftwareRow: View {
    let label: String
    let software: SoftwareModel
    var check: () -> Void = {}
    let upgrade: () -> Void

    @State private var asking = false

    private var statusColor: Color {
        switch software.tone {
        case "ready": return .green
        case "available": return .blue
        case "busy": return .orange
        case "failed": return .red
        default: return .secondary
        }
    }

    var body: some View {
        Group {
            if software.action == nil {
                content
            } else {
                Button {
                    if software.action == "upgrade" {
                        asking = true
                    } else {
                        check()
                    }
                } label: {
                    content
                }
                .accessibilityHint(software.action == "upgrade" ? T.upgrade : T.check_updates)
            }
        }
        .alert(
            software.newer?.confirm_title ?? "",
            isPresented: $asking,
            presenting: software.newer
        ) { _ in
            Button(T.upgrade_now, action: upgrade)
            Button(T.cancel, role: .cancel) {}
        } message: { release in
            Text(release.confirm_body)
        }
    }

    private var content: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .foregroundStyle(.primary)
                if !software.status.isEmpty {
                    Text(software.status)
                        .font(.caption)
                        .foregroundStyle(statusColor)
                }
            }
            Spacer(minLength: 8)
            Text(software.version)
                .monospacedDigit()
                .foregroundStyle(.secondary)
            if software.action == "upgrade" {
                Text(T.upgrade)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Color.accentColor.opacity(0.15), in: Capsule())
                    .foregroundStyle(Color.accentColor)
            } else if software.action == "check" {
                Image(systemName: "arrow.clockwise")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
            } else if software.tone == "busy" {
                ProgressView()
                    .controlSize(.small)
            }
        }
        .animation(.snappy(duration: 0.25), value: software)
    }
}
