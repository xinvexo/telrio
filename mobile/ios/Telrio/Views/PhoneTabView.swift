import SwiftUI
import UIKit

struct PhoneTabView: View {
    var openMessage: (SmsThreadKeyModel) -> Void = { _ in }

    @ObservedObject private var store = TelrioStore.shared
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    /// The card and the number whose calls are looked at, when a row's page is open.
    @State private var navPath: [SmsThreadKeyModel] = []
    @State private var missedOnly: Bool = false

    @State private var isSelectingCalls: Bool = false
    /// The calls selected: a row is, when all of its calls are.
    @State private var selectedCallSeqs: Set<UInt64> = []
    @State private var pendingDeleteCallSeqs: [UInt64] = []
    @State private var showingDeleteConfirm: Bool = false

    private var filteredGroups: [CallGroupModel] {
        missedOnly ? store.callGroups.missed : store.callGroups.all
    }

    private var filteredSeqs: [UInt64] {
        filteredGroups.flatMap { $0.calls.map(\.seq) }
    }

    private var allFilteredSelected: Bool {
        let visible = filteredSeqs
        return !visible.isEmpty && visible.allSatisfy(selectedCallSeqs.contains)
    }

    var body: some View {
        NavigationStack(path: $navPath) {
            ZStack(alignment: .bottomTrailing) {
                recentsContent

                if !isSelectingCalls {
                    Button {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        withAnimation(.spring(response: 0.32, dampingFraction: 0.9)) {
                            store.isDialerPresented = true
                        }
                    } label: {
                        let icon = Image(systemName: "circle.grid.3x3.fill")
                            .font(.title2.weight(.semibold))
                            .foregroundStyle(.white)
                            .frame(width: 56, height: 56)
                        if #available(iOS 26, *), !reduceTransparency {
                            icon
                                .background(Color.accentColor.opacity(0.76), in: Circle())
                                .glassEffect(.regular.tint(.accentColor).interactive(), in: .circle)
                                .shadow(color: .black.opacity(0.16), radius: 8, y: 4)
                        } else {
                            icon
                                .background(Color.accentColor, in: Circle())
                                .shadow(color: .black.opacity(0.18), radius: 8, y: 4)
                        }
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(T.open_keypad)
                    .padding(.trailing, 22)
                    .padding(.bottom, 18)
                }
            }
            .navigationTitle(T.recents)
            .toolbar(navPath.isEmpty ? .visible : .hidden, for: .tabBar)
            .navigationDestination(for: SmsThreadKeyModel.self) { key in
                CallDetailView(key: key, openMessage: openMessage)
            }
            .toolbar {
                if !filteredGroups.isEmpty {
                    ToolbarItem(placement: .topBarLeading) {
                        Button(isSelectingCalls ? T.done : T.select) {
                            isSelectingCalls.toggle()
                            selectedCallSeqs.removeAll()
                        }
                    }
                }
                if !isSelectingCalls && (!store.callGroups.all.isEmpty || missedOnly) {
                    if #available(iOS 26, *) {
                        ToolbarItem(placement: .principal) {
                            RecentsFilterControl(
                                missedOnly: $missedOnly,
                                allTitle: T.filter_all,
                                missedTitle: T.filter_missed
                            )
                        }
                        .sharedBackgroundVisibility(.hidden)
                    } else {
                        ToolbarItem(placement: .principal) {
                            RecentsFilterControl(
                                missedOnly: $missedOnly,
                                allTitle: T.filter_all,
                                missedTitle: T.filter_missed
                            )
                        }
                    }
                }
                if isSelectingCalls {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button(allFilteredSelected ? T.deselect_all : T.select_all) {
                            if allFilteredSelected {
                                selectedCallSeqs.removeAll()
                            } else {
                                selectedCallSeqs = Set(filteredSeqs)
                            }
                        }
                        .font(.subheadline)
                    }
                }
            }
            .confirmationDialog(
                pendingDeleteCallSeqs.count <= 1
                    ? T.delete_call_title
                    : T.delete_calls_title.fill(["n": pendingDeleteCallSeqs.count]),
                isPresented: $showingDeleteConfirm,
                titleVisibility: .visible
            ) {
                Button(
                    pendingDeleteCallSeqs.count <= 1
                        ? T.delete_call_confirm
                        : T.delete_calls_confirm.fill(["n": pendingDeleteCallSeqs.count]),
                    role: .destructive
                ) {
                    let toDelete = pendingDeleteCallSeqs
                    pendingDeleteCallSeqs.removeAll()
                    if store.deleteCalls(seqs: toDelete) {
                        selectedCallSeqs.subtract(toDelete)
                        if selectedCallSeqs.isEmpty || filteredGroups.isEmpty {
                            isSelectingCalls = false
                        }
                    }
                }
                Button(T.cancel, role: .cancel) {
                    pendingDeleteCallSeqs.removeAll()
                }
            } message: {
                Text(T.delete_note)
            }
        }
    }

    /// The lines there are, the one of the row's card first.
    private func orderedLines(for group: CallGroupModel, in allLines: [ProjectedLineModel]) -> [ProjectedLineModel] {
        guard let idx = allLines.firstIndex(where: { $0.thread_line_key == group.line_key }), idx > 0 else {
            return allLines
        }
        var reordered = allLines
        let preferred = reordered.remove(at: idx)
        reordered.insert(preferred, at: 0)
        return reordered
    }

    private var recentsContent: some View {
        let allLines = store.readyLines
        return Group {
            if filteredGroups.isEmpty {
                ContentUnavailableView(
                    missedOnly ? T.no_missed_calls : T.no_calls,
                    systemImage: "phone"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                VStack(spacing: 0) {
                    List {
                        ForEach(filteredGroups) { group in
                            let seqs = group.calls.map(\.seq)

                            if isSelectingCalls {
                                let isChecked = seqs.allSatisfy(selectedCallSeqs.contains)
                                Button {
                                    if isChecked {
                                        selectedCallSeqs.subtract(seqs)
                                    } else {
                                        selectedCallSeqs.formUnion(seqs)
                                    }
                                } label: {
                                    recentRowBody(group: group, isChecked: isChecked)
                                }
                                .buttonStyle(.plain)
                            } else {
                                let lines = orderedLines(for: group, in: allLines)
                                HStack(alignment: .center, spacing: 2) {
                                    recentRowBody(group: group, isChecked: false)
                                        .onTapGesture {
                                            store.dial(number: group.peer_number, lineIccid: group.line_key)
                                        }

                                    Image(systemName: "chevron.right")
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(Color(.tertiaryLabel))
                                        .frame(width: 30, height: 42)
                                        .contentShape(Rectangle())
                                        .onTapGesture {
                                            navPath.append(group.threadKey)
                                        }
                                        .accessibilityLabel(T.call_details)
                                        .accessibilityAddTraits(.isButton)
                                }
                                .contextMenu {
                                    if lines.isEmpty {
                                        Button {
                                            openMessage(group.threadKey)
                                        } label: {
                                            Label(T.tab_messages, systemImage: "message")
                                        }
                                        Button {
                                            store.dial(number: group.peer_number, lineIccid: group.line_key)
                                        } label: {
                                            Label(T.call, systemImage: "phone")
                                        }
                                    } else {
                                        Menu {
                                            ForEach(lines) { opt in
                                                Button {
                                                    openMessage(opt.threadKey(peer: group.peer_number))
                                                } label: {
                                                    Text(opt.menu_title)
                                                    Text(opt.menu_subtitle)
                                                    if opt.thread_line_key == group.line_key {
                                                        Image(systemName: "checkmark")
                                                    }
                                                }
                                            }
                                        } label: {
                                            Label(T.tab_messages, systemImage: "message")
                                        }

                                        Menu {
                                            ForEach(lines) { opt in
                                                Button {
                                                    store.dial(
                                                        number: group.peer_number,
                                                        lineIccid: opt.thread_line_key
                                                    )
                                                } label: {
                                                    Text(opt.menu_title)
                                                    Text(opt.menu_subtitle)
                                                    if opt.thread_line_key == group.line_key {
                                                        Image(systemName: "checkmark")
                                                    }
                                                }
                                            }
                                        } label: {
                                            Label(T.call, systemImage: "phone")
                                        }
                                    }

                                    Divider()

                                    Button(role: .destructive) {
                                        pendingDeleteCallSeqs = seqs
                                        showingDeleteConfirm = true
                                    } label: {
                                        Label(T.delete, systemImage: "trash")
                                    }
                                }
                                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                    Button(role: .destructive) {
                                        pendingDeleteCallSeqs = seqs
                                        showingDeleteConfirm = true
                                    } label: {
                                        Label(T.delete, systemImage: "trash")
                                    }
                                }
                            }
                        }

                        if !isSelectingCalls {
                            Color.clear
                                .frame(height: 68)
                                .listRowSeparator(.hidden)
                                .listRowBackground(Color.clear)
                        }
                    }
                    .listStyle(.plain)

                    if isSelectingCalls {
                        Divider()
                        HStack {
                            Text(T.selected_count.fill(["n": selectedCallSeqs.count]))
                                .font(.subheadline)
                                .foregroundStyle(.secondary)

                            Spacer()

                            Button(T.delete_selected.fill(["n": selectedCallSeqs.count]), role: .destructive) {
                                pendingDeleteCallSeqs = Array(selectedCallSeqs)
                                showingDeleteConfirm = true
                            }
                            .font(.subheadline.weight(.semibold))
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .disabled(selectedCallSeqs.isEmpty)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 10)
                        .background(.bar)
                    }
                }
            }
        }
    }

    /// A row: the number, then which way its newest calls went (three of them at the most),
    /// how many there are when there is more than one, and the card.
    private func recentRowBody(group: CallGroupModel, isChecked: Bool) -> some View {
        let newest = group.calls.first
        return HStack(alignment: .center, spacing: 12) {
            if isSelectingCalls {
                Image(systemName: isChecked ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 22))
                    .foregroundStyle(isChecked ? Color.accentColor : Color.secondary)
            }

            VStack(alignment: .leading, spacing: 5) {
                Text(group.peer_number)
                    .font(.body.weight(.semibold))
                    .foregroundStyle(newest?.kind == .missed ? Color(.systemRed) : Color(.label))
                    .lineLimit(1)

                HStack(spacing: 5) {
                    ForEach(group.calls.prefix(3)) { call in
                        CallKindMark(kind: call.kind, size: 11)
                    }
                    Text(group.calls.count > 1 ? "(\(group.calls.count)) \(group.line_label)" : group.line_label)
                        .font(.subheadline)
                        .foregroundStyle(Color(.secondaryLabel))
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 8)

            Text(formatTimestamp(newest?.timestamp_sec ?? 0))
                .font(.subheadline)
                .foregroundStyle(Color(.secondaryLabel))
                .lineLimit(1)
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
    }
}

/// Which way a call went, as a small mark: out, in, or in and not answered.
struct CallKindMark: View {
    let kind: CallKindModel
    let size: CGFloat

    var body: some View {
        Image(systemName: kind == .outbound ? "arrow.up.right" : "arrow.down.left")
            .font(.system(size: size, weight: .semibold))
            .foregroundStyle(
                kind == .missed
                    ? Color(.systemRed)
                    : (kind == .outbound ? Color(.systemGreen) : Color(.secondaryLabel))
            )
    }
}

/// A number's own page: every call there was between it and a card, and what can be done
/// about the number.
struct CallDetailView: View {
    let key: SmsThreadKeyModel
    let openMessage: (SmsThreadKeyModel) -> Void

    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var store = TelrioStore.shared
    @State private var pendingDeleteSeqs: [UInt64] = []
    @State private var showingDeleteConfirm = false

    private var rows: [CallGroupModel] {
        store.callGroups.all.filter { $0.threadKey == key }
    }

    var body: some View {
        let rows = rows
        let calls = rows.flatMap(\.calls)
        let lineLabel = rows.first?.line_label ?? ""
        List {
            Section {
                VStack(spacing: 14) {
                    VStack(spacing: 4) {
                        Text(key.peer_number)
                            .font(.title2.weight(.bold))
                            .multilineTextAlignment(.center)
                            .contextMenu {
                                Button {
                                    UIPasteboard.general.string = key.peer_number
                                    store.toastMessage = T.copied_to_clipboard
                                } label: {
                                    Label(T.copy_number, systemImage: "doc.on.doc")
                                }
                            }
                        if !lineLabel.isEmpty {
                            Text(lineLabel)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity)

                    HStack(spacing: 12) {
                        Button {
                            openMessage(key)
                        } label: {
                            Label(T.tab_messages, systemImage: "message.fill")
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)

                        Button {
                            store.dial(number: key.peer_number, lineIccid: key.line_iccid)
                        } label: {
                            Label(T.call, systemImage: "phone.fill")
                                .font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                .padding(.vertical, 6)
            }

            Section {
                ForEach(calls) { call in
                    HStack(spacing: 8) {
                        CallKindMark(kind: call.kind, size: 12)
                        Text(formatTimestamp(call.timestamp_sec))
                            .font(.body)
                            .foregroundStyle(.primary)
                        Spacer(minLength: 8)
                        Text(call.status)
                            .font(.subheadline)
                            .monospacedDigit()
                            .foregroundStyle(call.kind == .missed ? Color(.systemRed) : Color(.secondaryLabel))
                    }
                    .padding(.vertical, 2)
                    .contextMenu {
                        Button(role: .destructive) {
                            pendingDeleteSeqs = [call.seq]
                            showingDeleteConfirm = true
                        } label: {
                            Label(T.delete, systemImage: "trash")
                        }
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            pendingDeleteSeqs = [call.seq]
                            showingDeleteConfirm = true
                        } label: {
                            Label(T.delete, systemImage: "trash")
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(T.call_details)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button(role: .destructive) {
                    pendingDeleteSeqs = calls.map(\.seq)
                    showingDeleteConfirm = true
                } label: {
                    Image(systemName: "trash")
                }
                .accessibilityLabel(T.delete)
            }
        }
        // The page goes with the last of its calls.
        .onChange(of: calls.isEmpty, initial: true) { _, empty in
            if empty {
                dismiss()
            }
        }
        .confirmationDialog(
            pendingDeleteSeqs.count <= 1
                ? T.delete_call_title
                : T.delete_calls_title.fill(["n": pendingDeleteSeqs.count]),
            isPresented: $showingDeleteConfirm,
            titleVisibility: .visible
        ) {
            Button(
                pendingDeleteSeqs.count <= 1
                    ? T.delete_call_confirm
                    : T.delete_calls_confirm.fill(["n": pendingDeleteSeqs.count]),
                role: .destructive
            ) {
                let targets = pendingDeleteSeqs
                pendingDeleteSeqs.removeAll()
                _ = store.deleteCalls(seqs: targets)
            }
            Button(T.cancel, role: .cancel) {
                pendingDeleteSeqs.removeAll()
            }
        } message: {
            Text(T.delete_note)
        }
    }
}

struct FullScreenDialerView: View {
    @ObservedObject private var store = TelrioStore.shared
    @State private var numberInput: String = ""

    private let keySize: CGFloat = 78
    private let hGap: CGFloat = 24
    private let vGap: CGFloat = 15
    private let digitSize: CGFloat = 31
    private let subSize: CGFloat = 10
    private let displaySize: CGFloat = 36
    private let displayHeight: CGFloat = 48
    private let callIconSize: CGFloat = 30
    private let backIconSize: CGFloat = 23

    private let rows: [[(digit: String, sub: String)]] = [
        [("1", ""), ("2", "ABC"), ("3", "DEF")],
        [("4", "GHI"), ("5", "JKL"), ("6", "MNO")],
        [("7", "PQRS"), ("8", "TUV"), ("9", "WXYZ")],
        [("*", ""), ("0", "+"), ("#", "")],
    ]

    private var activeDialLine: ProjectedLineModel? {
        store.defaultLine
    }

    private func closeDialer() {
        withAnimation(.spring(response: 0.30, dampingFraction: 0.9)) {
            store.isDialerPresented = false
        }
    }

    private func pasteFromClipboard(append: Bool = false) {
        guard let raw = UIPasteboard.general.string else {
            store.toastMessage = T.clipboard_empty
            return
        }
        let cleaned = TelrioStore.sanitizeDialInput(raw)
        guard !cleaned.isEmpty else {
            store.toastMessage = T.clipboard_no_number
            return
        }
        if append && !numberInput.isEmpty {
            numberInput.append(cleaned.replacingOccurrences(of: "+", with: ""))
        } else {
            numberInput = cleaned
        }
    }

    var body: some View {
        let all = store.readyLines
        let cur = activeDialLine
        let lineTitle = cur?.dialer_pill ?? T.no_ready_line

        NavigationStack {
            VStack(spacing: 0) {
                Spacer(minLength: 12)

                // Number display area with 1-tap paste button & long-press Paste / Copy context menu
                ZStack {
                    if numberInput.isEmpty {
                        if UIPasteboard.general.hasStrings {
                            Button {
                                pasteFromClipboard(append: false)
                            } label: {
                                Label(T.paste_number, systemImage: "doc.on.clipboard")
                                    .font(.subheadline)
                            }
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.capsule)
                        } else {
                            Text(" ")
                                .frame(maxWidth: .infinity, minHeight: displayHeight - 2)
                        }
                    } else {
                        Text(numberInput)
                            .font(.system(size: displaySize, weight: .regular, design: .rounded))
                            .monospacedDigit()
                            .contentTransition(.numericText())
                            .lineLimit(1)
                            .minimumScaleFactor(0.55)
                            .frame(maxWidth: .infinity)
                    }
                }
                .frame(height: displayHeight)
                .padding(.horizontal, 24)
                .padding(.bottom, 20)
                .contentShape(Rectangle())
                .contextMenu {
                    if UIPasteboard.general.hasStrings {
                        Button {
                            pasteFromClipboard(append: false)
                        } label: {
                            Label(numberInput.isEmpty ? T.paste_number : T.paste_replace, systemImage: "doc.on.clipboard")
                        }
                        if !numberInput.isEmpty {
                            Button {
                                pasteFromClipboard(append: true)
                            } label: {
                                Label(T.paste_append, systemImage: "plus.square.on.square")
                            }
                        }
                    }
                    if !numberInput.isEmpty {
                        Button {
                            UIPasteboard.general.string = numberInput
                            store.toastMessage = T.copied_to_clipboard
                        } label: {
                            Label(T.copy_number, systemImage: "doc.on.doc")
                        }
                        Button(role: .destructive) {
                            numberInput.removeAll()
                        } label: {
                            Label(T.clear_input, systemImage: "xmark.circle")
                        }
                    }
                }

                VStack(spacing: vGap) {
                    ForEach(0..<rows.count, id: \.self) { r in
                        HStack(spacing: hGap) {
                            ForEach(rows[r], id: \.digit) { item in
                                Button {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    numberInput.append(item.digit)
                                } label: {
                                    VStack(spacing: 1) {
                                        Text(item.digit)
                                            .font(.system(size: digitSize, weight: .regular))
                                            .monospacedDigit()
                                        Text(item.sub.isEmpty ? " " : item.sub)
                                            .font(.system(size: subSize, weight: .semibold))
                                            .tracking(1.4)
                                            .foregroundStyle(.secondary)
                                    }
                                    .frame(width: keySize, height: keySize)
                                }
                                .buttonStyle(DialKeyButtonStyle())
                                .simultaneousGesture(
                                    LongPressGesture(minimumDuration: 0.45).onEnded { _ in
                                        if item.digit == "0" {
                                            if numberInput.hasSuffix("0") {
                                                numberInput.removeLast()
                                            }
                                            numberInput.append("+")
                                        }
                                    }
                                )
                            }
                        }
                    }
                }

                HStack(spacing: hGap) {
                    Color.clear
                        .frame(width: keySize, height: keySize)

                    let target = numberInput.trimmingCharacters(in: .whitespaces)
                    Button {
                        guard !target.isEmpty else { return }
                        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                        let canStartCall = store.isConnected && cur != nil
                        store.dial(
                            number: target,
                            lineIccid: cur?.thread_line_key
                        )
                        if canStartCall {
                            numberInput.removeAll()
                            store.isDialerPresented = false
                        }
                    } label: {
                        Image(systemName: "phone.fill")
                            .font(.system(size: callIconSize, weight: .semibold))
                            .foregroundStyle(.white)
                            .frame(width: keySize, height: keySize)
                            .background(!target.isEmpty ? Color.green : Color.gray.opacity(0.35), in: Circle())
                    }
                    .buttonStyle(.plain)
                    .disabled(target.isEmpty)

                    Button {
                        if !numberInput.isEmpty {
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            numberInput.removeLast()
                        }
                    } label: {
                        Image(systemName: "delete.left.fill")
                            .font(.system(size: backIconSize))
                            .foregroundStyle(numberInput.isEmpty ? .clear : .secondary)
                            .frame(width: keySize, height: keySize)
                    }
                    .disabled(numberInput.isEmpty)
                    .simultaneousGesture(
                        LongPressGesture(minimumDuration: 0.5).onEnded { _ in
                            numberInput.removeAll()
                        }
                    )
                }
                .padding(.top, vGap + 4)

                Spacer(minLength: 24)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(.systemBackground).ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    if all.count > 1 {
                        Menu {
                            ForEach(all) { opt in
                                Button {
                                    store.selectDefaultLine(lineIccid: opt.iccid)
                                } label: {
                                    Text(opt.menu_title)
                                    Text(opt.menu_subtitle)
                                    if opt.id == cur?.id {
                                        Image(systemName: "checkmark")
                                    }
                                }
                            }
                        } label: {
                            Label(lineTitle, systemImage: "simcard")
                        }
                    } else {
                        Label(lineTitle, systemImage: "simcard")
                            .font(.subheadline)
                            .foregroundStyle(cur != nil ? Color.primary : Color.orange)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(action: closeDialer) {
                        Image(systemName: "xmark.circle.fill")
                            .symbolRenderingMode(.hierarchical)
                            .font(.title2)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityLabel(T.close)
                }
            }
        }
    }
}

private struct DialKeyButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(Color(configuration.isPressed ? .systemFill : .secondarySystemFill), in: Circle())
            .scaleEffect(configuration.isPressed ? 0.95 : 1.0)
            .animation(.spring(duration: 0.14, bounce: 0.0), value: configuration.isPressed)
    }
}

private struct RecentsFilterControl: UIViewRepresentable {
    @Binding var missedOnly: Bool
    let allTitle: String
    let missedTitle: String

    func makeCoordinator() -> Coordinator {
        Coordinator(missedOnly: $missedOnly)
    }

    func makeUIView(context: Context) -> UISegmentedControl {
        let control = UISegmentedControl(items: [allTitle, missedTitle])
        control.apportionsSegmentWidthsByContent = false
        applySegmentWidths(to: control)
        control.selectedSegmentIndex = missedOnly ? 1 : 0
        control.addTarget(
            context.coordinator,
            action: #selector(Coordinator.changed(_:)),
            for: .valueChanged
        )
        return control
    }

    func updateUIView(_ control: UISegmentedControl, context: Context) {
        context.coordinator.missedOnly = $missedOnly
        if control.titleForSegment(at: 0) != allTitle {
            control.setTitle(allTitle, forSegmentAt: 0)
        }
        if control.titleForSegment(at: 1) != missedTitle {
            control.setTitle(missedTitle, forSegmentAt: 1)
        }
        applySegmentWidths(to: control)
        let target = missedOnly ? 1 : 0
        if control.selectedSegmentIndex != target {
            control.selectedSegmentIndex = target
        }
    }

    func sizeThatFits(
        _ proposal: ProposedViewSize,
        uiView: UISegmentedControl,
        context: Context
    ) -> CGSize? {
        uiView.intrinsicContentSize
    }

    private func applySegmentWidths(to control: UISegmentedControl) {
        let font = UIFont.preferredFont(forTextStyle: .subheadline)
        let maxTitleWidth = max(
            (allTitle as NSString).size(withAttributes: [.font: font]).width,
            (missedTitle as NSString).size(withAttributes: [.font: font]).width
        )
        let segWidth = ceil(max(78, maxTitleWidth + 28))
        control.setWidth(segWidth, forSegmentAt: 0)
        control.setWidth(segWidth, forSegmentAt: 1)
    }

    final class Coordinator: NSObject {
        var missedOnly: Binding<Bool>

        init(missedOnly: Binding<Bool>) {
            self.missedOnly = missedOnly
        }

        @objc func changed(_ sender: UISegmentedControl) {
            let next = sender.selectedSegmentIndex == 1
            if missedOnly.wrappedValue != next {
                missedOnly.wrappedValue = next
            }
        }
    }
}
