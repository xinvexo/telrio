import SwiftUI
import UIKit

struct ConversationRoute: Hashable {
    let threadKey: SmsThreadKeyModel
    let highlightSeq: UInt64?
}

struct MessagesTabView: View {
    @Binding var navPath: [ConversationRoute]
    @ObservedObject private var store = TelrioStore.shared
    @State private var searchQuery = ""
    @State private var showingNewCompose = false

    @State private var isSelectingThreads = false
    @State private var selectedThreadKeys: Set<SmsThreadKeyModel> = []
    @State private var pendingDeleteThreads: [SmsThreadKeyModel] = []
    @State private var showingDeleteConfirm = false

    private var trimmedQuery: String {
        searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var isSearching: Bool {
        !trimmedQuery.isEmpty
    }

    private var visibleThreads: [SmsThreadModel] {
        var combined = store.threads
        for pend in store.pendingOutboundSms.reversed() {
            let exists = combined.contains {
                ($0.line_iccid == pend.line_iccid || pend.line_iccid.isEmpty)
                    && $0.peer_number == pend.peer_number
            }
            if !exists {
                combined.insert(
                    SmsThreadModel(
                        line_iccid: pend.line_iccid,
                        line_number: "",
                        line_label: pend.line_label,
                        peer_number: pend.peer_number,
                        last_text: pend.text,
                        last_timestamp_sec: pend.timestamp_sec,
                        last_seq: pend.baseline_seq,
                        unread_count: 0,
                        latest_otp: nil
                    ),
                    at: 0
                )
            }
        }
        return combined
    }

    private var searchHits: [SmsSearchHitModel] {
        guard isSearching else { return [] }
        return store.searchSms(query: trimmedQuery, limit: 200)
    }

    private var allThreadsSelected: Bool {
        let visible = visibleThreads
        return !visible.isEmpty && visible.allSatisfy { selectedThreadKeys.contains($0.key) }
    }

    private var navPathBinding: Binding<[ConversationRoute]> {
        Binding(
            get: { navPath },
            set: { next in
                for route in next where !navPath.contains(route) {
                    store.prepareThread(route.threadKey, highlightSeq: route.highlightSeq)
                }
                navPath = next
                store.pruneUnretainedThreads(keeping: Set(next.map(\.threadKey)))
            }
        )
    }

    var body: some View {
        NavigationStack(path: navPathBinding) {
            Group {
                if isSearching {
                    let hits = searchHits
                    if hits.isEmpty {
                        ContentUnavailableView(T.no_results, systemImage: "magnifyingglass")
                    } else {
                        List {
                            ForEach(hits) { hit in
                                let badge = hit.line_label.isEmpty ? hit.line_number : hit.line_label
                                searchHitRowBody(hit: hit, lineBadge: badge)
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        navPathBinding.wrappedValue = [
                                            ConversationRoute(
                                                threadKey: hit.thread_key,
                                                highlightSeq: hit.matched_seq
                                            )
                                        ]
                                    }
                            }
                        }
                        .listStyle(.plain)
                    }
                } else if visibleThreads.isEmpty {
                    ContentUnavailableView(T.no_messages, systemImage: "message")
                } else {
                    VStack(spacing: 0) {
                        List {
                            ForEach(visibleThreads) { thread in
                                let isChecked = selectedThreadKeys.contains(thread.key)
                                let lineBadge = thread.line_label.isEmpty ? thread.line_number : thread.line_label

                                if isSelectingThreads {
                                    Button {
                                        if isChecked {
                                            selectedThreadKeys.remove(thread.key)
                                        } else {
                                            selectedThreadKeys.insert(thread.key)
                                        }
                                    } label: {
                                        HStack(spacing: 12) {
                                            Image(systemName: isChecked ? "checkmark.circle.fill" : "circle")
                                                .font(.system(size: 21))
                                                .foregroundStyle(isChecked ? Color.accentColor : Color.secondary)
                                            threadRowBody(thread: thread, lineBadge: lineBadge)
                                        }
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                } else {
                                    threadRowBody(thread: thread, lineBadge: lineBadge)
                                        .contentShape(Rectangle())
                                        .onTapGesture {
                                            navPathBinding.wrappedValue = [
                                                ConversationRoute(threadKey: thread.key, highlightSeq: nil)
                                            ]
                                        }
                                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                            Button(role: .destructive) {
                                                pendingDeleteThreads = [thread.key]
                                                showingDeleteConfirm = true
                                            } label: {
                                                Label(T.delete, systemImage: "trash")
                                            }
                                        }
                                }
                            }
                        }
                        .listStyle(.plain)

                        if isSelectingThreads {
                            Divider()
                            HStack {
                                Text(T.selected_count.fill(["n": selectedThreadKeys.count]))
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button(T.delete_selected.fill(["n": selectedThreadKeys.count]), role: .destructive) {
                                    pendingDeleteThreads = Array(selectedThreadKeys)
                                    showingDeleteConfirm = !pendingDeleteThreads.isEmpty
                                }
                                .font(.subheadline.weight(.semibold))
                                .buttonStyle(.borderedProminent)
                                .tint(.red)
                                .disabled(selectedThreadKeys.isEmpty)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 10)
                            .background(.bar)
                        }
                    }
                }
            }
            .searchable(text: $searchQuery, prompt: T.search)
            .onChange(of: searchQuery) { _, next in
                if !next.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && isSelectingThreads {
                    isSelectingThreads = false
                    selectedThreadKeys.removeAll()
                }
            }
            .navigationTitle(T.tab_messages)
            // Driven by the stack root so the tab bar starts reappearing the moment a pop begins,
            // instead of waiting for the pushed view to finish its exit transition.
            .toolbar(navPath.isEmpty ? .visible : .hidden, for: .tabBar)
            .navigationDestination(for: ConversationRoute.self) { route in
                ConversationDetailView(threadKey: route.threadKey, highlightSeq: route.highlightSeq)
                    .id(route)
            }
            .toolbar {
                if !isSearching && !visibleThreads.isEmpty {
                    ToolbarItem(placement: .topBarLeading) {
                        Button(isSelectingThreads ? T.done : T.select) {
                            isSelectingThreads.toggle()
                            selectedThreadKeys.removeAll()
                        }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    if !isSearching && isSelectingThreads {
                        Button(allThreadsSelected ? T.deselect_all : T.select_all) {
                            if allThreadsSelected {
                                selectedThreadKeys.removeAll()
                            } else {
                                selectedThreadKeys = Set(visibleThreads.map(\.key))
                            }
                        }
                    } else if !isSearching {
                        Button {
                            showingNewCompose = true
                        } label: {
                            Label(T.new_message, systemImage: "square.and.pencil")
                        }
                    }
                }
            }
            .confirmationDialog(
                pendingDeleteThreads.count <= 1
                    ? T.delete_thread_title.fill(["peer": pendingDeleteThreads.first?.peer_number ?? ""])
                    : T.delete_threads_title.fill(["n": pendingDeleteThreads.count]),
                isPresented: $showingDeleteConfirm,
                titleVisibility: .visible
            ) {
                Button(
                    pendingDeleteThreads.count <= 1
                        ? T.delete_thread_confirm
                        : T.delete_threads_confirm.fill(["n": pendingDeleteThreads.count]),
                    role: .destructive
                ) {
                    let targets = pendingDeleteThreads
                    pendingDeleteThreads.removeAll()
                    if store.deleteThreads(targets) {
                        selectedThreadKeys.subtract(targets)
                        if selectedThreadKeys.isEmpty || store.threads.isEmpty {
                            isSelectingThreads = false
                        }
                    }
                }
                Button(T.cancel, role: .cancel) {
                    pendingDeleteThreads.removeAll()
                }
            } message: {
                Text(T.delete_threads_note)
            }
            .sheet(isPresented: $showingNewCompose) {
                NewSmsSheetView { sentKey in
                    store.prepareThread(sentKey, highlightSeq: nil)
                    navPath = [ConversationRoute(threadKey: sentKey, highlightSeq: nil)]
                }
            }
        }
    }

    private func threadRowBody(thread: SmsThreadModel, lineBadge: String) -> some View {
        let pendingHere = store.pendingSms(for: thread.key).last
        return messageRowBody(
            peerNumber: thread.peer_number,
            snippet: pendingHere?.text ?? thread.last_text,
            timestampSec: thread.last_timestamp_sec,
            isSending: pendingHere != nil,
            unreadCount: thread.unread_count,
            lineBadge: lineBadge,
            otp: isSelectingThreads ? nil : thread.latest_otp
        )
    }

    private func searchHitRowBody(hit: SmsSearchHitModel, lineBadge: String) -> some View {
        messageRowBody(
            peerNumber: hit.thread_key.peer_number,
            snippet: hit.snippet,
            timestampSec: hit.timestamp_sec,
            isSending: false,
            unreadCount: hit.matched_seq == nil ? hit.unread_count : 0,
            lineBadge: lineBadge,
            otp: nil
        )
    }

    private func messageRowBody(
        peerNumber: String,
        snippet: String,
        timestampSec: UInt64,
        isSending: Bool,
        unreadCount: Int,
        lineBadge: String,
        otp: String?
    ) -> some View {
        let hasUnread = unreadCount > 0
        return VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(peerNumber)
                    .font(.body.weight(hasUnread ? .bold : .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                if isSending {
                    Text(T.sending)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Color.accentColor)
                } else {
                    Text(formatTimestamp(timestampSec))
                        .font(hasUnread ? .caption.weight(.semibold) : .caption)
                        .foregroundStyle(hasUnread ? Color.accentColor : .secondary)
                }
            }

            HStack(alignment: .center, spacing: 8) {
                Text(snippet)
                    .font(hasUnread ? .subheadline.weight(.medium) : .subheadline)
                    .foregroundStyle(hasUnread ? .primary : .secondary)
                    .lineLimit(1)
                Spacer(minLength: 4)
                if hasUnread {
                    Text("\(unreadCount)")
                        .font(.caption2.weight(.bold))
                        .monospacedDigit()
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 2)
                        .background(Color.accentColor, in: Capsule())
                        .foregroundStyle(.white)
                }
            }

            if !lineBadge.isEmpty || otp != nil {
                HStack(spacing: 8) {
                    if !lineBadge.isEmpty {
                        Text(lineBadge)
                            .font(.caption)
                            .lineLimit(1)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 8)
                    if let otp {
                        Button {
                            UIPasteboard.general.string = otp
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            store.toastMessage = T.copied_code.fill(["code": otp])
                        } label: {
                            Label(otp, systemImage: "doc.on.doc")
                                .font(.caption.weight(.semibold))
                                .monospacedDigit()
                                .lineLimit(1)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color.accentColor.opacity(0.12), in: Capsule())
                                .foregroundStyle(Color.accentColor)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(T.code_tap_to_copy.fill(["code": otp]))
                    }
                }
            }
        }
        .padding(.vertical, 3)
    }
}

struct SmsComposerBar: View {
    @Binding var text: String
    let canSend: Bool
    let onSend: () -> Void

    var body: some View {
        HStack(alignment: .bottom, spacing: 8) {
            TextField(T.compose_hint, text: $text, axis: .vertical)
                .lineLimit(1...5)
                .capsuleInputField()

            Button(action: onSend) {
                Image(systemName: "arrow.up.circle.fill")
                    .font(.system(size: 32))
                    .foregroundStyle(canSend ? Color.blue : Color(.tertiaryLabel))
            }
            .buttonStyle(.plain)
            .disabled(!canSend)
            .padding(.bottom, 2)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
    }
}

private extension View {
    func capsuleInputField() -> some View {
        padding(.horizontal, 14)
            .padding(.vertical, 9)
            .background(
                Color(.secondarySystemBackground),
                in: RoundedRectangle(cornerRadius: 20, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .strokeBorder(Color(.separator).opacity(0.4), lineWidth: 0.5)
            )
    }
}

private struct ConversationScrollMetrics: Equatable {
    let contentHeight: CGFloat
    let containerHeight: CGFloat
    let contentOffsetY: CGFloat
    let topInset: CGFloat

    init(_ geometry: ScrollGeometry) {
        self.contentHeight = geometry.contentSize.height
        self.containerHeight = geometry.containerSize.height
        self.contentOffsetY = geometry.contentOffset.y
        self.topInset = geometry.contentInsets.top
    }

    var bottomOffsetY: CGFloat {
        max(-topInset, contentHeight - containerHeight - topInset)
    }

    var isAtBottom: Bool {
        contentOffsetY >= bottomOffsetY - 2.0
    }
}

struct ConversationDetailView: View {
    let threadKey: SmsThreadKeyModel
    let highlightSeq: UInt64?
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var store = TelrioStore.shared
    @State private var draft = ""
    @State private var followsLatest: Bool
    @State private var scrollPhase: ScrollPhase = .idle
    @State private var scrollPosition: ScrollPosition
    @State private var overrideLine: String?

    @State private var isSelectingMessages = false
    @State private var selectedMsgSeqs: Set<UInt64> = []
    @State private var toggledOtpSeqs: Set<UInt64> = []
    @State private var pendingDeleteMsgSeqs: [UInt64] = []
    @State private var showingDeleteMsgsConfirm = false
    @State private var showingDeleteThreadConfirm = false

    init(threadKey: SmsThreadKeyModel, highlightSeq: UInt64? = nil) {
        self.threadKey = threadKey
        self.highlightSeq = highlightSeq
        if let targetSeq = highlightSeq {
            self._followsLatest = State(initialValue: false)
            self._scrollPosition = State(initialValue: ScrollPosition(id: "msg-\(targetSeq)", anchor: .center))
        } else {
            self._followsLatest = State(initialValue: true)
            self._scrollPosition = State(initialValue: ScrollPosition(edge: .bottom))
        }
    }

    private var peerNumber: String { threadKey.peer_number }

    private var threadMessages: [SmsMessageModel] {
        store.messages(for: threadKey)
    }

    private var pendingMessages: [PendingOutboundSmsModel] {
        store.pendingSms(for: threadKey)
    }

    private var activeSendLine: ProjectedLineModel? {
        store.resolveLine(lineIccid: overrideLine ?? threadKey.line_iccid)
    }

    private var allMessagesSelected: Bool {
        let msgs = threadMessages
        return !msgs.isEmpty && msgs.allSatisfy { selectedMsgSeqs.contains($0.seq) }
    }

    var body: some View {
        let allLines = store.readyLines
        let curLine = activeSendLine
        let canSend = !draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && curLine != nil
        let offlineCard = store.threads.first(where: { $0.key == threadKey })?.line_label ?? ""
        let senderSubtitle: String = {
            guard !isSelectingMessages else { return "" }
            if let cur = curLine {
                return T.from_line.fill(["line": cur.pill])
            }
            return offlineCard.isEmpty ? T.no_ready_line : "\(offlineCard) · \(T.offline)"
        }()

        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 10) {
                    if store.hasOlderMessages(for: threadKey) {
                        Button(T.load_older) {
                            store.loadOlderMessages(for: threadKey)
                        }
                        .font(.caption.weight(.semibold))
                        .padding(.vertical, 6)
                    }

                    ForEach(threadMessages) { msg in
                        messageRow(msg)
                    }

                    // Optimistic outbound SMS bubbles ("Sending…") for instant send feedback!
                    ForEach(pendingMessages) { pend in
                        HStack {
                            Spacer(minLength: 48)
                            VStack(alignment: .trailing, spacing: 4) {
                                Text(pend.text)
                                    .font(.body)
                                    .foregroundStyle(.white)
                                    .padding(.horizontal, 13)
                                    .padding(.vertical, 9)
                                    .background(
                                        Color.blue.opacity(0.76),
                                        in: RoundedRectangle(cornerRadius: 17, style: .continuous)
                                    )

                                HStack(spacing: 5) {
                                    ProgressView()
                                        .controlSize(.mini)
                                    Text("\(pend.line_label) · \(T.sending)")
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(.blue)
                                }
                            }
                        }
                        .id("pending-\(pend.req_id)")
                    }
                }
                .padding(.horizontal, 14)
                .padding(.top, 10)
                .padding(.bottom, 6)
            }
            .scrollPosition($scrollPosition)
            .defaultScrollAnchor(followsLatest ? .bottom : nil)
            .defaultScrollAnchor(.top, for: .alignment)
            .onScrollPhaseChange { _, phase, context in
                scrollPhase = phase
                let metrics = ConversationScrollMetrics(context.geometry)
                switch phase {
                case .interacting, .decelerating:
                    if !metrics.isAtBottom {
                        followsLatest = false
                    }
                case .idle:
                    followsLatest = metrics.isAtBottom
                default:
                    break
                }
            }
            .onScrollGeometryChange(for: ConversationScrollMetrics.self, of: ConversationScrollMetrics.init) { old, next in
                guard scrollPhase != .interacting && scrollPhase != .decelerating else { return }
                guard followsLatest,
                      next.containerHeight > 0,
                      next.contentHeight > next.containerHeight,
                      !next.isAtBottom else { return }
                let layoutChanged = abs(next.contentHeight - old.contentHeight) > 0.5
                    || abs(next.containerHeight - old.containerHeight) > 0.5
                    || abs(next.topInset - old.topInset) > 0.5
                if layoutChanged {
                    scrollPosition.scrollTo(edge: .bottom)
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 0) {
                    Divider()
                    if isSelectingMessages {
                        HStack {
                            Button(role: .destructive) {
                                pendingDeleteMsgSeqs = Array(selectedMsgSeqs)
                                showingDeleteMsgsConfirm = !pendingDeleteMsgSeqs.isEmpty
                            } label: {
                                Label(T.delete_selected.fill(["n": selectedMsgSeqs.count]), systemImage: "trash")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.red)
                            .disabled(selectedMsgSeqs.isEmpty)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                    } else {
                        SmsComposerBar(text: $draft, canSend: canSend) {
                            let trimmed = draft.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !trimmed.isEmpty, let line = curLine else { return }
                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                            _ = store.sendSms(
                                to: peerNumber,
                                text: trimmed,
                                lineIccid: line.thread_line_key
                            )
                            draft = ""
                        }
                    }
                }
                .background(.bar)
            }
            .onAppear {
                store.openThread(threadKey, highlightSeq: highlightSeq)
                if let targetSeq = highlightSeq {
                    DispatchQueue.main.async {
                        proxy.scrollTo("msg-\(targetSeq)", anchor: .center)
                    }
                }
            }
            .onDisappear {
                store.closeThread(threadKey)
            }
            .onChange(of: threadMessages.isEmpty) { _, empty in
                if !empty, let targetSeq = highlightSeq {
                    proxy.scrollTo("msg-\(targetSeq)", anchor: .center)
                }
            }
            .onChange(of: pendingMessages.last?.req_id) { _, latest in
                guard latest != nil else { return }
                followsLatest = true
                withAnimation(.easeOut(duration: 0.2)) {
                    scrollPosition.scrollTo(edge: .bottom)
                }
            }
            .onChange(of: store.failedSmsDraft?.text) { _, _ in
                if let failed = store.failedSmsDraft, failed.peer == peerNumber {
                    if draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        draft = failed.text
                    }
                    store.failedSmsDraft = nil
                }
            }
        }
        .navigationTitle(peerNumber)
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(isSelectingMessages)
        .toolbar {
            ToolbarItem(placement: .principal) {
                headerTitleView(
                    allLines: allLines,
                    curLine: curLine,
                    senderSubtitle: senderSubtitle
                )
            }
            if isSelectingMessages {
                ToolbarItem(placement: .topBarLeading) {
                    Button(allMessagesSelected ? T.deselect_all : T.select_all) {
                        if allMessagesSelected {
                            selectedMsgSeqs.removeAll()
                        } else {
                            selectedMsgSeqs = Set(threadMessages.map(\.seq))
                        }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(T.done) {
                        isSelectingMessages = false
                        selectedMsgSeqs.removeAll()
                    }
                    .fontWeight(.semibold)
                }
            } else {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        store.dial(
                            number: peerNumber,
                            lineIccid: curLine?.thread_line_key ?? threadKey.line_iccid
                        )
                    } label: {
                        Label(T.call, systemImage: "phone")
                    }

                    Menu {
                        if !threadMessages.isEmpty {
                            Button {
                                isSelectingMessages = true
                                selectedMsgSeqs.removeAll()
                            } label: {
                                Label(T.select_messages, systemImage: "checkmark.circle")
                            }
                        }
                        Button(role: .destructive) {
                            showingDeleteThreadConfirm = true
                        } label: {
                            Label(T.delete_thread_confirm, systemImage: "trash")
                        }
                    } label: {
                        Label(T.more, systemImage: "ellipsis.circle")
                    }
                }
            }
        }
        .confirmationDialog(
            pendingDeleteMsgSeqs.count <= 1
                ? T.delete_sms_title
                : T.delete_sms_title_n.fill(["n": pendingDeleteMsgSeqs.count]),
            isPresented: $showingDeleteMsgsConfirm,
            titleVisibility: .visible
        ) {
            Button(
                pendingDeleteMsgSeqs.count <= 1
                    ? T.delete_sms_confirm
                    : T.delete_sms_confirm_n.fill(["n": pendingDeleteMsgSeqs.count]),
                role: .destructive
            ) {
                let toDelete = pendingDeleteMsgSeqs
                pendingDeleteMsgSeqs.removeAll()
                if store.deleteSms(seqs: toDelete) {
                    selectedMsgSeqs.subtract(toDelete)
                    if selectedMsgSeqs.isEmpty || threadMessages.isEmpty {
                        isSelectingMessages = false
                    }
                }
            }
            Button(T.cancel, role: .cancel) {
                pendingDeleteMsgSeqs.removeAll()
            }
        } message: {
            Text(T.delete_note)
        }
        .confirmationDialog(
            T.delete_thread_title.fill(["peer": peerNumber]),
            isPresented: $showingDeleteThreadConfirm,
            titleVisibility: .visible
        ) {
            Button(T.delete_thread_confirm, role: .destructive) {
                if store.deleteThread(key: threadKey) {
                    dismiss()
                }
            }
            Button(T.cancel, role: .cancel) {}
        } message: {
            Text(T.delete_threads_note)
        }
    }

    @ViewBuilder
    private func headerTitleView(
        allLines: [ProjectedLineModel],
        curLine: ProjectedLineModel?,
        senderSubtitle: String
    ) -> some View {
        if isSelectingMessages {
            Text(T.selected_count.fill(["n": selectedMsgSeqs.count]))
                .font(.headline)
        } else if allLines.count > 1 || (curLine == nil && !allLines.isEmpty) {
            Menu {
                ForEach(allLines) { opt in
                    Button {
                        overrideLine = opt.thread_line_key
                    } label: {
                        Text(opt.menu_title)
                        Text(opt.menu_subtitle)
                        if opt.id == curLine?.id {
                            Image(systemName: "checkmark")
                        }
                    }
                }
            } label: {
                VStack(spacing: 1) {
                    HStack(spacing: 3) {
                        Text(peerNumber)
                            .font(.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(.secondary)
                    }
                    Text(senderSubtitle)
                        .font(.caption2)
                        .foregroundStyle(curLine != nil ? Color.secondary : Color.orange)
                        .lineLimit(1)
                }
            }
        } else {
            VStack(spacing: 1) {
                Text(peerNumber)
                    .font(.headline)
                    .lineLimit(1)
                if !senderSubtitle.isEmpty {
                    Text(senderSubtitle)
                        .font(.caption2)
                        .foregroundStyle(curLine != nil ? Color.secondary : Color.orange)
                        .lineLimit(1)
                }
            }
        }
    }

    private func messageRow(_ msg: SmsMessageModel) -> some View {
        let isOut = msg.direction == "out"
        let isChecked = selectedMsgSeqs.contains(msg.seq)
        let isHighlighted = !isSelectingMessages && highlightSeq == msg.seq

        return HStack(alignment: .center, spacing: 10) {
            if isSelectingMessages {
                Image(systemName: isChecked ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 21))
                    .foregroundStyle(isChecked ? Color.accentColor : Color.secondary)
            }

            HStack {
                if isOut { Spacer(minLength: isSelectingMessages ? 24 : 48) }
                VStack(alignment: isOut ? .trailing : .leading, spacing: 4) {
                    Group {
                        if !isOut, let code = msg.otp_code {
                            let collapseByDefault = store.prefs?.collapse_otp_body ?? true
                            let showOriginal = collapseByDefault
                                ? toggledOtpSeqs.contains(msg.seq)
                                : !toggledOtpSeqs.contains(msg.seq)
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 8) {
                                    Text(T.code)
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Color.blue.opacity(0.14), in: Capsule())
                                        .foregroundStyle(.blue)
                                    Spacer(minLength: 8)
                                    if !isSelectingMessages {
                                        Button(showOriginal ? T.hide_original : T.show_original) {
                                            if toggledOtpSeqs.contains(msg.seq) {
                                                toggledOtpSeqs.remove(msg.seq)
                                            } else {
                                                toggledOtpSeqs.insert(msg.seq)
                                            }
                                        }
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.secondary)
                                        .buttonStyle(.plain)
                                    }
                                }
                                HStack(alignment: .center, spacing: 12) {
                                    Text(code)
                                        .font(.title2.weight(.bold))
                                        .monospacedDigit()
                                        .foregroundStyle(.primary)
                                    Spacer(minLength: 8)
                                    if !isSelectingMessages {
                                        Button {
                                            UIPasteboard.general.string = code
                                            UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                            store.toastMessage = T.copied_code.fill(["code": code])
                                        } label: {
                                            Label(T.copy_code, systemImage: "doc.on.doc")
                                                .font(.caption.weight(.semibold))
                                                .padding(.horizontal, 10)
                                                .padding(.vertical, 6)
                                                .background(Color.blue, in: Capsule())
                                                .foregroundStyle(.white)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                if showOriginal {
                                    Divider()
                                    Text(msg.text)
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.horizontal, 13)
                            .padding(.vertical, 10)
                            .background(
                                Color(.secondarySystemBackground),
                                in: RoundedRectangle(cornerRadius: 17, style: .continuous)
                            )
                        } else {
                            Text(msg.text)
                                .font(.body)
                                .foregroundStyle(isOut ? .white : .primary)
                                .padding(.horizontal, 13)
                                .padding(.vertical, 9)
                                .background(
                                    isOut ? Color.blue : Color(.secondarySystemBackground),
                                    in: RoundedRectangle(cornerRadius: 17, style: .continuous)
                                )
                        }
                    }
                    .overlay {
                        if isHighlighted {
                            RoundedRectangle(cornerRadius: 17, style: .continuous)
                                .strokeBorder(Color.accentColor, lineWidth: 2)
                        }
                    }
                    .contextMenu {
                        if !isSelectingMessages {
                            Button {
                                UIPasteboard.general.string = msg.text
                                store.toastMessage = T.copied_to_clipboard
                            } label: {
                                Label(T.copy_message, systemImage: "doc.on.doc")
                            }
                            if let code = msg.otp_code {
                                Button {
                                    UIPasteboard.general.string = code
                                    store.toastMessage = T.copied_code.fill(["code": code])
                                } label: {
                                    Label(T.copy_code_value.fill(["code": code]), systemImage: "number")
                                }
                            }
                            Button {
                                isSelectingMessages = true
                                selectedMsgSeqs = [msg.seq]
                            } label: {
                                Label(T.select_messages, systemImage: "checkmark.circle")
                            }
                            Button(role: .destructive) {
                                pendingDeleteMsgSeqs = [msg.seq]
                                showingDeleteMsgsConfirm = true
                            } label: {
                                Label(T.delete_message, systemImage: "trash")
                            }
                        }
                    }

                    HStack(spacing: 6) {
                        let tag = msg.line_label.isEmpty ? msg.line_number : msg.line_label
                        Text(tag.isEmpty ? formatTimestamp(msg.timestamp_sec) : "\(tag) · \(formatTimestamp(msg.timestamp_sec))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if !isSelectingMessages, isOut, let code = msg.otp_code {
                            Button {
                                UIPasteboard.general.string = code
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                store.toastMessage = T.copied_code.fill(["code": code])
                            } label: {
                                Label(T.copy_value.fill(["value": code]), systemImage: "doc.on.doc")
                                    .font(.caption2.weight(.semibold))
                                    .monospacedDigit()
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2.5)
                                    .background(Color.blue.opacity(0.12), in: Capsule())
                                    .foregroundStyle(.blue)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                if !isOut { Spacer(minLength: isSelectingMessages ? 24 : 48) }
            }
        }
        .contentShape(Rectangle())
        .onTapGesture {
            guard isSelectingMessages else { return }
            if isChecked {
                selectedMsgSeqs.remove(msg.seq)
            } else {
                selectedMsgSeqs.insert(msg.seq)
            }
        }
        .id("msg-\(msg.seq)")
    }
}

struct NewSmsSheetView: View {
    var onSent: (SmsThreadKeyModel) -> Void = { _ in }
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var store = TelrioStore.shared
    @State private var recipient = ""
    @State private var bodyText = ""
    @State private var chosenLine: String?
    @FocusState private var recipientFocused: Bool

    private var activeLine: ProjectedLineModel? {
        store.resolveLine(lineIccid: chosenLine)
    }

    var body: some View {
        let allLines = store.readyLines
        let curLine = activeLine
        let validRecipient = TelrioStore.sanitizePhoneRecipient(recipient)
        let cleanBody = bodyText.trimmingCharacters(in: .whitespacesAndNewlines)
        let canSend = validRecipient != nil && !cleanBody.isEmpty && curLine != nil
        let senderText = T.from_line.fill(["line": curLine?.pill ?? T.no_ready_line])

        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 8) {
                        TextField(T.recipient_field, text: $recipient)
                            .keyboardType(.phonePad)
                            .focused($recipientFocused)
                            .capsuleInputField()

                        if recipient.isEmpty && UIPasteboard.general.hasStrings {
                            Button {
                                if let raw = UIPasteboard.general.string,
                                   let clean = TelrioStore.sanitizePhoneRecipient(raw) {
                                    recipient = clean
                                }
                            } label: {
                                Image(systemName: "doc.on.clipboard")
                            }
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.circle)
                        }
                    }

                    if allLines.count > 1, let cur = curLine {
                        Menu {
                            ForEach(allLines) { opt in
                                Button {
                                    chosenLine = opt.thread_line_key
                                } label: {
                                    Text(opt.menu_title)
                                    Text(opt.menu_subtitle)
                                    if opt.id == cur.id {
                                        Image(systemName: "checkmark")
                                    }
                                }
                            }
                        } label: {
                            HStack {
                                Label(senderText, systemImage: "simcard")
                                    .lineLimit(1)
                                Spacer(minLength: 4)
                                Image(systemName: "chevron.up.chevron.down")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                    } else {
                        Button {} label: {
                            Label(senderText, systemImage: "simcard")
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .allowsHitTesting(false)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
            }
            .scrollDismissesKeyboard(.interactively)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 0) {
                    Divider()
                    SmsComposerBar(text: $bodyText, canSend: canSend) {
                        guard let line = curLine, let target = validRecipient else { return }
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        let sentKey = store.sendSms(
                            to: target,
                            text: cleanBody,
                            lineIccid: line.thread_line_key
                        )
                        dismiss()
                        if let sentKey {
                            onSent(sentKey)
                        }
                    }
                }
                .background(.bar)
            }
            .navigationTitle(T.new_message)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        dismiss()
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .symbolRenderingMode(.hierarchical)
                            .font(.title2)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityLabel(T.close)
                }
            }
            .onAppear {
                recipientFocused = true
            }
        }
    }
}
