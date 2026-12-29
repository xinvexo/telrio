import SwiftUI
import UIKit

/// Unified close (`✕`) toolbar button: avoids wrapping `xmark.circle.fill` inside iOS 26's
/// system Liquid Glass toolbar circle (which previously created a double-circle bullseye).
struct ToolbarCloseButton: View {
    var disabled: Bool = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            if #available(iOS 26, *) {
                Image(systemName: "xmark")
                    .font(.body.weight(.semibold))
            } else {
                Image(systemName: "xmark.circle.fill")
                    .symbolRenderingMode(.hierarchical)
                    .font(.title2)
                    .foregroundStyle(.secondary)
            }
        }
        .disabled(disabled)
        .accessibilityLabel(T.close)
    }
}

/// Floating pill SMS composer shared by `ConversationDetailView` and `NewSmsSheetView`
/// (no rectangular `.background(.bar)` backing slab or full-width `Divider()`).
struct SmsComposerBar: View {
    @Binding var text: String
    let canSend: Bool
    let onSend: () -> Void

    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        let pillShape = RoundedRectangle(cornerRadius: 21, style: .continuous)
        let row = HStack(alignment: .bottom, spacing: 6) {
            TextField(T.compose_hint, text: $text, axis: .vertical)
                .lineLimit(1...5)
                .padding(.leading, 16)
                .padding(.vertical, 10)

            Button(action: onSend) {
                Image(systemName: "arrow.up")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(canSend ? Color.white : Color(.tertiaryLabel))
                    .frame(width: 31, height: 31)
                    .background(
                        canSend ? Color.accentColor : Color(.tertiarySystemFill),
                        in: Circle()
                    )
            }
            .buttonStyle(.plain)
            .disabled(!canSend)
            .padding(.trailing, 5.5)
            .padding(.bottom, 5.5)
            .accessibilityLabel(T.send)
        }

        Group {
            if #available(iOS 26, *), !reduceTransparency {
                row.glassEffect(.regular.interactive(), in: .rect(cornerRadius: 21))
            } else {
                row
                    .background(.regularMaterial, in: pillShape)
                    .overlay(
                        pillShape.strokeBorder(Color(.separator).opacity(0.38), lineWidth: 0.5)
                    )
                    .shadow(color: .black.opacity(0.08), radius: 10, y: 3)
            }
        }
        .padding(.horizontal, 12)
        .padding(.top, 4)
        .padding(.bottom, 8)
    }
}

/// Floating primary capsule CTA shared across `AddEsimSheet` steps (no backing slab or divider).
struct FloatingPrimaryButton: View {
    let title: String
    var busy: Bool = false
    let enabled: Bool
    let action: () -> Void

    var body: some View {
        let label = HStack(spacing: 8) {
            if busy {
                ProgressView()
                    .controlSize(.small)
                    .tint(.white)
            }
            Text(title)
                .font(.body.weight(.semibold))
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 5)

        Group {
            if #available(iOS 26, *) {
                Button(action: action) { label }
                    .buttonStyle(.glassProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                    .disabled(!enabled)
            } else {
                Button(action: action) { label }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                    .disabled(!enabled)
                    .shadow(color: .black.opacity(0.10), radius: 8, y: 3)
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 4)
        .padding(.bottom, 10)
    }
}

/// Unified floating batch-selection delete capsule shared across Messages, Chat Detail, and Recents.
struct FloatingSelectionBar: View {
    var countText: String? = nil
    let deleteTitle: String
    let enabled: Bool
    let onDelete: () -> Void

    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        let row = HStack(spacing: 12) {
            if let countText {
                Text(countText)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                    .padding(.leading, 10)
                Spacer(minLength: 8)
            }

            Button(role: .destructive, action: onDelete) {
                Label(deleteTitle, systemImage: "trash")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: countText == nil ? .infinity : nil)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(.red)
            .disabled(!enabled)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 7)

        Group {
            if #available(iOS 26, *), !reduceTransparency {
                row.glassEffect(.regular, in: .capsule)
            } else {
                row
                    .background(.regularMaterial, in: Capsule())
                    .overlay(Capsule().strokeBorder(Color(.separator).opacity(0.35), lineWidth: 0.5))
                    .shadow(color: .black.opacity(0.08), radius: 10, y: 3)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 4)
        .padding(.bottom, 8)
    }
}

struct FloatingToastGlass: ViewModifier {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        Group {
            if #available(iOS 26, *), !reduceTransparency {
                content.glassEffect(.regular, in: .rect(cornerRadius: 18))
            } else {
                content.background(.regularMaterial, in: shape)
            }
        }
        .shadow(color: .black.opacity(0.14), radius: 10, y: 4)
    }
}

/// Top toast banner shared across root tabs and full-screen covers (tap to dismiss, no extra `UIWindow`).
struct ToastBannerOverlay: View {
    var enabled: Bool = true
    @ObservedObject private var store = TelrioStore.shared

    var body: some View {
        if enabled, let toast = store.toastMessage {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: "info.circle.fill")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(toast)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.primary)
                    .multilineTextAlignment(.leading)
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .modifier(FloatingToastGlass())
            .padding(.horizontal, 20)
            .padding(.top, 8)
            .transition(.move(edge: .top).combined(with: .opacity))
            .onTapGesture {
                withAnimation(.snappy(duration: 0.2)) {
                    store.toastMessage = nil
                }
            }
            .task(id: toast) {
                try? await Task.sleep(for: .seconds(3.2))
                guard !Task.isCancelled, store.toastMessage == toast else { return }
                withAnimation(.snappy(duration: 0.22)) {
                    store.toastMessage = nil
                }
            }
        }
    }
}

struct FloatingCapsuleGlass: ViewModifier {
    let tint: Color?
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func body(content: Content) -> some View {
        Group {
            if #available(iOS 26, *), !reduceTransparency {
                if let tint {
                    content
                        .background(tint.opacity(0.75), in: Capsule())
                        .glassEffect(.regular.tint(tint).interactive(), in: .capsule)
                } else {
                    content.glassEffect(.regular, in: .capsule)
                }
            } else if let tint {
                content.background(tint.opacity(0.94), in: Capsule())
            } else {
                content.background(.regularMaterial, in: Capsule())
            }
        }
        .shadow(color: .black.opacity(0.12), radius: 8, y: 3)
    }
}
