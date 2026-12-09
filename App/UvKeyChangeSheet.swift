import SwiftUI
import VtaMobileAgent

/// The confirmation for **replacing a browser's approval key** when this phone
/// is that browser's remote approver. Distinct from the task-consent sheet on
/// purpose: approving moves the browser's second factor away from this phone,
/// so the sheet says exactly that, names the device by its DID and the key
/// that would take over (read from the enrolment itself, not from VTA prose),
/// shows a name the browser gave itself only labelled as such, shows the
/// match code, and only signs after Face ID, Touch ID or the passcode. Never
/// auto-approved. Presented for the front of `AgentModel.pendingKeyChanges`.
struct UvKeyChangeSheet: View {
    let pending: PendingKeyChange
    @ObservedObject var model: AgentModel
    var remaining: Int = 1

    @State private var showDenyReasons = false

    private let denyReasons = [
        "I didn't ask for this",
        "The codes don't match",
        "I don't recognise the new key",
        "Not right now",
    ]

    private var review: UvKeyChangeReview { pending.review }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if remaining > 1 {
                        Text("\(remaining) pending — reviewing 1 of \(remaining)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Label("Replace the approval key", systemImage: "key.horizontal.fill")
                            .font(.title3.weight(.bold))
                            .foregroundStyle(.orange)
                        Text("for \(review.deviceLabel)")
                            .font(.title2.weight(.semibold))
                            .lineLimit(2)
                        Text(
                            "This phone currently approves this device's sign-ins. If you approve, "
                                + "it no longer will: the key below will approve them instead."
                        )
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    section("Device") {
                        DidLabel(did: review.deviceDid, caption: "the device whose key changes")
                    }

                    if let name = review.selfReportedName {
                        // A browser names itself; the VTA never checked it.
                        section(UvKeyChangeReview.selfReportedNameLabel) {
                            Text("\u{201C}\(name)\u{201D}").font(.callout)
                        }
                    }

                    if let summary = review.displayedVtaSummary {
                        section("Your VTA says") {
                            Text(summary)
                                .font(.callout)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    if review.digestVersion == .legacyV1 {
                        Label(
                            "Your VTA is out of date: this approval is not tied to this one "
                                + "device. Update your VTA.",
                            systemImage: "exclamationmark.shield"
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    section("New approval key") {
                        Text(review.newKey.label).font(.callout.weight(.semibold))
                        if let identifier = review.newKey.identifier {
                            MonoCopyRow(value: identifier, lineLimit: 4)
                        }
                    }

                    matchCode

                    section("Delivered by") {
                        DidLabel(did: pending.issuer, caption: "your VTA · proof verified")
                    }

                    Label(
                        "Only approve if you are changing this device's approval method yourself "
                            + "right now and the code matches the one it shows. Anyone holding the "
                            + "new key can approve sign-ins as you on that device.",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)

                    buttons
                }
                .padding()
            }
            .navigationTitle("Replace approval key?")
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled()  // an explicit Approve or Deny only
            .confirmationDialog(
                "Decline this key change?", isPresented: $showDenyReasons,
                titleVisibility: .visible
            ) {
                ForEach(denyReasons, id: \.self) { reason in
                    Button(reason, role: .destructive) {
                        Task { await model.resolveKeyChange(pending, approve: false, reason: reason) }
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }

    @ViewBuilder private var matchCode: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Match code")
                .font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            Text(review.matchCode)
                .font(.system(.largeTitle, design: .monospaced))
                .tracking(6)
                .frame(maxWidth: .infinity)
                .textSelection(.enabled)
        }
        .padding()
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
    }

    @ViewBuilder private var buttons: some View {
        VStack(spacing: 12) {
            Button(role: .destructive) {
                Task { await model.resolveKeyChange(pending, approve: true) }
            } label: {
                Label("Replace approval key", systemImage: "faceid")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)

            Button {
                showDenyReasons = true
            } label: {
                Label("Deny", systemImage: "xmark.circle.fill")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
        }
        .disabled(model.busy)
    }

    private func section<Content: View>(
        _ title: String, @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
