import SwiftUI
import VtaMobileAgent

/// The confirmation step between reading a pairing (QR code or Settings) and
/// applying it. Nothing is saved and nothing connects until the operator taps
/// Pair. Presented for `AgentModel.pendingPairing`.
///
/// The pairing code is unsigned, so the one thing the operator is really
/// deciding is *which VTA* to trust. That identity — the VTA's domain in large
/// type, then its DID in full and its verified name — leads the sheet, ahead
/// of everything that came with it: the mediator from the VTA's DID document,
/// the push gateway host (already refused unless the VTA vouches for it) and
/// the tenant the code states. Replacing a different VTA gets a red banner and
/// device-owner authentication.
struct PairingConfirmSheet: View {
    let review: PairingReview
    @ObservedObject var model: AgentModel

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if review.replacesDifferentVta, let old = review.replacingVtaDID {
                        replaceBanner(old)
                    }

                    vtaIdentity

                    section("Mediator") {
                        DidLabel(did: review.mediatorDID, caption: "from the VTA's DID document")
                    }

                    section("Push gateway") {
                        if let url = review.gatewayURL {
                            field("Host", url.host ?? url.absoluteString)
                            Text(
                                review.gatewayAdvertised
                                    ? "advertised in the VTA's DID document"
                                    : "on the VTA's domain"
                            )
                            .font(.caption2).foregroundStyle(.secondary)
                        } else {
                            Text("None").font(.footnote).foregroundStyle(.secondary)
                        }
                    }

                    if let tenant = review.tenant {
                        section("Tenant") {
                            Text(String(tenant.prefix(64)))
                                .font(.footnote)
                                .lineLimit(2)
                            Text("as stated by the pairing code")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }

                    Text(
                        "Pairing codes are not signed. Only pair if the VTA domain and DID above "
                            + "are the ones your operator gave you — check them against your "
                            + "operator console. Once paired, this phone approves requests "
                            + "signed by this VTA."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)

                    VStack(spacing: 12) {
                        Button(role: review.replacesDifferentVta ? .destructive : nil) {
                            Task { await model.confirmPairing(review) }
                        } label: {
                            Label(
                                review.replacesDifferentVta ? "Replace and pair" : "Pair",
                                systemImage: "checkmark.shield.fill"
                            )
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)

                        Button {
                            model.cancelPairing()
                        } label: {
                            Text("Cancel").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                    }
                    .disabled(model.busy)
                }
                .padding()
            }
            .navigationTitle(review.replacesDifferentVta ? "Replace VTA?" : "Pair with this VTA?")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    /// The identity being trusted, made hard to miss: the domain an attacker
    /// would have to imitate in large type, then the full DID (copyable, so it
    /// can be compared character for character) and its name as resolved.
    private var vtaIdentity: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("You are about to trust this VTA", systemImage: "checkmark.shield")
                .font(.subheadline.weight(.semibold))
            VStack(alignment: .leading, spacing: 2) {
                Text("Domain").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                if let domain = review.vtaDomain {
                    Text(domain)
                        .font(.title2.weight(.bold).monospaced())
                        .lineLimit(2)
                        .minimumScaleFactor(0.6)
                        .textSelection(.enabled)
                } else {
                    Text("None — this DID names no web domain")
                        .font(.headline)
                        .foregroundStyle(.orange)
                }
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("DID").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
                MonoCopyRow(value: review.vtaDID, lineLimit: 6)
            }
            DidLabel(did: review.vtaDID, caption: "the VTA this phone will approve for")
            if review.vtaDID.hasPrefix("did:web:") {
                warning(
                    "A did:web identity is only as trustworthy as its domain's DNS and TLS.")
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color.accentColor.opacity(0.10)))
        .overlay(
            RoundedRectangle(cornerRadius: 12).strokeBorder(Color.accentColor, lineWidth: 1.5))
    }

    private func replaceBanner(_ old: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Replaces the VTA this phone is paired with", systemImage: "exclamationmark.octagon.fill")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.red)
            DidLabel(did: old, caption: "currently paired")
            Text(
                "This phone will stop approving for it. Pending requests are discarded, "
                    + "push wake is turned off, and you'll confirm with your device passcode "
                    + "or biometrics."
            )
            .font(.caption)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color.red.opacity(0.12)))
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.red, lineWidth: 1.5))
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

    private func field(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.footnote.monospaced()).textSelection(.enabled)
        }
    }

    private func warning(_ text: String) -> some View {
        Label(text, systemImage: "exclamationmark.triangle.fill")
            .font(.caption)
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
    }
}
