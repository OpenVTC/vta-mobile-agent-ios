import CryptoKit
import Foundation

/// **Replacing a browser's approval key** — the phone's side of a UV key
/// change when this phone is that browser's `remoteApprover`.
///
/// The VTA refuses to replace a device's UV key without proof from the current
/// one (`docs/02-vta/wallet-sign-in-uv-keys.md`, "Replacing a UV key"). When
/// the current key is a `remoteApprover`, the proof is a
/// `task-consent/decision/0.2` signed by this phone's `did:key`, addressed to
/// the VTA, approving, with
///
/// ```text
/// payloadDigest == challenge == multibase(sha2-256 multihash(
///     utf8("org.openvtc.uv-key-change/v1|") ‖ JCS(new enrolment)))
/// ```
///
/// where the new enrolment is the `org.openvtc.uv-key` value exactly as the
/// browser sent it (`vta_service::operations::device::uv_key_change_digest`).
/// The domain prefix keeps a decision made for a grant from ever authorising a
/// key change, and the reverse.
///
/// ## How the ask reaches the phone
///
/// The same way a remote sign-in approval does: a VTA-signed
/// `task-consent/request` pushed over the mediator, verified by the engine
/// against the paired VTA before anything is shown. A key-change request is
/// recognised by its effect: exactly one effect, of kind ``effectKind``, with
/// `path` ``enrolmentPath``, `before` the current enrolment (this phone as
/// `remoteApprover`) and `after` the new enrolment exactly as sent. Its
/// `payloadDigest` and `challenge` must both be the digest above — the phone
/// recomputes it from `after` and refuses the request otherwise, so what it
/// signs is bound to the key it showed, not to a digest it was handed.
///
/// A key change is never auto-approved and always needs the device owner
/// (Face ID, Touch ID or the passcode), whatever "Auto-approve sign-ins" says:
/// approving hands this browser's second factor to someone else.
public enum UvKeyChange {
    /// `vta_sdk::protocols::device_management::UV_KEY_CHANGE_DOMAIN`.
    public static let domain = "org.openvtc.uv-key-change/v1|"
    /// The effect kind a key-change request carries.
    public static let effectKind = "uvKeyChange"
    /// The heartbeat `ext` member the enrolment travels under
    /// (`EXT_UV_KEY`), named as the effect's `path`.
    public static let enrolmentPath = "org.openvtc.uv-key"

    /// SHA-256 over ``domain`` followed by the JCS form of `newEnrolment` (a
    /// JSON text).
    public static func digestBytes(newEnrolment json: String) throws -> [UInt8] {
        let canonical = try JCS.canonicalize(json: json)
        var hasher = SHA256()
        hasher.update(data: Data(domain.utf8))
        hasher.update(data: Data(canonical.utf8))
        return Array(hasher.finalize())
    }

    /// ``digestBytes(newEnrolment:)`` as the `DigestMultibase` a decision's
    /// `payloadDigest` and `challenge` carry: base58btc (`z`) of the sha2-256
    /// multihash (`0x12 0x20` ‖ digest).
    public static func digest(newEnrolment json: String) throws -> String {
        "z" + Base58.encode([0x12, 0x20] + (try digestBytes(newEnrolment: json)))
    }

    /// Whether a request with these effect kinds is a key change. Any effect
    /// of that kind makes it one — so it can never fall through to the generic
    /// task-consent approval.
    public static func isKeyChange(effectKinds: [String]) -> Bool {
        effectKinds.contains(effectKind)
    }

    /// A key change is always queued for the operator. Spelled out (and
    /// tested) so that no future auto-approve setting can reach it.
    public static func decide(appActive: Bool, autoApproveSignIns: Bool) -> StepUpDecision {
        .queueForReview
    }

    /// The members of one `task-consent/request` effect, as the engine
    /// surfaces them (`before` / `after` are raw JSON texts).
    public struct Effect: Equatable {
        public let kind: String
        public let summary: String
        public let path: String?
        public let before: String?
        public let after: String?

        public init(kind: String, summary: String, path: String?, before: String?, after: String?)
        {
            self.kind = kind
            self.summary = summary
            self.path = path
            self.before = before
            self.after = after
        }
    }

    /// Check a verified key-change request and build what the confirmation
    /// sheet shows and the decision signs. Pure.
    ///
    /// - Parameters:
    ///   - effects: the request's effects.
    ///   - requester: the device whose key would change (the request's
    ///     `requester`).
    ///   - deviceName: the device's name as the request states it (its
    ///     `subject`); display only.
    ///   - challenge, payloadDigest: the request's binding members.
    ///   - matchCode: the request's match code, as the browser shows it.
    ///   - approverDid: this phone's `did:key`.
    public static func review(
        effects: [Effect], requester: String, deviceName: String?, challenge: String,
        payloadDigest: String, matchCode: String, approverDid: String
    ) -> Result<UvKeyChangeReview, UvKeyChangeRejection> {
        guard effects.count == 1, let effect = effects.first, effect.kind == effectKind else {
            return .failure(.notASingleKeyChange)
        }
        guard effect.path == nil || effect.path == enrolmentPath else {
            return .failure(.notASingleKeyChange)
        }
        guard let afterJSON = effect.after, let after = object(afterJSON),
            let newKey = NewUvKey(after)
        else { return .failure(.malformedNewKey) }
        guard let beforeJSON = effect.before, let before = object(beforeJSON),
            before["kind"] as? String == "remoteApprover",
            let current = before["approver"] as? String
        else { return .failure(.notRemoteApprover) }
        guard current == approverDid else { return .failure(.notThisApprover(current)) }
        guard !requester.isEmpty, requester != approverDid else {
            return .failure(.malformedNewKey)
        }

        let digest: String
        do {
            digest = try Self.digest(newEnrolment: afterJSON)
        } catch {
            return .failure(.malformedNewKey)
        }
        // The request must bind exactly the digest of the key it shows.
        guard payloadDigest == digest, challenge == digest else {
            return .failure(.digestMismatch)
        }
        return .success(
            UvKeyChangeReview(
                deviceDid: requester,
                deviceName: deviceName.flatMap(sanitizedName),
                newKey: newKey,
                digest: digest,
                matchCode: matchCode,
                vtaSummary: effect.summary))
    }

    private static func object(_ json: String) -> [String: Any]? {
        guard let data = json.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }

    /// A device name fit to show: control and bidirectional-override
    /// characters removed (they can make one name render as another), trimmed,
    /// at most 64 characters; `nil` if nothing is left.
    static func sanitizedName(_ raw: String) -> String? {
        let scalars = raw.unicodeScalars.filter { s in
            !(s.properties.generalCategory == .control
                || s.properties.generalCategory == .format
                || (0x202A...0x202E).contains(s.value)
                || (0x2066...0x2069).contains(s.value))
        }
        let cleaned = String(String.UnicodeScalarView(scalars))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }
        return String(cleaned.prefix(64))
    }
}

/// The new UV key a change would enrol, as far as the phone can describe it.
/// Built from the enrolment itself, not from text the VTA wrote.
public enum NewUvKey: Equatable {
    case hardwareKey(did: String)
    case prfSealedKey(did: String)
    case webauthn(rpId: String, origin: String, credentialId: String)
    case vtaPin
    case remoteApprover(approver: String)

    init?(_ o: [String: Any]) {
        func str(_ k: String) -> String? {
            guard let v = o[k] as? String, !v.isEmpty else { return nil }
            return v
        }
        switch o["kind"] as? String {
        case "hardwareKey":
            guard let did = str("did") else { return nil }
            self = .hardwareKey(did: did)
        case "prfSealedKey":
            guard let did = str("did") else { return nil }
            self = .prfSealedKey(did: did)
        case "webauthn":
            guard let rp = str("rpId"), let origin = str("origin"), let cred = str("credentialId")
            else { return nil }
            self = .webauthn(rpId: rp, origin: origin, credentialId: cred)
        case "vtaPin":
            self = .vtaPin
        case "remoteApprover":
            guard let approver = str("approver") else { return nil }
            self = .remoteApprover(approver: approver)
        default:
            return nil
        }
    }

    /// One line for the sheet.
    public var label: String {
        switch self {
        case .hardwareKey: return "A hardware key on another device"
        case .prfSealedKey: return "A key sealed by a passkey in the browser"
        case .webauthn(let rp, _, _): return "A passkey for \(rp)"
        case .vtaPin: return "A PIN the VTA checks"
        case .remoteApprover: return "Approval on another phone"
        }
    }

    /// The identifier to show under the label, when there is one.
    public var identifier: String? {
        switch self {
        case .hardwareKey(let did), .prfSealedKey(let did): return did
        case .webauthn(_, let origin, _): return origin
        case .vtaPin: return nil
        case .remoteApprover(let approver): return approver
        }
    }
}

/// A verified key-change ask, ready for the confirmation sheet.
public struct UvKeyChangeReview: Equatable {
    /// The device (browser) whose approval key would be replaced.
    public let deviceDid: String
    /// Its name as the request states it, sanitised. Display only.
    public let deviceName: String?
    /// What would replace this phone as its approver.
    public let newKey: NewUvKey
    /// The digest the decision signs (`payloadDigest` and `challenge`).
    public let digest: String
    /// The match code to compare with the browser.
    public let matchCode: String
    /// The VTA's own sentence about the change.
    public let vtaSummary: String

    /// What the device is called on the sheet.
    public var deviceLabel: String { deviceName ?? shortenDid(deviceDid) }
    /// The reason the system authentication prompt shows.
    public var authReason: String { "Replace the approval key for \(deviceLabel)" }
}

/// Why a key-change request was not shown.
public enum UvKeyChangeRejection: Error, Equatable {
    /// More or other effects than one `uvKeyChange`.
    case notASingleKeyChange
    /// `after` is not a UV key enrolment this app can describe and hash.
    case malformedNewKey
    /// `before` does not show the device's current key as a `remoteApprover`.
    case notRemoteApprover
    /// The current approver is another phone.
    case notThisApprover(String)
    /// The request's `payloadDigest` / `challenge` is not the digest of the
    /// key it shows.
    case digestMismatch
}

extension UvKeyChangeRejection: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notASingleKeyChange:
            return "A key-change request must describe exactly one key change."
        case .malformedNewKey:
            return "The key-change request does not carry a valid new approval key."
        case .notRemoteApprover:
            return "The key-change request is not for a device this phone approves for."
        case .notThisApprover:
            return "The key-change request is for a device another phone approves for."
        case .digestMismatch:
            return "The key-change request is not bound to the key it shows."
        }
    }
}

/// Why the generic task-consent path refused to sign.
public enum TaskConsentRefusal: Error, Equatable, LocalizedError {
    /// The request is (or is shaped like) a UV key change, which only the
    /// dedicated key-change flow may answer.
    case keyChangeNeedsDedicatedFlow

    public var errorDescription: String? {
        "This request replaces an approval key and can only be answered from the key-change screen."
    }
}
