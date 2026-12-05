import Foundation
import VtaMobileCore

/// Task-execution **consent approver**: the device acts as a second approving
/// device for a privileged Trust Task (e.g. a delegated `did:webvh` update). The
/// VTA pushes a signed `task-consent/request/0.1` to this device over DIDComm;
/// the operator sees *what executing the task would do* (the VTA's dry-run
/// effects) and a match code, and — once the device owner has confirmed with
/// Face ID, Touch ID or the passcode (``ApprovalGate``) — the device returns a
/// holder-signed `task-consent/decision/0.1`. The decision's Data Integrity
/// proof is the approver's authority: the VTA takes the signer from it and, if
/// the signer is a member of the policy's approver set (and, for a delegated
/// task, an admin of the DID's context), mints the single-use grant the
/// requester consumes.
///
/// Mirrors the step-up approver ([`approveStepUp`] / [`denyStepUp`]); the same
/// holder key signs both, and the private material never leaves the device.
extension VtaMobileAgent {
    /// Outcome of submitting a task-consent decision.
    public struct TaskConsentOutcome {
        /// The salted digest the decision was bound to (echoed from the request).
        public let payloadDigest: String
        /// The executor's status for this decision — `granted` once the approval
        /// threshold is met, else `pending`.
        public let status: String
    }

    /// Parse **and verify** an inbound `task-consent/request/0.1` (the DIDComm
    /// `body`) into the fields the approval UI shows — effects,
    /// side-effect/exposure class, the requester, and the match code.
    ///
    /// The engine verifies the request's `eddsa-jcs-2022` Data Integrity proof
    /// and that the proven signer is in `trustedIssuers` (the enrolled-executor
    /// allowlist) *before* returning anything. Throws
    /// `FfiError.UntrustedIssuer` for an unverifiable request — the caller MUST
    /// log and drop it without prompting the operator (spec rule: an
    /// unverifiable request MUST NOT prompt).
    public static func inspectTaskConsent(
        request doc: String, trustedIssuers: [String]
    ) async throws -> TaskConsentRequest {
        try await parseTaskConsentRequest(json: doc, trustedIssuers: trustedIssuers)
    }

    /// **Approve** the task described by `request` (a `task-consent/request/0.1`
    /// document — the DIDComm `body`): post a holder-signed `decision: approve`
    /// echoing the request's `challenge` + `payloadDigest`, and return the
    /// executor's status.
    ///
    /// The approver's authority is the decision proof, so this device always
    /// signs as its own holder DID. The VTA accepts the submission only when
    /// that proof verifies as the decision's `issuer` and the issuer is the
    /// transport sender (authcrypt or TSP) — there is no bearer token.
    @discardableResult
    public static func approveTaskConsent(
        request doc: String,
        transport: VtaTransport,
        vtaDid: String,
        identity: HolderIdentity,
        trustedIssuers: [String]
    ) async throws -> TaskConsentOutcome {
        let request = try await parseTaskConsentRequest(json: doc, trustedIssuers: trustedIssuers)
        // A UV key change is answered only by ``approveUvKeyChange``, which
        // binds the signature to the key it showed. `challenge == payloadDigest`
        // is that request's shape (an ordinary request's challenge is a fresh
        // nonce), so it is refused here even without the effect.
        if isUvKeyChangeShaped(request) { throw TaskConsentRefusal.keyChangeNeedsDedicatedFlow }
        let draft = TaskConsentDecisionDraft(
            id: "urn:uuid:\(UUID().uuidString)",
            issuerDid: identity.didKey,  // the approver (us) — the proof carries our authority
            recipientDid: vtaDid,
            issuedAt: ISO8601DateFormatter().string(from: Date()),
            challenge: request.challenge,
            payloadDigest: request.payloadDigest)
        let decisionDoc = try buildTaskConsentDecisionDidSigned(draft: draft, signer: identity)

        let body = try await transport.submit(decisionDoc)
        let status = Self.taskConsentJSONString(in: body, path: ["payload", "status"]) ?? "granted"
        return TaskConsentOutcome(payloadDigest: request.payloadDigest, status: status)
    }

    /// **Decline** the task described by `request`: post a holder-signed
    /// `decision: deny` carrying `reason`. The VTA verifies the proof (so a
    /// refusal can't be forged), aborts the pending request, and nothing
    /// executes. This is how the operator says *no* from the device.
    @discardableResult
    public static func denyTaskConsent(
        request doc: String,
        reason: String,
        transport: VtaTransport,
        vtaDid: String,
        identity: HolderIdentity,
        trustedIssuers: [String]
    ) async throws -> TaskConsentOutcome {
        let request = try await parseTaskConsentRequest(json: doc, trustedIssuers: trustedIssuers)
        let draft = TaskConsentDecisionDraft(
            id: "urn:uuid:\(UUID().uuidString)",
            issuerDid: identity.didKey,
            recipientDid: vtaDid,
            issuedAt: ISO8601DateFormatter().string(from: Date()),
            challenge: request.challenge,
            payloadDigest: request.payloadDigest)
        let decisionDoc = try buildTaskConsentDecisionDenied(
            draft: draft, reason: reason, signer: identity)

        let body = try await transport.submit(decisionDoc)
        let status = Self.taskConsentJSONString(in: body, path: ["payload", "status"]) ?? "denied"
        return TaskConsentOutcome(payloadDigest: request.payloadDigest, status: status)
    }

    // MARK: UV key change (this phone as a browser's remoteApprover)

    /// Whether `request` is a UV key change — by its effect, or by its binding
    /// shape — and so must not be answered by the generic task-consent path.
    public static func isUvKeyChangeShaped(_ request: TaskConsentRequest) -> Bool {
        UvKeyChange.isKeyChange(effectKinds: request.effects.map(\.kind))
            || request.challenge == request.payloadDigest
    }

    /// Check a verified `task-consent/request` that asks this phone to approve
    /// replacing a browser's UV key (see ``UvKeyChange``). The engine has
    /// already verified the request's proof against `trustedIssuers` when
    /// `request` came from ``inspectTaskConsent(request:trustedIssuers:)``.
    public static func reviewUvKeyChange(
        _ request: TaskConsentRequest, approverDid: String
    ) -> Result<UvKeyChangeReview, UvKeyChangeRejection> {
        UvKeyChange.review(
            effects: request.effects.map {
                UvKeyChange.Effect(
                    kind: $0.kind, summary: $0.summary, path: $0.path, before: $0.before,
                    after: $0.after)
            },
            requester: request.requester,
            deviceName: request.subject,
            challenge: request.challenge,
            payloadDigest: request.payloadDigest,
            matchCode: request.matchCode,
            approverDid: approverDid)
    }

    /// The `task-consent/decision/0.2` that approves (or, with `denyReason`,
    /// refuses) the key change in `review`: issued by this phone's `did:key`,
    /// addressed to the VTA, `payloadDigest` and `challenge` both the digest
    /// the phone computed from the new key it showed. Signed `eddsa-jcs-2022`
    /// by the engine, as every decision this app sends.
    static func uvKeyChangeDecision(
        review: UvKeyChangeReview, vtaDid: String, identity: HolderIdentity,
        denyReason: String? = nil, now: Date = Date()
    ) throws -> String {
        let draft = TaskConsentDecisionDraft(
            id: "urn:uuid:\(UUID().uuidString)",
            issuerDid: identity.didKey,
            recipientDid: vtaDid,
            issuedAt: ISO8601DateFormatter().string(from: now),
            challenge: review.digest,
            payloadDigest: review.digest)
        if let denyReason {
            return try buildTaskConsentDecisionDenied(
                draft: draft, reason: denyReason, signer: identity)
        }
        return try buildTaskConsentDecisionDidSigned(draft: draft, signer: identity)
    }

    /// **Approve** a UV key change: re-parse and re-verify `doc`, re-check it
    /// (``reviewUvKeyChange(_:approverDid:)``), require that it still matches
    /// what the operator was shown, then sign and submit the decision. The
    /// caller gates this behind device-owner authentication (``ApprovalGate``).
    @discardableResult
    public static func approveUvKeyChange(
        request doc: String,
        shown: UvKeyChangeReview,
        transport: VtaTransport,
        vtaDid: String,
        identity: HolderIdentity,
        trustedIssuers: [String]
    ) async throws -> TaskConsentOutcome {
        try await answerUvKeyChange(
            request: doc, shown: shown, denyReason: nil, transport: transport, vtaDid: vtaDid,
            identity: identity, trustedIssuers: trustedIssuers)
    }

    /// **Decline** a UV key change with a signed refusal. Not gated.
    @discardableResult
    public static func denyUvKeyChange(
        request doc: String,
        shown: UvKeyChangeReview,
        reason: String,
        transport: VtaTransport,
        vtaDid: String,
        identity: HolderIdentity,
        trustedIssuers: [String]
    ) async throws -> TaskConsentOutcome {
        try await answerUvKeyChange(
            request: doc, shown: shown, denyReason: reason, transport: transport, vtaDid: vtaDid,
            identity: identity, trustedIssuers: trustedIssuers)
    }

    private static func answerUvKeyChange(
        request doc: String, shown: UvKeyChangeReview, denyReason: String?,
        transport: VtaTransport, vtaDid: String, identity: HolderIdentity,
        trustedIssuers: [String]
    ) async throws -> TaskConsentOutcome {
        let request = try await parseTaskConsentRequest(json: doc, trustedIssuers: trustedIssuers)
        let review = try reviewUvKeyChange(request, approverDid: identity.didKey).get()
        // Sign only what was on screen.
        guard review == shown else { throw UvKeyChangeRejection.digestMismatch }
        let decisionDoc = try uvKeyChangeDecision(
            review: review, vtaDid: vtaDid, identity: identity, denyReason: denyReason)
        let body = try await transport.submit(decisionDoc)
        let status =
            Self.taskConsentJSONString(in: body, path: ["payload", "status"])
            ?? (denyReason == nil ? "granted" : "denied")
        return TaskConsentOutcome(payloadDigest: review.digest, status: status)
    }

    /// Pull a nested string out of a JSON object body, or `nil`.
    private static func taskConsentJSONString(in body: String, path: [String]) -> String? {
        guard let data = body.data(using: .utf8),
            var node = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        for key in path.dropLast() {
            guard let next = node[key] as? [String: Any] else { return nil }
            node = next
        }
        return node[path.last ?? ""] as? String
    }
}
