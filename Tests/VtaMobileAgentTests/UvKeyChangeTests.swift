import CryptoKit
import XCTest

@testable import VtaMobileAgent

/// The phone's side of replacing a browser's `remoteApprover` UV key: the
/// digest must be byte-for-byte the VTA's
/// (`vta_service::operations::device::uv_key_change_digest`, v2 since
/// SEC-4254), the request must bind it, and nothing but the dedicated,
/// owner-gated flow may sign it.
final class UvKeyChangeTests: XCTestCase {
    // MARK: Known-answer vectors from the Rust implementation

    /// Each vector was produced by a scratch Rust program that is a copy of
    /// the **v1** `uv_key_change_digest_bytes` + `sha256_digest_multibase`
    /// built against the exact crate versions in the VTI `Cargo.lock`
    /// (`serde_json_canonicalizer` 0.4.1, `serde_json` 1.0.149, `multibase`
    /// 0.9.2, `sha2` 0.10): input JSON → JCS text → `DigestMultibase`. The JCS
    /// column is unchanged in v2; the digest column is the v1 (legacy) one.
    private struct Vector {
        let input: String
        let jcs: String
        let digest: String
    }

    private let vectors: [Vector] = [
        Vector(
            input: #"{"kind":"hardwareKey","did":"did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169","hardwareBacked":true,"biometricGated":true}"#,
            jcs: #"{"biometricGated":true,"did":"did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169","hardwareBacked":true,"kind":"hardwareKey"}"#,
            digest: "zQmd5P3xi6yocz1L3wdbukUw97KJigmVU8JkzbeMSqPadnk"),
        Vector(
            input: #"{"kind":"remoteApprover","approver":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","hardwareBacked":false,"biometricGated":false}"#,
            jcs: #"{"approver":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","biometricGated":false,"hardwareBacked":false,"kind":"remoteApprover"}"#,
            digest: "zQmWnLSLHTjRoFMjTjteuH5Fh4rCPVr8d1GBhu33dQjntW7"),
        // Nested attestation: escapes, non-ASCII, a non-BMP character, nulls,
        // negative integers, and member names sorted by UTF-16 code unit.
        Vector(
            input: #"{"kind":"webauthn","credentialId":"AbC-_dEf","publicKeyMultibase":"zDnaeUm3QkcyZWZTPttxB711jgqRDhkwvhF485SFw1bDZ9AQw","rpId":"abcdefghijklmnop","origin":"chrome-extension://abcdefghijklmnop","hardwareBacked":false,"biometricGated":true,"attestation":{"fmt":"none","nested":{"z":[1,2,{"b":null,"a":false}],"é":"ü\u0001\n\t\"\\/€😀","€":-42,"\r":0}}}"#,
            jcs: #"{"attestation":{"fmt":"none","nested":{"\r":0,"z":[1,2,{"a":false,"b":null}],"é":"ü\u0001\n\t\"\\/€😀","€":-42}},"biometricGated":true,"credentialId":"AbC-_dEf","hardwareBacked":false,"kind":"webauthn","origin":"chrome-extension://abcdefghijklmnop","publicKeyMultibase":"zDnaeUm3QkcyZWZTPttxB711jgqRDhkwvhF485SFw1bDZ9AQw","rpId":"abcdefghijklmnop"}"#,
            digest: "zQmX7QL1cgDRBGxZvERg4spphb6WiFV2FughqdohQFtHnWg"),
        Vector(
            input: #"{"kind":"vtaPin","salt":"c2FsdHNhbHRzYWx0c2FsdA","iterations":600000,"verifier":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","hardwareBacked":false,"biometricGated":false}"#,
            jcs: #"{"biometricGated":false,"hardwareBacked":false,"iterations":600000,"kind":"vtaPin","salt":"c2FsdHNhbHRzYWx0c2FsdA","verifier":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
            digest: "zQmTQR16hAgffzkYAmckhvyeGCjE1WJ2PkfEQMwEGozFhqg"),
        // UTF-16 order differs from code-point order here (U+1F600 sorts
        // before U+FB01), DEL stays literal, an exponent integer is plain, and
        // ±(2^53 − 1) survive.
        Vector(
            input: #"{"kind":"prfSealedKey","did":"did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH","hardwareBacked":false,"biometricGated":true,"attestation":{"ﬁ":1,"😀":2,"a\u007f":[],"":{},"n":9007199254740991,"m":-9007199254740991,"e":1e2}}"#,
            jcs: "{\"attestation\":{\"\":{},\"a\u{7f}\":[],\"e\":100,\"m\":-9007199254740991,\"n\":9007199254740991,\"😀\":2,\"ﬁ\":1},\"biometricGated\":true,\"did\":\"did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH\",\"hardwareBacked\":false,\"kind\":\"prfSealedKey\"}",
            digest: "zQmYZHU496dLvyCRcvLxiYXdVJVGbzdscwjctWnhgbWjgrF"),
    ]

    /// v2 vectors, printed by a scratch binary that calls the VTI #3174
    /// branch's own `vta_sdk::protocols::device_management::
    /// uv_key_change_digest_input` and `backup_management::chunked::
    /// sha256_digest_multibase` over `serde_json_canonicalizer::to_string`
    /// (0.4.1, `sha2` 0.11.3, `multibase` 0.9.3) — the composition of
    /// `vta_service::operations::device::uv_key_change_digest` at 56d780b5b.
    private struct V2Vector {
        let deviceDid: String
        /// Index into ``vectors`` for the enrolment, or `nil` for `{}`.
        let enrolment: Int?
        let digest: String
    }

    private let browserDid = "did:key:z6MkBrowserTransportKey000000000000000000000000"

    private var v2Vectors: [V2Vector] {
        [
            // The SDK unit test's own input.
            V2Vector(
                deviceDid: "did:key:zDev", enrolment: nil,
                digest: "zQmPQ8WtwEf3SZRHMz2cWAJT7KDXXzqVtD1hb9ZY4q6mc3S"),
            V2Vector(
                deviceDid: browserDid, enrolment: 0,
                digest: "zQmacKv9xy4XKbNgH24kCZfjciP44q1rS75HKyrtFNpnCEN"),
            // Same enrolment, another device: another digest (SEC-4254).
            V2Vector(
                deviceDid: "did:key:z6MkOtherBrowser", enrolment: 0,
                digest: "zQmNgywERci1PmqG5eGidd6qSYHaxv5hKg4XYS6P9qawgpX"),
            V2Vector(
                deviceDid: browserDid, enrolment: 1,
                digest: "zQmTuFi2djyfeJDc7f1v2dBy7ikdv6GsNEJf7fgtGHAtadi"),
            // Non-ASCII in the DID is hashed as its UTF-8 bytes.
            V2Vector(
                deviceDid: "did:webvh:QmScid:example.com:browsers:é", enrolment: 2,
                digest: "zQmU6bzv9YbUcVVcdyFc1P4UXESXaq7ns8HFs2mUQPKSC6a"),
            V2Vector(
                deviceDid: browserDid, enrolment: 3,
                digest: "zQmWXWCMax5MLuBR8X3yVXugQqtX2VAsLHLu85nPv6j1MdG"),
        ]
    }

    func testCanonicalizationMatchesTheRustImplementation() throws {
        for v in vectors {
            XCTAssertEqual(try JCS.canonicalize(json: v.input), v.jcs, v.input)
        }
    }

    func testV2DigestMatchesTheRustImplementation() throws {
        for v in v2Vectors {
            let json = v.enrolment.map { vectors[$0].input } ?? "{}"
            XCTAssertEqual(
                try UvKeyChange.digest(deviceDid: v.deviceDid, newEnrolment: json), v.digest,
                "\(v.deviceDid) \(json)")
        }
    }

    func testLegacyV1DigestMatchesTheRustImplementation() throws {
        for v in vectors {
            XCTAssertEqual(try UvKeyChange.legacyV1Digest(newEnrolment: v.input), v.digest, v.input)
        }
    }

    func testDomainsAreTheSdkConstants() {
        XCTAssertEqual(UvKeyChange.domain, "org.openvtc.uv-key-change/v2|")
        XCTAssertEqual(UvKeyChange.legacyDomainV1, "org.openvtc.uv-key-change/v1|")
    }

    /// `vta_sdk`'s `the_pin_messages_are_the_contracts` assertion, byte for
    /// byte.
    func testDigestInputIsTheSdkLayout() throws {
        XCTAssertEqual(
            try UvKeyChange.digestInput(deviceDid: "did:key:zDev", newEnrolmentJCS: "{}"),
            Array("org.openvtc.uv-key-change/v2|did:key:zDev|{}".utf8))
        for bad in ["", "did:key:z|x"] {
            XCTAssertThrowsError(
                try UvKeyChange.digestInput(deviceDid: bad, newEnrolmentJCS: "{}"), bad)
        }
    }

    /// Member order and whitespace in what the VTA relays don't change the
    /// digest — only the value does.
    func testDigestIsIndependentOfMemberOrderAndWhitespace() throws {
        let reordered = """
            { "biometricGated" : true, "hardwareBacked": true,
              "did": "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169", "kind": "hardwareKey" }
            """
        XCTAssertEqual(
            try UvKeyChange.digest(deviceDid: browserDid, newEnrolment: reordered),
            v2Vectors[1].digest)
    }

    /// Numbers the canonicalizer can't reproduce exactly are refused, never
    /// guessed.
    func testUnsupportedNumbersAreRefused() {
        for json in [
            #"{"a":1.5}"#, #"{"a":9007199254740993}"#, #"{"a":-9007199254740993}"#,
            #"{"a":1e300}"#, #"{"a":18446744073709551615}"#,
        ] {
            XCTAssertThrowsError(try JCS.canonicalize(json: json), json)
        }
        XCTAssertThrowsError(try JCS.canonicalize(json: "not json"))
        XCTAssertEqual(try JCS.canonicalize(json: #"{"a":1.0,"b":-0,"c":true,"d":1}"#),
            #"{"a":1,"b":0,"c":true,"d":1}"#)
    }

    // MARK: Request checks

    private let phone = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    private var browser: String { browserDid }
    /// v2 digest of ``newKey`` for ``browser``.
    private var bound: String { v2Vectors[1].digest }
    private var newKey: String { vectors[0].input }
    private var before: String {
        #"{"kind":"remoteApprover","approver":"\#(phone)","hardwareBacked":false,"biometricGated":false}"#
    }

    private func effect(
        kind: String = UvKeyChange.effectKind, path: String? = UvKeyChange.enrolmentPath,
        before: String? = nil, after: String? = nil
    ) -> UvKeyChange.Effect {
        UvKeyChange.Effect(
            kind: kind, summary: Self.v2Summary, path: path,
            before: before ?? self.before, after: after ?? newKey)
    }

    /// The sentence a v2 VTA writes (`uv_key_change_summary`).
    static let v2Summary =
        "Replace how a browser approves sign-ins: this phone will no longer approve for it, "
        + "and a hardware key on another device will. Name the browser gave itself, not "
        + "checked by your VTA: \"Work laptop\""

    /// A request as a v2 VTA sends it: `subject` is the device DID unless
    /// given (`.some(nil)` for none).
    private func review(
        effects: [UvKeyChange.Effect]? = nil, challenge: String? = nil, digest: String? = nil,
        approver: String? = nil, requester: String? = nil, subject: String?? = nil
    ) -> Result<UvKeyChangeReview, UvKeyChangeRejection> {
        let requester = requester ?? browser
        return UvKeyChange.review(
            effects: effects ?? [effect()], requester: requester,
            subject: subject ?? requester,
            challenge: challenge ?? bound, payloadDigest: digest ?? bound,
            matchCode: "d5P3xi", approverDid: approver ?? phone)
    }

    func testWellFormedV2RequestIsReviewed() throws {
        let r = try review().get()
        XCTAssertEqual(r.deviceDid, browser)
        XCTAssertEqual(r.digestVersion, .v2)
        XCTAssertNil(r.selfReportedName)
        // Named by its DID everywhere, never by the name it gave itself.
        XCTAssertEqual(r.deviceLabel, shortenDid(browser))
        XCTAssertFalse(r.deviceLabel.contains("Work laptop"))
        XCTAssertEqual(r.authReason, "Replace the approval key for \(shortenDid(browser))")
        XCTAssertEqual(
            r.newKey,
            .hardwareKey(did: "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"))
        XCTAssertEqual(r.digest, bound)
        XCTAssertEqual(r.matchCode, "d5P3xi")
        XCTAssertEqual(r.displayedVtaSummary, Self.v2Summary)
        XCTAssertTrue(
            r.displayedVtaSummary?.contains(UvKeyChangeReview.selfReportedNameLabel) == true)
        // A request without a subject is the same request.
        XCTAssertEqual(try review(subject: .some(nil)).get(), r)
    }

    /// The v2 digest names the device: a request for one browser bound to the
    /// digest of another browser's identical change is refused.
    func testRequestBoundToAnotherDeviceIsRefused() {
        XCTAssertEqual(
            review(challenge: v2Vectors[2].digest, digest: v2Vectors[2].digest),
            .failure(.digestMismatch))
        XCTAssertEqual(
            review(requester: "did:key:z6MkOtherBrowser"), .failure(.digestMismatch))
        XCTAssertEqual(
            try review(
                challenge: v2Vectors[2].digest, digest: v2Vectors[2].digest,
                requester: "did:key:z6MkOtherBrowser"
            ).get().digest,
            v2Vectors[2].digest)
    }

    /// A v2 digest with a `subject` other than the device is not a request a
    /// v2 VTA sends.
    func testV2RequestNamingAnotherSubjectIsRefused() {
        XCTAssertEqual(review(subject: "Work laptop"), .failure(.digestMismatch))
    }

    // MARK: VTAs from before v2

    /// A pre-SEC-4254 VTA binds the v1 digest and puts the browser's name in
    /// `subject`. It is answered with exactly that digest; the name is only
    /// ever offered as the browser's own claim, and the v1 sentence (which
    /// quotes it unlabelled) is not shown.
    func testLegacyV1RequestIsReviewedWithItsDigest() throws {
        let v1 = vectors[0].digest
        let r = try review(challenge: v1, digest: v1, subject: "Work laptop").get()
        XCTAssertEqual(r.digestVersion, .legacyV1)
        XCTAssertEqual(r.digest, v1)
        XCTAssertEqual(r.selfReportedName, "Work laptop")
        XCTAssertNil(r.displayedVtaSummary)
        XCTAssertEqual(r.deviceLabel, shortenDid(browser))
        XCTAssertTrue(UvKeyChange.acceptsLegacyV1)
    }

    /// A v1 digest is never accepted from a request shaped like v2 (its
    /// `subject` is the device DID), and the v2 digest always wins.
    func testV1DigestInAV2ShapedRequestIsRefused() {
        let v1 = vectors[0].digest
        XCTAssertEqual(review(challenge: v1, digest: v1), .failure(.digestMismatch))
        XCTAssertEqual(
            review(challenge: v1, digest: v1, subject: browser), .failure(.digestMismatch))
    }

    /// `challenge` and `payloadDigest` must be the same digest, whichever
    /// version: never one of each.
    func testMixedVersionsAreRefused() {
        let v1 = vectors[0].digest
        XCTAssertEqual(
            review(challenge: v1, digest: bound, subject: "Work laptop"),
            .failure(.digestMismatch))
        XCTAssertEqual(
            review(challenge: bound, digest: v1, subject: "Work laptop"),
            .failure(.digestMismatch))
    }

    /// The phone recomputes the digest from the key it shows; a request bound
    /// to anything else — another key, a grant, a random nonce — is refused.
    func testRequestNotBoundToTheShownKeyIsRefused() {
        let other = v2Vectors[5].digest
        XCTAssertEqual(review(digest: other), .failure(.digestMismatch))
        XCTAssertEqual(review(challenge: other), .failure(.digestMismatch))
        XCTAssertEqual(
            review(challenge: "0123456789abcdef0123456789abcdef"), .failure(.digestMismatch))
        // The digest without the domain prefix (what a grant-style digest of
        // the same JSON would be) is not accepted either, nor the v2 input
        // hashed without its domain.
        let bare = "z" + Base58.encode(
            [0x12, 0x20]
                + Array(SHA256.hash(data: Data(vectors[0].jcs.utf8))))
        XCTAssertEqual(review(challenge: bare, digest: bare), .failure(.digestMismatch))
        let noDomain = "z" + Base58.encode(
            [0x12, 0x20]
                + Array(SHA256.hash(data: Data("\(browser)|\(vectors[0].jcs)".utf8))))
        XCTAssertEqual(
            review(challenge: noDomain, digest: noDomain), .failure(.digestMismatch))
    }

    func testRequestForAnotherApproverIsRefused() {
        XCTAssertEqual(
            review(approver: "did:key:z6MkOtherPhone"), .failure(.notThisApprover(phone)))
    }

    func testCurrentKeyMustBeARemoteApprover() {
        let pinBefore = vectors[3].input
        XCTAssertEqual(
            review(effects: [effect(before: pinBefore)]), .failure(.notRemoteApprover))
        XCTAssertEqual(review(effects: [effect(before: "null")]), .failure(.notRemoteApprover))
    }

    func testExactlyOneKeyChangeEffect() {
        XCTAssertEqual(review(effects: []), .failure(.notASingleKeyChange))
        XCTAssertEqual(review(effects: [effect(), effect()]), .failure(.notASingleKeyChange))
        XCTAssertEqual(
            review(effects: [effect(), effect(kind: "signIn")]), .failure(.notASingleKeyChange))
        XCTAssertEqual(review(effects: [effect(kind: "signIn")]), .failure(.notASingleKeyChange))
        XCTAssertEqual(
            review(effects: [effect(path: "org.openvtc.other")]), .failure(.notASingleKeyChange))
    }

    func testMalformedNewKeyIsRefused() {
        for after in [
            "not json", "[]", #"{"kind":"teleport"}"#, #"{"kind":"hardwareKey"}"#,
            #"{"kind":"remoteApprover","approver":""}"#, #"{"kind":"vtaPin","iterations":1.5}"#,
        ] {
            XCTAssertEqual(
                review(effects: [effect(after: after)]), .failure(.malformedNewKey), after)
        }
    }

    func testSelfReportedNameIsSanitisedAndOptional() throws {
        let v1 = vectors[0].digest
        func name(_ subject: String?) throws -> String? {
            try review(challenge: v1, digest: v1, subject: .some(subject)).get().selfReportedName
        }
        XCTAssertEqual(try name("Work\u{202E}potpal\u{0007}  "), "Workpotpal")
        XCTAssertNil(try name("\u{202E}\u{0000} "))
        XCTAssertNil(try name(nil))
        XCTAssertEqual(try name(String(repeating: "x", count: 200))?.count, 64)
    }

    /// The VTA's sentence quotes a name the browser chose; bidi overrides in
    /// it must not reorder what the phone shows.
    func testVtaSummaryIsSanitised() throws {
        let r = try review(effects: [
            UvKeyChange.Effect(
                kind: UvKeyChange.effectKind, summary: "Replace\u{202E} it\u{0007}\n",
                path: UvKeyChange.enrolmentPath, before: before, after: newKey)
        ]).get()
        XCTAssertEqual(r.displayedVtaSummary, "Replace it")
    }

    func testNewKeyDescriptions() throws {
        let passkey = try review(
            effects: [effect(after: vectors[2].input)],
            challenge: try UvKeyChange.digest(deviceDid: browser, newEnrolment: vectors[2].input),
            digest: try UvKeyChange.digest(deviceDid: browser, newEnrolment: vectors[2].input)
        ).get()
        XCTAssertEqual(
            passkey.newKey,
            .webauthn(
                rpId: "abcdefghijklmnop", origin: "chrome-extension://abcdefghijklmnop",
                credentialId: "AbC-_dEf"))
        XCTAssertEqual(passkey.newKey.label, "A passkey for abcdefghijklmnop")
        XCTAssertEqual(NewUvKey.vtaPin.identifier, nil)
    }

    // MARK: Never auto-approved; never via the generic path

    func testKeyChangeIsNeverAutoApproved() {
        for active in [true, false] {
            for auto in [true, false] {
                XCTAssertEqual(
                    UvKeyChange.decide(appActive: active, autoApproveSignIns: auto),
                    .queueForReview)
            }
        }
    }

    func testKeyChangeIsRecognisedByEffectKind() {
        XCTAssertTrue(UvKeyChange.isKeyChange(effectKinds: ["uvKeyChange"]))
        XCTAssertTrue(UvKeyChange.isKeyChange(effectKinds: ["signIn", "uvKeyChange"]))
        XCTAssertFalse(UvKeyChange.isKeyChange(effectKinds: ["signIn"]))
        XCTAssertFalse(UvKeyChange.isKeyChange(effectKinds: []))
    }

    // MARK: The signed decision

    /// The decision the phone signs is a `task-consent/decision/0.2` from its
    /// own `did:key` to the VTA, approving, with `payloadDigest == challenge ==`
    /// the key-change digest — and its `eddsa-jcs-2022` proof verifies under
    /// the phone's public key, recomputed here as the VTA does (SHA-256 of the
    /// JCS proof options ‖ SHA-256 of the JCS document without its proof).
    func testDecisionIsSignedByThePhoneOverTheKeyChangeDigest() throws {
        let key = try Curve25519.Signing.PrivateKey(
            rawRepresentation: Data(repeating: 9, count: 32))
        let identity = HolderIdentity(privateKey: key)
        let r = try UvKeyChange.review(
            effects: [effect(before: #"{"kind":"remoteApprover","approver":"\#(identity.didKey)"}"#)],
            requester: browser, subject: browser, challenge: bound,
            payloadDigest: bound, matchCode: "x", approverDid: identity.didKey
        ).get()
        let vta = "did:webvh:QmVta:vta.example.com"

        for deny in [nil, "I didn't ask for this"] as [String?] {
            let json = try VtaMobileAgent.uvKeyChangeDecision(
                review: r, vtaDid: vta, identity: identity, denyReason: deny)
            let doc = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
            XCTAssertTrue(
                (doc["type"] as? String)?.contains("task-consent/decision/0.2") == true,
                "\(doc["type"] ?? "nil")")
            XCTAssertEqual(doc["issuer"] as? String, identity.didKey)
            XCTAssertEqual(doc["recipient"] as? String, vta)
            let payload = try XCTUnwrap(doc["payload"] as? [String: Any])
            XCTAssertEqual(payload["payloadDigest"] as? String, bound)
            XCTAssertEqual(payload["challenge"] as? String, bound)
            XCTAssertEqual(payload["decision"] as? String, deny == nil ? "approve" : "deny")
            XCTAssertNil(payload["evidence"])

            var proof = try XCTUnwrap(doc["proof"] as? [String: Any])
            XCTAssertEqual(proof["cryptosuite"] as? String, "eddsa-jcs-2022")
            XCTAssertTrue(
                (proof["verificationMethod"] as? String)?.hasPrefix(identity.didKey) == true)
            let proofValue = try XCTUnwrap(proof.removeValue(forKey: "proofValue") as? String)
            XCTAssertTrue(proofValue.hasPrefix("z"))
            let signature = try XCTUnwrap(base58Decode(String(proofValue.dropFirst())))
            var unsigned = doc
            unsigned.removeValue(forKey: "proof")
            // eddsa-jcs-2022: the proof options carry the document's @context.
            if let context = doc["@context"] { proof["@context"] = context }
            let hashData =
                Data(SHA256.hash(data: Data(try JCS.canonicalize(value: proof).utf8)))
                + Data(SHA256.hash(data: Data(try JCS.canonicalize(value: unsigned).utf8)))
            XCTAssertTrue(
                key.publicKey.isValidSignature(signature, for: hashData),
                "the decision's proof must verify under the phone's key")
        }
    }

    private func base58Decode(_ s: String) -> Data? {
        let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
        var bytes: [UInt8] = [0]
        for c in s {
            guard let v = alphabet.firstIndex(of: c) else { return nil }
            var carry = v
            for i in 0..<bytes.count {
                carry += Int(bytes[i]) * 58
                bytes[i] = UInt8(carry & 0xFF)
                carry >>= 8
            }
            while carry > 0 {
                bytes.append(UInt8(carry & 0xFF))
                carry >>= 8
            }
        }
        let zeros = s.prefix(while: { $0 == "1" }).count
        while bytes.count > 1, bytes.last == 0 { bytes.removeLast() }
        return Data(repeating: 0, count: zeros) + Data(bytes.reversed())
    }
}
