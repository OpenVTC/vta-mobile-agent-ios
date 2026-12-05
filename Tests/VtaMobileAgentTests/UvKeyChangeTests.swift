import CryptoKit
import XCTest

@testable import VtaMobileAgent

/// The phone's side of replacing a browser's `remoteApprover` UV key: the
/// digest must be byte-for-byte the VTA's
/// (`vta_service::operations::device::uv_key_change_digest`), the request must
/// bind it, and nothing but the dedicated, owner-gated flow may sign it.
final class UvKeyChangeTests: XCTestCase {
    // MARK: Known-answer vectors from the Rust implementation

    /// Each vector was produced by a scratch Rust program that is a copy of
    /// `uv_key_change_digest_bytes` + `sha256_digest_multibase` built against
    /// the exact crate versions in the VTI `Cargo.lock`
    /// (`serde_json_canonicalizer` 0.4.1, `serde_json` 1.0.149, `multibase`
    /// 0.9.2, `sha2` 0.10): input JSON → JCS text → `DigestMultibase`.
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

    func testCanonicalizationMatchesTheRustImplementation() throws {
        for v in vectors {
            XCTAssertEqual(try JCS.canonicalize(json: v.input), v.jcs, v.input)
        }
    }

    func testDigestMatchesTheRustImplementation() throws {
        for v in vectors {
            XCTAssertEqual(try UvKeyChange.digest(newEnrolment: v.input), v.digest, v.input)
        }
    }

    func testDomainIsTheSdkConstant() {
        XCTAssertEqual(UvKeyChange.domain, "org.openvtc.uv-key-change/v1|")
    }

    /// Member order and whitespace in what the VTA relays don't change the
    /// digest — only the value does.
    func testDigestIsIndependentOfMemberOrderAndWhitespace() throws {
        let reordered = """
            { "biometricGated" : true, "hardwareBacked": true,
              "did": "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169", "kind": "hardwareKey" }
            """
        XCTAssertEqual(try UvKeyChange.digest(newEnrolment: reordered), vectors[0].digest)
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
    private let browser = "did:key:z6MkBrowserTransportKey000000000000000000000000"
    private var newKey: String { vectors[0].input }
    private var before: String {
        #"{"kind":"remoteApprover","approver":"\#(phone)","hardwareBacked":false,"biometricGated":false}"#
    }

    private func effect(
        kind: String = UvKeyChange.effectKind, path: String? = UvKeyChange.enrolmentPath,
        before: String? = nil, after: String? = nil
    ) -> UvKeyChange.Effect {
        UvKeyChange.Effect(
            kind: kind, summary: "Replace the approval key for \"Work laptop\"", path: path,
            before: before ?? self.before, after: after ?? newKey)
    }

    private func review(
        effects: [UvKeyChange.Effect]? = nil, challenge: String? = nil, digest: String? = nil,
        approver: String? = nil, deviceName: String? = "Work laptop"
    ) -> Result<UvKeyChangeReview, UvKeyChangeRejection> {
        UvKeyChange.review(
            effects: effects ?? [effect()], requester: browser, deviceName: deviceName,
            challenge: challenge ?? vectors[0].digest, payloadDigest: digest ?? vectors[0].digest,
            matchCode: "d5P3xi", approverDid: approver ?? phone)
    }

    func testWellFormedRequestIsReviewed() throws {
        let r = try review().get()
        XCTAssertEqual(r.deviceDid, browser)
        XCTAssertEqual(r.deviceName, "Work laptop")
        XCTAssertEqual(r.deviceLabel, "Work laptop")
        XCTAssertEqual(r.authReason, "Replace the approval key for Work laptop")
        XCTAssertEqual(
            r.newKey,
            .hardwareKey(did: "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"))
        XCTAssertEqual(r.digest, vectors[0].digest)
        XCTAssertEqual(r.matchCode, "d5P3xi")
    }

    /// The phone recomputes the digest from the key it shows; a request bound
    /// to anything else — another key, a grant, a random nonce — is refused.
    func testRequestNotBoundToTheShownKeyIsRefused() {
        let other = vectors[3].digest
        XCTAssertEqual(review(digest: other), .failure(.digestMismatch))
        XCTAssertEqual(review(challenge: other), .failure(.digestMismatch))
        XCTAssertEqual(
            review(challenge: "0123456789abcdef0123456789abcdef"), .failure(.digestMismatch))
        // The digest without the domain prefix (what a grant-style digest of
        // the same JSON would be) is not accepted either.
        let bare = "z" + Base58.encode(
            [0x12, 0x20]
                + Array(SHA256.hash(data: Data(vectors[0].jcs.utf8))))
        XCTAssertEqual(review(challenge: bare, digest: bare), .failure(.digestMismatch))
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

    func testDeviceNameIsSanitisedAndOptional() throws {
        let spoof = "Work\u{202E}potpal\u{0007}  "
        XCTAssertEqual(try review(deviceName: spoof).get().deviceName, "Workpotpal")
        XCTAssertNil(try review(deviceName: "\u{202E}\u{0000} ").get().deviceName)
        XCTAssertNil(try review(deviceName: nil).get().deviceName)
        let long = String(repeating: "x", count: 200)
        XCTAssertEqual(try review(deviceName: long).get().deviceName?.count, 64)
    }

    func testNewKeyDescriptions() throws {
        let passkey = try review(
            effects: [effect(after: vectors[2].input)], challenge: vectors[2].digest,
            digest: vectors[2].digest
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
            requester: browser, deviceName: "Work laptop", challenge: vectors[0].digest,
            payloadDigest: vectors[0].digest, matchCode: "x", approverDid: identity.didKey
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
            XCTAssertEqual(payload["payloadDigest"] as? String, vectors[0].digest)
            XCTAssertEqual(payload["challenge"] as? String, vectors[0].digest)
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
