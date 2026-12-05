import XCTest

@testable import VtaMobileAgent

/// The push-gateway URL rules. Table-driven: the first table is every gateway
/// the previous `URL(string:)` + `scheme != nil` check let through; the rest
/// are the URL, name and scheme vectors shared with the server-side egress
/// checks (Swift expectation: block even where Foundation does not normalise
/// the host, e.g. `2130706433`, `0x7f.0.0.1`, `127.1`).
final class GatewayURLPolicyTests: XCTestCase {
    private let vtaDID = "did:webvh:QmSCID:example.com"

    private func assertRefused(
        _ raw: String, _ expected: GatewayURLError? = nil,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        switch GatewayURLPolicy.validate(raw, vtaDID: vtaDID) {
        case .success(let url):
            XCTFail("accepted \(raw) as \(url)", file: file, line: line)
        case .failure(let error):
            XCTAssertNotEqual(
                error, .hostNotBoundToVta(URL(string: raw)?.host ?? ""),
                "\(raw) must be refused by a structural rule, got \(error)",
                file: file, line: line)
            if let expected {
                XCTAssertEqual(error, expected, raw, file: file, line: line)
            }
            // The structural check alone must refuse it too — use time relies on it.
            if case .success(let url) = GatewayURLPolicy.validateStructure(raw) {
                XCTFail("validateStructure accepted \(raw) as \(url)", file: file, line: line)
            }
        }
    }

    // MARK: Previously accepted gateways

    func testGatewaysThePreviousCheckAcceptedAreNowRefused() {
        assertRefused(
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/", .notHTTPS)
        assertRefused("http://127.0.0.1:6379/", .notHTTPS)
        assertRefused("http://internal.svc/collect", .notHTTPS)
        assertRefused("https://internal.svc/collect", .localName)
        assertRefused("http://10.0.0.5:8080/x", .notHTTPS)
        // https + public name, but outside the VTA's domain: not silently accepted.
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://attacker.example/collect", vtaDID: vtaDID),
            .failure(.hostNotBoundToVta("attacker.example")))
    }

    /// The same hosts over https, so the host rules — not just the scheme — are
    /// what refuses them.
    func testPreviouslyAcceptedHostsAreRefusedOverHttpsToo() {
        assertRefused("https://169.254.169.254/latest/meta-data/", .ipLiteral)
        assertRefused("https://127.0.0.1/", .ipLiteral)
        assertRefused("https://10.0.0.5/x", .ipLiteral)
    }

    // MARK: Plan vectors

    func testAdditionalRefusals() {
        assertRefused("http://2130706433/", .notHTTPS)
        assertRefused("https://2130706433/", .ipLiteral)
        assertRefused("https://0x7f000001/", .ipLiteral)
        assertRefused("https://[::1]/", .ipLiteral)
        assertRefused("https://[::ffff:169.254.169.254]/", .ipLiteral)
        assertRefused("https://user:pw@gw.example.com/", .userInfo)
        assertRefused("https://gw.example.com:8443/", .port)
        assertRefused("https://localhost/", .localName)
        assertRefused("https://printer.local/", .localName)
    }

    // MARK: Shared conformance vectors

    func testIPv4AndIPv6SpellingsAreRefused() {
        for raw in [
            "https://2130706433/", "https://0x7f000001/", "https://017700000001/",
            "https://0177.0.0.1/", "https://0x7f.0.0.1/", "https://127.1/", "https://127.0.1/",
            "https://0/", "https://169.254.169.254./", "https://[::ffff:127.0.0.1]/",
            "https://[0:0:0:0:0:ffff:7f00:1]/", "https://[::1]:8443/",
            // Invalid as IPv4 to a WHATWG parser, still never a DNS name.
            "https://0x100000000/", "https://1.2.3.4.5/", "https://[fe80::1%25en0]/",
        ] {
            assertRefused(raw)
        }
    }

    /// Percent-encoded, full-width and circled-digit spellings: Foundation may
    /// normalise these to `127.0.0.1` or keep them non-ASCII depending on the OS
    /// version. Either way they must not pass.
    func testEncodedAndUnicodeHostSpellingsAreRefused() {
        for raw in [
            "https://%31%32%37.0.0.1/", "https://①②⑦.0.0.1/", "https://127。0。0。1/",
        ] {
            assertRefused(raw)
        }
    }

    func testUserInfoIsRefused() {
        assertRefused("https://example.com@127.0.0.1/", .userInfo)
        assertRefused("https://user:pass@example.com/", .userInfo)
        assertRefused("https://@example.com/", .userInfo)
        // Parsers disagree on which side of `\@` the host is.
        assertRefused("https://127.0.0.1\\@example.com/")
    }

    func testLocalAndSingleLabelNamesAreRefused() {
        for raw in [
            "https://localhost/", "https://LOCALHOST./", "https://svc.localhost/",
            "https://printer.local/", "https://kube-dns.kube-system.svc.cluster.local/",
            "https://metadata.google.internal/", "https://router.home.arpa/",
            "https://metadata/",
        ] {
            assertRefused(raw, .localName)
        }
    }

    func testNonHttpsSchemesAreRefused() {
        for raw in [
            "http://example.com/", "ws://example.com/", "wss://example.com/",
            "ftp://example.com/", "file:///etc/passwd", "gopher://example.com/",
            "data:text/plain,x", "javascript:alert(1)", "blob:https://x/y",
        ] {
            assertRefused(raw, .notHTTPS)
        }
    }

    func testQueryFragmentAndMalformedInputAreRefused() {
        assertRefused("https://gw.example.com/?token=1", .queryOrFragment)
        assertRefused("https://gw.example.com/?", .queryOrFragment)
        assertRefused("https://gw.example.com/#x", .queryOrFragment)
        assertRefused("", .malformed)
        assertRefused("gw.example.com", .notHTTPS)
        assertRefused("https:///trust-tasks", .malformed)
        assertRefused("https://gw..example.com/", .malformed)
        assertRefused("https://gw_1.example.com/", .malformed)
    }

    // MARK: Accepted

    func testGatewayUnderTheVtaDomainIsAccepted() {
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://push.example.com", vtaDID: vtaDID),
            .success(URL(string: "https://push.example.com")!))
    }

    func testPublicNamesAreAcceptedAndNormalised() {
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://example.com/", vtaDID: vtaDID),
            .success(URL(string: "https://example.com/")!))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://example.com./", vtaDID: vtaDID),
            .success(URL(string: "https://example.com/")!))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://localhost.example.com/", vtaDID: vtaDID),
            .success(URL(string: "https://localhost.example.com/")!))
        XCTAssertEqual(
            GatewayURLPolicy.validate("  HTTPS://Push.Example.COM:443/gw/v1  ", vtaDID: vtaDID),
            .success(URL(string: "https://push.example.com/gw/v1")!))
    }

    // MARK: Binding to the VTA (hard rule)

    /// A host neither on the VTA's domain nor advertised in its DID document is
    /// refused — no longer a warning the operator can tap through.
    func testHostOutsideTheVtaDomainIsRefused() {
        let result = GatewayURLPolicy.validate("https://attacker.example", vtaDID: vtaDID)
        XCTAssertEqual(result, .failure(.hostNotBoundToVta("attacker.example")))
        XCTAssertEqual(
            GatewayURLPolicy.validate(
                "https://attacker.example", vtaDID: vtaDID,
                advertisedHosts: ["push.other.example", "example.org"]),
            .failure(.hostNotBoundToVta("attacker.example")))
        // Structurally fine: the binding alone is what refuses it.
        XCTAssertEqual(
            GatewayURLPolicy.validateStructure("https://attacker.example"),
            .success(URL(string: "https://attacker.example")!))
    }

    /// A host the VTA's DID document advertises is bound even off its domain.
    func testHostAdvertisedInTheDidDocumentIsAccepted() {
        let url = URL(string: "https://gw.pushprovider.net/v1")!
        XCTAssertEqual(
            GatewayURLPolicy.validate(
                "https://GW.PushProvider.net./v1", vtaDID: vtaDID,
                advertisedHosts: ["gw.pushprovider.net"]),
            .success(url))
        XCTAssertTrue(GatewayURLPolicy.isAdvertised(url, advertisedHosts: ["gw.pushprovider.net"]))
        XCTAssertFalse(GatewayURLPolicy.isAdvertised(url, advertisedHosts: ["pushprovider.net"]))
        // Exact host only: a parent or a sibling of an advertised host is not.
        XCTAssertEqual(
            GatewayURLPolicy.validate(
                "https://evil.pushprovider.net", vtaDID: vtaDID,
                advertisedHosts: ["gw.pushprovider.net"]),
            .failure(.hostNotBoundToVta("evil.pushprovider.net")))
    }

    func testAdvertisedHostsAreReadFromEveryEndpointShape() {
        let doc = #"""
            {"id":"did:webvh:Qm:example.com","service":[
              {"id":"#vta-didcomm","type":"DIDCommMessaging","serviceEndpoint":{"uri":"did:web:mediator.example.com"}},
              {"id":"#rest","type":"VTARest","serviceEndpoint":"https://API.Example.com/v1"},
              {"id":"#gw","type":"PushGateway","serviceEndpoint":[{"uri":"https://gw.pushprovider.net"},"https://gw2.pushprovider.net/x"]},
              {"id":"#http","type":"X","serviceEndpoint":"http://plain.example.net"},
              {"id":"#ip","type":"X","serviceEndpoint":"https://10.0.0.5/"},
              {"id":"#local","type":"X","serviceEndpoint":"https://gw.internal/"},
              {"id":"#port","type":"X","serviceEndpoint":"https://odd.example.net:8443/"}
            ]}
            """#
        XCTAssertEqual(
            GatewayURLPolicy.advertisedHosts(inDIDDocument: doc),
            ["api.example.com", "gw.pushprovider.net", "gw2.pushprovider.net"])
        let single = ##"{"service":{"id":"#a","serviceEndpoint":"https://one.example.net"}}"##
        XCTAssertEqual(GatewayURLPolicy.advertisedHosts(inDIDDocument: single), ["one.example.net"])
        XCTAssertEqual(GatewayURLPolicy.advertisedHosts(inDIDDocument: "not json"), [])
        XCTAssertEqual(GatewayURLPolicy.advertisedHosts(inDIDDocument: #"{"id":"x"}"#), [])
        XCTAssertEqual(GatewayURLPolicy.advertisedHosts(inDIDDocument: "[]"), [])
    }

    func testLookalikeSuffixIsNotBound() {
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://push.notexample.com", vtaDID: vtaDID),
            .failure(.hostNotBoundToVta("push.notexample.com")))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://example.com.evil.net", vtaDID: vtaDID),
            .failure(.hostNotBoundToVta("example.com.evil.net")))
    }

    /// A VTA on a subdomain binds its parent; a VTA on a registrable domain
    /// binds only that domain, never the TLD.
    func testBindingBase() {
        let sub = "did:webvh:QmSCID:vta.example.com:tenants:acme"
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://push.example.com", vtaDID: sub),
            .success(URL(string: "https://push.example.com")!))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://other.com", vtaDID: "did:web:example.com"),
            .failure(.hostNotBoundToVta("other.com")))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://attacker.co.uk", vtaDID: "did:web:example.co.uk"),
            .failure(.hostNotBoundToVta("attacker.co.uk")))
    }

    /// A VTA whose DID names no web domain binds only what its DID document
    /// advertises; with no VTA at all nothing is bound. Both fail closed.
    func testDidWithoutAWebDomainBindsOnlyAdvertisedHosts() {
        let didKey = "did:key:z6MkfrQjWzPQrTuVwXyZaBcDeFgH"
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://gw.example.net", vtaDID: didKey),
            .failure(.hostNotBoundToVta("gw.example.net")))
        XCTAssertEqual(
            GatewayURLPolicy.validate(
                "https://gw.example.net", vtaDID: didKey, advertisedHosts: ["gw.example.net"]),
            .success(URL(string: "https://gw.example.net")!))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://gw.example.net", vtaDID: nil),
            .failure(.hostNotBoundToVta("gw.example.net")))
    }

    func testWebDomainOfDID() {
        XCTAssertEqual(GatewayURLPolicy.webDomain(ofDID: "did:web:Example.com"), "example.com")
        XCTAssertEqual(
            GatewayURLPolicy.webDomain(ofDID: "did:web:vta.example.com%3A8443:users:a"),
            "vta.example.com")
        XCTAssertEqual(
            GatewayURLPolicy.webDomain(ofDID: "did:webvh:QmSCID:webvh.example.org:glenn-vta"),
            "webvh.example.org")
        XCTAssertNil(GatewayURLPolicy.webDomain(ofDID: "did:webvh:QmSCID"))
        XCTAssertNil(GatewayURLPolicy.webDomain(ofDID: "did:key:z6Mk"))
        XCTAssertNil(GatewayURLPolicy.webDomain(ofDID: "not a did"))
    }

    func testWebDomainOfDidScidIsItsSrcHost() {
        XCTAssertEqual(
            GatewayURLPolicy.webDomain(ofDID: "did:scid:vh:1:QmSCID?src=WebVH.example.org/glenn-vta"),
            "webvh.example.org")
        XCTAssertEqual(
            GatewayURLPolicy.webDomain(ofDID: "did:scid:vh:1:QmSCID?src=vta.example.com%3A8443/a#key-1"),
            "vta.example.com")
        XCTAssertEqual(
            GatewayURLPolicy.webDomain(ofDID: "did:scid:vh:1:QmSCID?src=https://vta.example.com/"),
            "vta.example.com")
        XCTAssertNil(GatewayURLPolicy.webDomain(ofDID: "did:scid:vh:1:QmSCID"))
        XCTAssertNil(GatewayURLPolicy.webDomain(ofDID: "did:scid:vh:1:QmSCID?src=a.example&x=1"))
        XCTAssertNil(GatewayURLPolicy.webDomain(ofDID: "did:scid:ke:1:QmSCID?src=a.example"))
    }

    func testDidScidBindsToItsSrcHost() {
        let vta = "did:scid:vh:1:QmSCID?src=vta.example.com/glenn"
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://push.example.com", vtaDID: vta),
            .success(URL(string: "https://push.example.com")!))
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://gw.example.net", vtaDID: vta),
            .failure(.hostNotBoundToVta("gw.example.net")))
    }

    func testABareDidScidFailsClosed() {
        // A did:scid always resolves through a host; given without ?src= there
        // is no domain to bind the gateway to, so only an advertised host passes.
        XCTAssertEqual(
            GatewayURLPolicy.validate("https://gw.example.net", vtaDID: "did:scid:vh:1:QmSCID"),
            .failure(.hostNotBoundToVta("gw.example.net")))
        XCTAssertEqual(
            GatewayURLPolicy.validate(
                "https://gw.example.net", vtaDID: "did:scid:vh:1:QmSCID",
                advertisedHosts: ["gw.example.net"]),
            .success(URL(string: "https://gw.example.net")!))
    }

    func testDidIdentityIgnoresOnlyADidScidSrc() {
        XCTAssertEqual(DidIdentity.of("did:scid:vh:1:Qm?src=a.example#key-1"), "did:scid:vh:1:Qm#key-1")
        XCTAssertTrue(DidIdentity.same("did:scid:vh:1:Qm?src=a.example", "did:scid:vh:1:Qm"))
        XCTAssertFalse(DidIdentity.same("did:scid:vh:1:Qm", "did:webvh:Qm:a.example"))
        XCTAssertEqual(DidIdentity.of("did:scid:vh:1:Qm?versionId=2"), "did:scid:vh:1:Qm?versionId=2")
        XCTAssertEqual(DidIdentity.of("did:webvh:Qm:a.example?x=1"), "did:webvh:Qm:a.example?x=1")
    }
}
