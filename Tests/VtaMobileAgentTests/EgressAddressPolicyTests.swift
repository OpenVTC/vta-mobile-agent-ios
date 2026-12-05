import XCTest

@testable import VtaMobileAgent

/// The address rule applied after resolving an operator-supplied host and
/// before connecting to it. Addresses are written as text and parsed with
/// `inet_pton`, so the table reads like the RFCs it encodes.
final class EgressAddressPolicyTests: XCTestCase {
    private func addr(_ text: String, file: StaticString = #filePath, line: UInt = #line)
        -> ResolvedAddress
    {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 {
            return .v4(withUnsafeBytes(of: &v4) { Array($0) })
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, text, &v6) == 1 {
            return .v6(withUnsafeBytes(of: &v6) { Array($0) })
        }
        XCTFail("not an address: \(text)", file: file, line: line)
        return .v4([])
    }

    private func assertRefused(_ list: [String], file: StaticString = #filePath, line: UInt = #line) {
        for text in list {
            XCTAssertFalse(
                EgressAddressPolicy.isPublic(addr(text, file: file, line: line)),
                "\(text) must be refused", file: file, line: line)
        }
    }

    private func assertAllowed(_ list: [String], file: StaticString = #filePath, line: UInt = #line) {
        for text in list {
            XCTAssertTrue(
                EgressAddressPolicy.isPublic(addr(text, file: file, line: line)),
                "\(text) must be allowed", file: file, line: line)
        }
    }

    // MARK: IPv4

    func testIPv4LoopbackUnspecifiedAndThisNetwork() {
        assertRefused(["127.0.0.1", "127.255.255.254", "127.1.2.3", "0.0.0.0", "0.1.2.3"])
    }

    func testIPv4PrivateRanges() {
        assertRefused([
            "10.0.0.0", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1",
            "192.168.255.255",
        ])
        // Just outside 172.16/12.
        assertAllowed(["172.15.255.255", "172.32.0.0"])
    }

    func testIPv4LinkLocalAndMetadata() {
        assertRefused(["169.254.0.1", "169.254.169.254", "169.254.255.255"])
        assertAllowed(["169.253.255.255", "169.255.0.0"])
    }

    func testIPv4CGNAT() {
        assertRefused(["100.64.0.0", "100.100.100.100", "100.127.255.255"])
        assertAllowed(["100.63.255.255", "100.128.0.0"])
    }

    func testIPv4MulticastReservedAndBroadcast() {
        assertRefused([
            "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
        ])
    }

    func testIPv4SpecialPurposeRanges() {
        assertRefused([
            "192.0.0.8", "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1",
            "198.19.255.255", "192.88.99.1",
        ])
        assertAllowed(["198.17.255.255", "198.20.0.0", "192.0.1.1", "203.0.114.1"])
    }

    func testIPv4PublicAddresses() {
        assertAllowed(["1.1.1.1", "8.8.8.8", "93.184.216.34", "17.253.144.10", "223.255.255.255"])
    }

    // MARK: IPv6

    func testIPv6LoopbackAndUnspecified() {
        assertRefused(["::1", "::"])
    }

    func testIPv6LinkLocalSiteLocalAndULA() {
        assertRefused([
            "fe80::1", "febf:ffff::1", "fec0::1", "fc00::1", "fd12:3456:789a::1",
        ])
    }

    func testIPv6Multicast() {
        assertRefused(["ff02::1", "ff05::1:3", "ff0e::1"])
    }

    func testIPv6SpecialPurposeRanges() {
        assertRefused([
            "100::1",  // discard
            "2001:db8::1",  // documentation
            "2001::1",  // Teredo
            "2001:2::1",  // benchmarking (2001::/23)
            "64:ff9b:1::a00:1",  // local-use NAT64
            "4000::1", "8000::1", "1::1",  // outside 2000::/3
        ])
    }

    func testIPv4MappedAndEmbeddedFormsAreJudgedAsIPv4() {
        assertRefused([
            "::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254",
            "::ffff:100.64.0.1", "::ffff:192.168.1.1", "::ffff:0.0.0.0", "::ffff:224.0.0.1",
            // IPv4-compatible (deprecated), judged by what it carries.
            "::127.0.0.1",
            // NAT64 well-known prefix carrying a private address.
            "64:ff9b::10.0.0.1", "64:ff9b::7f00:1",
            // 6to4 carrying a private address.
            "2002:0a00:0001::1", "2002:c0a8:0101::1", "2002:7f00:0001::",
        ])
        assertAllowed([
            "::ffff:8.8.8.8", "::8.8.8.8",
            // DNS64-synthesised public address on an IPv6-only network.
            "64:ff9b::93.184.216.34",
            // 6to4 carrying a public address.
            "2002:5db8:d822::1",
        ])
    }

    func testIPv6PublicAddresses() {
        assertAllowed(["2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4001::1"])
    }

    func testMalformedAddressesAreRefused() {
        XCTAssertFalse(EgressAddressPolicy.isPublic(.v4([8, 8, 8])))
        XCTAssertFalse(EgressAddressPolicy.isPublic(.v6([0x26, 0x06])))
        XCTAssertFalse(EgressAddressPolicy.isPublic(.v4([])))
    }

    func testDescriptionIsReadable() {
        XCTAssertEqual(ResolvedAddress.v4([169, 254, 169, 254]).description, "169.254.169.254")
        XCTAssertEqual(addr("fd00::1").description, "fd00:0:0:0:0:0:0:1")
    }

    // MARK: check(host:resolver:)

    func testCheckRefusesWhenAnyAddressIsNonPublic() async {
        let resolver = StubResolver(addresses: [addr("93.184.216.34"), addr("::ffff:127.0.0.1")])
        do {
            try await EgressAddressPolicy.check(host: "gw.example.com", resolver: resolver)
            XCTFail("must be refused")
        } catch let refusal as EgressRefusal {
            XCTAssertEqual(
                refusal, .nonPublicAddress(host: "gw.example.com", address: "0:0:0:0:0:ffff:7f00:1"))
        } catch {
            XCTFail("unexpected error \(error)")
        }
    }

    func testCheckRefusesWhenNothingResolves() async {
        for resolver in [StubResolver(addresses: []), StubResolver(failure: true)] {
            do {
                try await EgressAddressPolicy.check(host: "gw.example.com", resolver: resolver)
                XCTFail("must be refused")
            } catch let refusal as EgressRefusal {
                XCTAssertEqual(refusal, .unresolvable(host: "gw.example.com"))
            } catch {
                XCTFail("unexpected error \(error)")
            }
        }
    }

    func testCheckAcceptsOnlyPublicAnswers() async throws {
        let resolver = StubResolver(addresses: [addr("93.184.216.34"), addr("2606:2800:220:1::1")])
        try await EgressAddressPolicy.check(host: "gw.example.com", resolver: resolver)
    }

    /// The system resolver classifies `localhost` (resolved from the hosts
    /// file, no network needed) as non-public.
    func testSystemResolverRefusesLocalhost() async {
        do {
            try await EgressAddressPolicy.check(host: "localhost")
            XCTFail("localhost must be refused")
        } catch let refusal as EgressRefusal {
            if case .nonPublicAddress = refusal { return }
            if case .unresolvable = refusal { return }  // a sandbox without a hosts file
            XCTFail("unexpected refusal \(refusal)")
        } catch {
            XCTFail("unexpected error \(error)")
        }
    }

    func testSystemResolverReturnsLoopbackForLocalhost() throws {
        let addresses = try SystemHostResolver.getaddrinfo("localhost")
        XCTAssertFalse(addresses.isEmpty)
        XCTAssertTrue(addresses.allSatisfy { !EgressAddressPolicy.isPublic($0) })
    }
}
