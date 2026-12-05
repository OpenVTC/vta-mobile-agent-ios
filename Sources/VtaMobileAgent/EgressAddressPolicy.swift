import Foundation

#if canImport(Darwin)
    import Darwin
#endif

/// One address a host name resolved to.
public enum ResolvedAddress: Equatable, Sendable, CustomStringConvertible {
    case v4([UInt8])
    case v6([UInt8])

    public var description: String {
        switch self {
        case .v4(let b):
            return b.map(String.init).joined(separator: ".")
        case .v6(let b):
            return stride(from: 0, to: 16, by: 2)
                .map { String(UInt16(b[$0]) << 8 | UInt16(b[$0 + 1]), radix: 16) }
                .joined(separator: ":")
        }
    }
}

/// Why an operator-supplied host was not dialled.
public enum EgressRefusal: Error, Equatable {
    /// The host resolved to an address that is not a public unicast address
    /// (loopback, private, link-local, CGNAT, ULA, multicast, unspecified, a
    /// reserved or documentation range, or a v4-in-v6 form of one of those).
    case nonPublicAddress(host: String, address: String)
    /// The host did not resolve, resolved to nothing usable, or resolution did
    /// not finish within the time limit.
    case unresolvable(host: String)
}

extension EgressRefusal: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .nonPublicAddress(let host, let address):
            return "\(host) resolves to \(address), which is not a public internet address. "
                + "The request was not sent."
        case .unresolvable(let host):
            return "\(host) could not be resolved. The request was not sent."
        }
    }
}

/// Resolves a host name to the addresses a connection to it could reach.
public protocol HostResolving: Sendable {
    func resolve(host: String) async throws -> [ResolvedAddress]
}

/// The address rule for every connection this app makes to a URL an operator
/// (or a pairing code) supplied — today only the push gateway. Before the
/// request is sent the host is resolved and the request is refused if **any**
/// address it resolves to is not a public unicast address.
///
/// "Public" means globally routable under the shared egress classification
/// (``EgressAddressPolicy/classify(_:)``, a port of `affinidi-net-guard`
/// 0.1.4, pinned by its `conformance/egress-vectors.v1.json`, which the tests
/// run byte-for-byte).
///
/// Why any, not all: the system may connect to whichever address it prefers
/// (Happy Eyeballs), so a single private answer among public ones is enough to
/// reach an internal service.
///
/// ## What this does not close
///
/// URLSession resolves the name again when it connects, and nothing here can
/// make it use the addresses checked here (it has no resolver hook, and
/// dialling an IP literal would break TLS server-name checks). A name with a
/// very short TTL can therefore answer a public address to this check and a
/// private one to the connection a moment later (DNS rebinding, a
/// time-of-check/time-of-use gap). What limits the damage: the request is an
/// https POST that must complete a TLS handshake for the gateway's DNS name
/// against the system trust store, redirects are refused, no cookies or
/// credentials are attached, and the timeout is short — so a rebound name
/// reaches an internal host only if that host presents a publicly trusted
/// certificate for the attacker's name.
public enum EgressAddressPolicy {
    /// How long resolution may take before the request is refused.
    public static let resolveTimeout: TimeInterval = 5

    /// Resolve `host` with `resolver` and refuse unless it yields at least one
    /// address and every address is public.
    public static func check(
        host: String, resolver: HostResolving = SystemHostResolver()
    ) async throws {
        let addresses: [ResolvedAddress]
        do {
            addresses = try await resolver.resolve(host: host)
        } catch let refusal as EgressRefusal {
            throw refusal
        } catch {
            throw EgressRefusal.unresolvable(host: host)
        }
        guard !addresses.isEmpty else { throw EgressRefusal.unresolvable(host: host) }
        if let bad = addresses.first(where: { !isPublic($0) }) {
            throw EgressRefusal.nonPublicAddress(host: host, address: bad.description)
        }
    }

    /// Whether `address` is globally routable: ``IpClass/global``, or an
    /// IPv6 form embedding a global IPv4 address. Anything malformed is not.
    public static func isPublic(_ address: ResolvedAddress) -> Bool {
        classify(address)?.isGloballyRoutable ?? false
    }

    /// Classify an address; `nil` if malformed. A port of
    /// `affinidi_net_guard::classify` (0.1.4), the shared egress table that
    /// `conformance/egress-vectors.v1.json` pins — keep the two identical.
    public static func classify(_ address: ResolvedAddress) -> IpClass? {
        switch address {
        case .v4(let b): return b.count == 4 ? classifyV4(b) : nil
        case .v6(let b): return b.count == 16 ? classifyV6(b) : nil
        }
    }

    static func classifyV4(_ o: [UInt8]) -> IpClass {
        switch (o[0], o[1], o[2], o[3]) {
        case (0, _, _, _): return .thisNetwork
        case (10, _, _, _): return .privateUse
        case (100, 64..<128, _, _): return .sharedCgnat
        case (127, _, _, _): return .loopback
        case (169, 254, _, _): return .linkLocal
        case (172, 16..<32, _, _): return .privateUse
        case (192, 0, 0, _): return .protocolAssignment
        case (192, 0, 2, _): return .documentation
        // Deprecated 6to4 relay anycast (RFC 7526).
        case (192, 88, 99, _): return .reserved
        case (192, 168, _, _): return .privateUse
        case (198, 18...19, _, _): return .benchmarking
        case (198, 51, 100, _): return .documentation
        case (203, 0, 113, _): return .documentation
        case (224...239, _, _, _): return .multicast
        case (255, 255, 255, 255): return .broadcast
        case (240...255, _, _, _): return .reserved
        default: return .global
        }
    }

    static func classifyV6(_ o: [UInt8]) -> IpClass {
        let s = (0..<8).map { UInt16(o[2 * $0]) << 8 | UInt16(o[2 * $0 + 1]) }
        if s.allSatisfy({ $0 == 0 }) { return .thisNetwork }
        if s[0..<7].allSatisfy({ $0 == 0 }) && s[7] == 1 { return .loopback }
        if let (via, v4) = embeddedV4(o, s) {
            return .embedded(via: via, inner: classifyV4(v4))
        }
        // Local-use NAT64 outside the /96 form: no single destination.
        if s[0] == 0x64, s[1] == 0xff9b, s[2] == 1 { return .reserved }
        // 100::/64 discard-only (RFC 6666), 100:0:0:1::/64 dummy (RFC 9780).
        if s[0] == 0x100, s[1] == 0, s[2] == 0, s[3] <= 1 { return .reserved }
        if s[0] == 0x2001, s[1] < 0x200 { return classify2001_23(s) }
        if s[0] == 0x2001, s[1] == 0xdb8 { return .documentation }
        if s[0] == 0x3fff, s[1] < 0x1000 { return .documentation }
        if s[0] == 0x5f00 { return .reserved }
        if s[0] & 0xfe00 == 0xfc00 { return .uniqueLocal }
        if s[0] & 0xffc0 == 0xfe80 { return .linkLocal }
        if s[0] & 0xffc0 == 0xfec0 { return .siteLocal }
        if s[0] & 0xff00 == 0xff00 { return .multicast }
        // Global unicast; anything else left is unassigned and not routable.
        if s[0] & 0xe000 == 0x2000 { return .global }
        return .reserved
    }

    /// `2001::/23` apart from Teredo, which ``embeddedV4(_:_:)`` takes first.
    private static func classify2001_23(_ s: [UInt16]) -> IpClass {
        let globallyReachable: Bool
        switch s[1] {
        case 1: globallyReachable = s[2..<7].allSatisfy { $0 == 0 } && (1...3).contains(s[7])
        case 3: globallyReachable = true
        case 4: globallyReachable = s[2] == 0x112
        default: globallyReachable = [0x20, 0x30].contains(s[1] & 0xfff0)
        }
        if globallyReachable { return .global }
        if s[1] == 2 && s[2] == 0 { return .benchmarking }
        return .protocolAssignment
    }

    private static func embeddedV4(_ o: [UInt8], _ s: [UInt16]) -> (Embedding, [UInt8])? {
        let low32 = Array(o[12..<16])
        let zero = { (r: Range<Int>) in s[r].allSatisfy { $0 == 0 } }
        if zero(0..<5) && s[5] == 0xffff { return (.v4Mapped, low32) }
        // `::` and `::1` are handled before this is reached.
        if zero(0..<6) { return (.v4Compatible, low32) }
        if s[0] == 0x64, s[1] == 0xff9b, zero(2..<6) { return (.nat64, low32) }
        if s[0] == 0x64, s[1] == 0xff9b, s[2] == 1, zero(3..<6) { return (.nat64LocalUse, low32) }
        if s[0] == 0x2002 { return (.sixToFour, Array(o[2..<6])) }
        if s[0] == 0x2001, s[1] == 0 { return (.teredo, low32.map { ~$0 }) }
        return nil
    }
}

/// How an IPv6 address carries an IPv4 destination
/// (`affinidi_net_guard::Embedding`).
public enum Embedding: String, Equatable, Sendable {
    case v4Mapped = "v4-mapped"
    case v4Compatible = "v4-compatible"
    case nat64 = "nat64"
    case nat64LocalUse = "nat64-local-use"
    case sixToFour = "6to4"
    case teredo = "teredo"
}

/// What kind of address an IP address is for egress
/// (`affinidi_net_guard::IpClass`). `description` is the crate's `Display`
/// form: the class name, or `"<inner> via <embedding>"`.
public indirect enum IpClass: Equatable, Sendable, CustomStringConvertible {
    case global, loopback, privateUse, linkLocal, sharedCgnat, thisNetwork, broadcast
    case multicast, documentation, benchmarking, protocolAssignment, reserved, uniqueLocal
    case siteLocal
    case embedded(via: Embedding, inner: IpClass)

    /// Global, or an embedding of a global IPv4 address (so a DNS64 answer for
    /// a public host still connects).
    public var isGloballyRoutable: Bool {
        switch self {
        case .global: return true
        case .embedded(_, let inner): return inner.isGloballyRoutable
        default: return false
        }
    }

    /// The crate's kebab-case class name.
    public var name: String {
        switch self {
        case .global: return "global"
        case .loopback: return "loopback"
        case .privateUse: return "private"
        case .linkLocal: return "link-local"
        case .sharedCgnat: return "shared-cgnat"
        case .thisNetwork: return "this-network"
        case .broadcast: return "broadcast"
        case .multicast: return "multicast"
        case .documentation: return "documentation"
        case .benchmarking: return "benchmarking"
        case .protocolAssignment: return "protocol-assignment"
        case .reserved: return "reserved"
        case .uniqueLocal: return "unique-local"
        case .siteLocal: return "site-local"
        case .embedded: return "embedded"
        }
    }

    public var description: String {
        if case .embedded(let via, let inner) = self { return "\(inner) via \(via.rawValue)" }
        return name
    }
}

/// `getaddrinfo`-backed resolver: the same resolver URLSession's connection
/// uses, run off the caller's thread and abandoned after
/// ``EgressAddressPolicy/resolveTimeout``.
public struct SystemHostResolver: HostResolving {
    public let timeout: TimeInterval

    public init(timeout: TimeInterval = EgressAddressPolicy.resolveTimeout) {
        self.timeout = timeout
    }

    public func resolve(host: String) async throws -> [ResolvedAddress] {
        let timeout = self.timeout
        return try await withThrowingTaskGroup(of: [ResolvedAddress].self) { group in
            group.addTask {
                // getaddrinfo blocks and cannot be cancelled; run it on its
                // own thread so the timeout below can abandon it.
                try await withCheckedThrowingContinuation { cont in
                    DispatchQueue.global(qos: .userInitiated).async {
                        cont.resume(with: Result { try Self.getaddrinfo(host) })
                    }
                }
            }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                throw EgressRefusal.unresolvable(host: host)
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else {
                throw EgressRefusal.unresolvable(host: host)
            }
            return first
        }
    }

    static func getaddrinfo(_ host: String) throws -> [ResolvedAddress] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = Darwin.getaddrinfo(host, "443", &hints, &res)
        guard rc == 0, let head = res else { throw EgressRefusal.unresolvable(host: host) }
        defer { freeaddrinfo(head) }
        var out: [ResolvedAddress] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let ai = cursor?.pointee {
            if let sa = ai.ai_addr {
                switch Int32(sa.pointee.sa_family) {
                case AF_INET:
                    sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                        var a = sin.pointee.sin_addr
                        out.append(.v4(withUnsafeBytes(of: &a) { Array($0) }))
                    }
                case AF_INET6:
                    sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                        var a = sin6.pointee.sin6_addr
                        out.append(.v6(withUnsafeBytes(of: &a) { Array($0) }))
                    }
                default:
                    break
                }
            }
            cursor = ai.ai_next
        }
        return out
    }
}
