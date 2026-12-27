import Darwin
import Foundation
import Network

/// Calls `onRecovery` when the network may be usable again: the path comes
/// back after being unsatisfied, or a satisfied path moves to a different
/// set of physical interfaces or addresses (another Wi-Fi, Ethernet plugged
/// in, a new DHCP lease). Segue's own utun is ignored, so the kernel coming
/// up or going down never triggers it. Callbacks run on one serial queue.
final class NetworkPathWatch {
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "segue.network-path-watch", qos: .utility)
    private let onRecovery: () -> Void
    private var filter = PathRecoveryFilter()
    private let lock = NSLock()
    private var usable = true

    init(onRecovery: @escaping () -> Void) {
        self.onRecovery = onRecovery
    }

    /// Whether the last path update was satisfied. True before the first.
    var isUsable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return usable
    }

    func start() {
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let signature = Self.signature(path)
            self.lock.lock()
            self.usable = signature != nil
            self.lock.unlock()
            if self.filter.update(signature) {
                self.onRecovery()
            }
        }
        monitor.start(queue: queue)
    }

    func cancel() {
        monitor.cancel()
    }

    /// Nil while the path is not satisfied. Otherwise the physical
    /// interfaces with their routable addresses, e.g. `en0=192.0.2.7`.
    static func signature(_ path: NWPath) -> String? {
        guard path.status == .satisfied else { return nil }
        let physical: [NWInterface.InterfaceType] = [.wifi, .wiredEthernet, .cellular]
        let names = path.availableInterfaces
            .filter { physical.contains($0.type) }
            .map(\.name)
        let addresses = interfaceAddresses()
        return Set(names).sorted()
            .map { "\($0)=\((addresses[$0] ?? []).sorted().joined(separator: ","))" }
            .joined(separator: ";")
    }

    /// IPv4 and non-link-local IPv6 addresses by interface name.
    private static func interfaceAddresses() -> [String: [String]] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [:] }
        defer { freeifaddrs(head) }
        var result: [String: [String]] = [:]
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let addr = entry.pointee.ifa_addr else { continue }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = socklen_t(family == AF_INET
                ? MemoryLayout<sockaddr_in>.size
                : MemoryLayout<sockaddr_in6>.size)
            guard getnameinfo(addr, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0
            else { continue }
            let text = String(cString: host)
            if text.lowercased().hasPrefix("fe80") { continue }
            result[String(cString: entry.pointee.ifa_name), default: []].append(text)
        }
        return result
    }
}

/// Which path updates count as "the network may be back". The first update
/// is the state at start and never counts; after that, an unsatisfied path
/// becoming satisfied, or a satisfied path whose signature changed.
struct PathRecoveryFilter {
    private var started = false
    private var last: String?

    init() {}

    /// `signature` is nil while the path is not satisfied.
    mutating func update(_ signature: String?) -> Bool {
        defer {
            started = true
            last = signature
        }
        guard started, let signature else { return false }
        return signature != last
    }
}
