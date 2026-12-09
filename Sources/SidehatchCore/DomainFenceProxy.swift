import Darwin
import Foundation

/// Ephemeral loopback (`127.0.0.1:<port>`) HTTP & HTTPS `CONNECT` domain-allowlist proxy.
/// Spawned per `proxied-exec` invocation so unmodified Python/Node/Go/curl scripts honor
/// `HTTPS_PROXY` / `HTTP_PROXY` while blocking outbound traffic to any non-whitelisted host.
public final class DomainFenceProxy: @unchecked Sendable {
    public let allowedHosts: [String]
    public private(set) var port: UInt16 = 0
    private var listenFD: Int32 = -1
    private let stateLock = NSLock()
    private var stopped = false
    private let onBlockedHost: (@Sendable (String) -> Void)?

    public init(allowedHosts: [String], onBlockedHost: (@Sendable (String) -> Void)? = nil) throws {
        self.allowedHosts = allowedHosts
        self.onBlockedHost = onBlockedHost
        try startListening()
    }

    deinit {
        stop()
    }

    private func startListening() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        guard Darwin.listen(fd, 32) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        var boundAddr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        guard nameRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }

        self.listenFD = fd
        self.port = UInt16(bigEndian: boundAddr.sin_port)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop(serverFD: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        let fd = listenFD
        listenFD = -1
        stateLock.unlock()

        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }

    private func acceptLoop(serverFD: Int32) {
        while !isStopped() {
            var clientAddr = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.accept(serverFD, $0, &len)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }
            var noSigPipe: Int32 = 1
            setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else {
                    Darwin.close(clientFD)
                    return
                }
                self.handleClient(clientFD: clientFD)
            }
        }
    }

    private func readHeaders(fd: Int32) -> Data? {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        let delimiter = Data("\r\n\r\n".utf8)

        while data.count < 65536 {
            let n = Darwin.read(fd, &buf, buf.count)
            if n <= 0 { break }
            data.append(buf, count: n)
            if data.range(of: delimiter) != nil {
                return data
            }
        }
        return nil
    }

    private static func writeAll(fd: Int32, bytes: UnsafeRawBufferPointer) -> Bool {
        var offset = 0
        guard let base = bytes.baseAddress else { return true }
        while offset < bytes.count {
            let n = Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            if n == 0 { return false }
            offset += n
        }
        return true
    }

    private static func writeString(fd: Int32, _ text: String) {
        let utf8 = Array(text.utf8)
        utf8.withUnsafeBytes { _ = writeAll(fd: fd, bytes: $0) }
    }

    private func connectUpstream(host: String, port: UInt16) -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &res)
        guard status == 0, let head = res else { return -1 }
        defer { freeaddrinfo(head) }

        var cur: UnsafeMutablePointer<addrinfo>? = head
        while let info = cur {
            let sock = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if sock >= 0 {
                var noSigPipe: Int32 = 1
                setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
                if Darwin.connect(sock, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    return sock
                }
                Darwin.close(sock)
            }
            cur = info.pointee.ai_next
        }
        return -1
    }

    private func handleClient(clientFD: Int32) {
        guard let headerPacket = readHeaders(fd: clientFD),
              let delimiterRange = headerPacket.range(of: Data("\r\n\r\n".utf8)),
              let headerText = String(data: headerPacket[..<delimiterRange.lowerBound], encoding: .utf8) else {
            Darwin.close(clientFD)
            return
        }

        let leftover = Data(headerPacket[delimiterRange.upperBound...])
        let lines = headerText.components(separatedBy: "\r\n")
        guard let firstLine = lines.first else {
            Darwin.close(clientFD)
            return
        }
        let parts = firstLine.split(separator: " ", maxSplits: 2).map(String.init)
        guard parts.count >= 2 else {
            Darwin.close(clientFD)
            return
        }

        let method = parts[0].uppercased()
        let target = parts[1]

        if method == "CONNECT" {
            let hostPort = Self.splitHostPort(target, defaultPort: 443)
            guard HostMatcher.matches(host: hostPort.host, patterns: allowedHosts) else {
                onBlockedHost?(hostPort.host)
                Self.writeString(fd: clientFD, "HTTP/1.1 403 Forbidden\r\nContent-Length: 31\r\nConnection: close\r\n\r\nSidehatch blocked target host.\n")
                Darwin.close(clientFD)
                return
            }

            let upstreamFD = connectUpstream(host: hostPort.host, port: hostPort.port)
            guard upstreamFD >= 0 else {
                Self.writeString(fd: clientFD, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                Darwin.close(clientFD)
                return
            }

            Self.writeString(fd: clientFD, "HTTP/1.1 200 Connection Established\r\n\r\n")
            if !leftover.isEmpty {
                leftover.withUnsafeBytes { _ = Self.writeAll(fd: upstreamFD, bytes: $0) }
            }
            Self.pumpBidirectional(fdA: clientFD, fdB: upstreamFD)
        } else if let parsed = Self.parsePlainHTTPProxyTarget(target) {
            guard HostMatcher.matches(host: parsed.host, patterns: allowedHosts) else {
                onBlockedHost?(parsed.host)
                Self.writeString(fd: clientFD, "HTTP/1.1 403 Forbidden\r\nContent-Length: 31\r\nConnection: close\r\n\r\nSidehatch blocked target host.\n")
                Darwin.close(clientFD)
                return
            }

            let upstreamFD = connectUpstream(host: parsed.host, port: parsed.port)
            guard upstreamFD >= 0 else {
                Self.writeString(fd: clientFD, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                Darwin.close(clientFD)
                return
            }

            let httpVer = parts.count >= 3 ? parts[2] : "HTTP/1.1"
            var rebuilt = "\(method) \(parsed.originForm) \(httpVer)\r\n"
            for line in lines.dropFirst() {
                let lower = line.lowercased()
                if lower.hasPrefix("proxy-connection:") || lower.hasPrefix("connection:") { continue }
                rebuilt += line + "\r\n"
            }
            rebuilt += "Connection: close\r\n\r\n"
            Self.writeString(fd: upstreamFD, rebuilt)
            if !leftover.isEmpty {
                leftover.withUnsafeBytes { _ = Self.writeAll(fd: upstreamFD, bytes: $0) }
            }
            Self.pumpBidirectional(fdA: clientFD, fdB: upstreamFD)
        } else {
            Self.writeString(fd: clientFD, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            Darwin.close(clientFD)
        }
    }

    /// Parses an RFC 9112 absolute-form HTTP proxy request-target while preserving trailing slashes
    /// and percent-encoded path/query bytes verbatim (Foundation `URL.path` strips trailing slashes
    /// and decodes `%2F`, breaking Django/DRF `APPEND_SLASH` endpoints and encoded project paths).
    public static func parsePlainHTTPProxyTarget(_ target: String) -> (host: String, port: UInt16, originForm: String)? {
        guard let comps = URLComponents(string: target),
              let scheme = comps.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = comps.host, !host.isEmpty else {
            return nil
        }
        let defaultPort: UInt16 = (scheme == "https") ? 443 : 80
        let port: UInt16
        if let explicitPort = comps.port {
            guard explicitPort > 0 && explicitPort <= 65535 else { return nil }
            port = UInt16(explicitPort)
        } else {
            port = defaultPort
        }
        let rawPath = comps.percentEncodedPath
        var originForm = rawPath.isEmpty ? "/" : rawPath
        if let q = comps.percentEncodedQuery {
            originForm += "?" + q
        }
        return (host: host, port: port, originForm: originForm)
    }

    private static func splitHostPort(_ raw: String, defaultPort: UInt16) -> (host: String, port: UInt16) {
        if raw.hasPrefix("["), let close = raw.firstIndex(of: "]") {
            let host = String(raw[raw.index(after: raw.startIndex)..<close])
            let rest = raw[raw.index(after: close)...]
            if rest.hasPrefix(":"), let p = UInt16(rest.dropFirst()) {
                return (host, p)
            }
            return (host, defaultPort)
        }
        if let colon = raw.lastIndex(of: ":"), let p = UInt16(raw[raw.index(after: colon)...]) {
            return (String(raw[..<colon]), p)
        }
        return (raw, defaultPort)
    }

    private static func pumpOneWay(from src: Int32, to dst: Int32) {
        var buf = [UInt8](repeating: 0, count: 32768)
        while true {
            let n = Darwin.read(src, &buf, buf.count)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                break
            }
            let ok = buf.withUnsafeBytes { raw in
                writeAll(fd: dst, bytes: UnsafeRawBufferPointer(rebasing: raw[..<n]))
            }
            if !ok { break }
        }
        Darwin.shutdown(dst, SHUT_WR)
    }

    private static func pumpBidirectional(fdA: Int32, fdB: Int32) {
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            pumpOneWay(from: fdA, to: fdB)
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            pumpOneWay(from: fdB, to: fdA)
            group.leave()
        }
        group.wait()
        Darwin.close(fdA)
        Darwin.close(fdB)
    }
}
