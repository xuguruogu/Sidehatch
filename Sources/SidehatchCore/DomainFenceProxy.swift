import Darwin
import Foundation

/// Lightweight detached POSIX thread launcher (`pthread_create`) completely isolated from macOS `libdispatch`
/// (`DispatchQueue.global`) 64-thread root workqueue limits, preventing GCD thread-pool starvation under concurrent blocking I/O.
public enum PosixThread {
    private final class ClosureBox {
        let name: String?
        let body: @Sendable () -> Void

        init(name: String?, body: @escaping @Sendable () -> Void) {
            self.name = name
            self.body = body
        }
    }

    @discardableResult
    public static func detach(
        name: String? = nil,
        stackSize: Int = 512 * 1024,
        _ body: @escaping @Sendable () -> Void
    ) -> Bool {
        var attr = pthread_attr_t()
        guard pthread_attr_init(&attr) == 0 else {
            Thread.detachNewThread {
                autoreleasepool { body() }
            }
            return true
        }
        defer { pthread_attr_destroy(&attr) }
        _ = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED)
        let pageMask = 16383
        let alignedStack = max(Int(PTHREAD_STACK_MIN), (stackSize + pageMask) & ~pageMask)
        _ = pthread_attr_setstacksize(&attr, alignedStack)

        let box = ClosureBox(name: name, body: body)
        let retained = Unmanaged.passRetained(box).toOpaque()
        var tid: pthread_t?
        let rc = pthread_create(
            &tid,
            &attr,
            { rawPtr -> UnsafeMutableRawPointer? in
                let box = Unmanaged<ClosureBox>.fromOpaque(rawPtr).takeRetainedValue()
                if let threadName = box.name, !threadName.isEmpty {
                    let truncated = String(threadName.prefix(62))
                    _ = truncated.withCString { pthread_setname_np($0) }
                }
                autoreleasepool {
                    box.body()
                }
                return nil
            },
            retained
        )
        if rc != 0 {
            Unmanaged<ClosureBox>.fromOpaque(retained).release()
            Thread.detachNewThread {
                autoreleasepool { body() }
            }
        }
        return true
    }
}

/// Ephemeral loopback (`127.0.0.1:<port>`) HTTP & HTTPS `CONNECT` domain-allowlist proxy.
/// Spawned per `proxied-exec` invocation on dedicated lightweight POSIX threads (zero GCD workqueue usage)
/// with single-thread `poll()` full-duplex tunneling and bounded connect/header timeouts.
public final class DomainFenceProxy: @unchecked Sendable {
    public static let maxConcurrentConnectionsPerInstance = 64
    private static let headerReadTimeoutMs: Int32 = 15_000
    private static let upstreamConnectTimeoutMs: Int32 = 10_000
    private static let tunnelIdleTimeoutMs: Int32 = 300_000

    public let allowedHosts: [String]
    public private(set) var port: UInt16 = 0
    private var listenFD: Int32 = -1
    private let stateLock = NSLock()
    private var stopped = false
    private var activeConnections = 0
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
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)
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

        guard Darwin.listen(fd, 64) == 0 else {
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
        let p = self.port

        PosixThread.detach(name: "sh.proxy.accept.\(p)", stackSize: 256 * 1024) { [weak self] in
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

    private func tryAcquireConnectionSlot() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !stopped, activeConnections < Self.maxConcurrentConnectionsPerInstance else {
            return false
        }
        activeConnections += 1
        return true
    }

    private func releaseConnectionSlot() {
        stateLock.lock()
        if activeConnections > 0 {
            activeConnections -= 1
        }
        stateLock.unlock()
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
            _ = Darwin.fcntl(clientFD, F_SETFD, FD_CLOEXEC)
            var noSigPipe: Int32 = 1
            setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            guard tryAcquireConnectionSlot() else {
                Self.writeString(fd: clientFD, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
                Darwin.close(clientFD)
                continue
            }

            let p = self.port
            PosixThread.detach(name: "sh.proxy.conn.\(p)", stackSize: 384 * 1024) { [weak self] in
                guard let self = self else {
                    Darwin.close(clientFD)
                    return
                }
                defer { self.releaseConnectionSlot() }
                self.handleClient(clientFD: clientFD)
            }
        }
    }

    private func readHeaders(fd: Int32) -> Data? {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        let delimiter = Data("\r\n\r\n".utf8)
        let deadline = Date().addingTimeInterval(Double(Self.headerReadTimeoutMs) / 1000.0)

        while data.count < 65536 {
            let remMs = Int32(max(0.0, deadline.timeIntervalSinceNow * 1000.0))
            if remMs <= 0 { return nil }

            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, remMs)
            if ready < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if ready == 0 {
                return nil
            }

            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                break
            }
            if n == 0 { break }
            data.append(buf, count: n)
            if data.range(of: delimiter) != nil {
                return data
            }
        }
        return nil
    }

    private static func writeAll(fd: Int32, bytes: UnsafeRawBufferPointer, timeoutMs: Int32 = 15_000) -> Bool {
        var offset = 0
        guard let base = bytes.baseAddress else { return true }
        while offset < bytes.count {
            let n = Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
            if n < 0 {
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK {
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    if Darwin.poll(&pfd, 1, timeoutMs) > 0 { continue }
                }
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
            if isStopped() { return -1 }
            let sock = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if sock >= 0 {
                _ = Darwin.fcntl(sock, F_SETFD, FD_CLOEXEC)
                var noSigPipe: Int32 = 1
                setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
                var noDelay: Int32 = 1
                setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))

                let origFlags = Darwin.fcntl(sock, F_GETFL, 0)
                if origFlags >= 0 {
                    _ = Darwin.fcntl(sock, F_SETFL, origFlags | O_NONBLOCK)
                }

                let rc = Darwin.connect(sock, info.pointee.ai_addr, info.pointee.ai_addrlen)
                var connected = (rc == 0)
                if !connected && errno == EINPROGRESS {
                    let deadline = Date().addingTimeInterval(Double(Self.upstreamConnectTimeoutMs) / 1000.0)
                    while !isStopped() {
                        let remMs = Int32(max(0.0, deadline.timeIntervalSinceNow * 1000.0))
                        if remMs <= 0 { break }
                        var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
                        let pr = Darwin.poll(&pfd, 1, min(remMs, 500))
                        if pr < 0 {
                            if errno == EINTR { continue }
                            break
                        }
                        if pr > 0 {
                            var soErr: Int32 = 0
                            var soLen = socklen_t(MemoryLayout<Int32>.size)
                            if getsockopt(sock, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 && soErr == 0 {
                                connected = true
                            }
                            break
                        }
                    }
                }

                if connected {
                    if origFlags >= 0 {
                        _ = Darwin.fcntl(sock, F_SETFL, origFlags)
                    }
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
            pumpBidirectional(fdA: clientFD, fdB: upstreamFD)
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
            pumpBidirectional(fdA: clientFD, fdB: upstreamFD)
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

    /// Single-thread non-blocking `poll()` full-duplex relay (`0` extra threads spawned per tunnel).
    private func pumpBidirectional(fdA: Int32, fdB: Int32) {
        defer {
            Darwin.close(fdA)
            Darwin.close(fdB)
        }

        let flagsA = Darwin.fcntl(fdA, F_GETFL, 0)
        if flagsA >= 0 { _ = Darwin.fcntl(fdA, F_SETFL, flagsA | O_NONBLOCK) }
        let flagsB = Darwin.fcntl(fdB, F_GETFL, 0)
        if flagsB >= 0 { _ = Darwin.fcntl(fdB, F_SETFL, flagsB | O_NONBLOCK) }

        let maxBuf = 65536
        var scratch = [UInt8](repeating: 0, count: 32768)
        var bufAtoB = Data()
        var offAtoB = 0
        var bufBtoA = Data()
        var offBtoA = 0

        var eofA = false
        var eofB = false
        var shutWrA = false
        var shutWrB = false
        var brokenWriteA = false
        var brokenWriteB = false
        var lastActivity = Date()

        func flushBuffer(_ buf: inout Data, offset: inout Int, to dstFD: Int32, broken: inout Bool) {
            guard !broken, offset < buf.count else {
                if broken {
                    buf.removeAll(keepingCapacity: true)
                    offset = 0
                }
                return
            }
            buf.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                while offset < raw.count {
                    let w = Darwin.write(dstFD, base.advanced(by: offset), raw.count - offset)
                    if w > 0 {
                        offset += w
                        lastActivity = Date()
                    } else if w < 0 && errno == EINTR {
                        continue
                    } else if w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break
                    } else {
                        broken = true
                        break
                    }
                }
            }
            if broken || offset >= buf.count {
                buf.removeAll(keepingCapacity: true)
                offset = 0
            } else if offset >= 16384 {
                buf.removeFirst(offset)
                offset = 0
            }
        }

        func drainReadable(from srcFD: Int32, into buf: inout Data, offset: Int, eof: inout Bool) {
            while !eof && (buf.count - offset) < maxBuf {
                let n = Darwin.read(srcFD, &scratch, scratch.count)
                if n > 0 {
                    buf.append(scratch, count: n)
                    lastActivity = Date()
                } else if n == 0 {
                    eof = true
                    break
                } else {
                    let err = errno
                    if err == EINTR { continue }
                    if err == EAGAIN || err == EWOULDBLOCK { break }
                    eof = true
                    break
                }
            }
        }

        while !isStopped() {
            if !brokenWriteB && offsetLess(offAtoB, bufAtoB.count) {
                flushBuffer(&bufAtoB, offset: &offAtoB, to: fdB, broken: &brokenWriteB)
            }
            if !brokenWriteA && offsetLess(offBtoA, bufBtoA.count) {
                flushBuffer(&bufBtoA, offset: &offBtoA, to: fdA, broken: &brokenWriteA)
            }

            if (eofA || brokenWriteB) && offAtoB >= bufAtoB.count && !shutWrB {
                bufAtoB.removeAll(keepingCapacity: false)
                offAtoB = 0
                Darwin.shutdown(fdB, SHUT_WR)
                shutWrB = true
            }
            if (eofB || brokenWriteA) && offBtoA >= bufBtoA.count && !shutWrA {
                bufBtoA.removeAll(keepingCapacity: false)
                offBtoA = 0
                Darwin.shutdown(fdA, SHUT_WR)
                shutWrA = true
            }

            let doneAtoB = shutWrB || brokenWriteB
            let doneBtoA = shutWrA || brokenWriteA
            if doneAtoB && doneBtoA {
                break
            }

            if Date().timeIntervalSince(lastActivity) * 1000.0 >= Double(Self.tunnelIdleTimeoutMs) {
                break
            }

            var evA: Int16 = 0
            var evB: Int16 = 0
            if !eofA && !brokenWriteB && (bufAtoB.count - offAtoB) < maxBuf {
                evA |= Int16(POLLIN)
            }
            if !brokenWriteA && offBtoA < bufBtoA.count {
                evA |= Int16(POLLOUT)
            }
            if !eofB && !brokenWriteA && (bufBtoA.count - offBtoA) < maxBuf {
                evB |= Int16(POLLIN)
            }
            if !brokenWriteB && offAtoB < bufAtoB.count {
                evB |= Int16(POLLOUT)
            }

            if evA == 0 && evB == 0 {
                break
            }

            var pfds = [
                pollfd(fd: fdA, events: evA, revents: 0),
                pollfd(fd: fdB, events: evB, revents: 0)
            ]
            let ready = Darwin.poll(&pfds, 2, 1000)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 {
                continue
            }

            let revA = pfds[0].revents
            let revB = pfds[1].revents

            if (revA & Int16(POLLNVAL)) != 0 || (revB & Int16(POLLNVAL)) != 0 {
                break
            }
            if (revA & Int16(POLLIN | POLLHUP | POLLERR)) != 0 && !eofA && !brokenWriteB {
                drainReadable(from: fdA, into: &bufAtoB, offset: offAtoB, eof: &eofA)
                flushBuffer(&bufAtoB, offset: &offAtoB, to: fdB, broken: &brokenWriteB)
            }
            if (revB & Int16(POLLIN | POLLHUP | POLLERR)) != 0 && !eofB && !brokenWriteA {
                drainReadable(from: fdB, into: &bufBtoA, offset: offBtoA, eof: &eofB)
                flushBuffer(&bufBtoA, offset: &offBtoA, to: fdA, broken: &brokenWriteA)
            }
            if (revA & Int16(POLLOUT)) != 0 && offBtoA < bufBtoA.count {
                flushBuffer(&bufBtoA, offset: &offBtoA, to: fdA, broken: &brokenWriteA)
            }
            if (revB & Int16(POLLOUT)) != 0 && offAtoB < bufAtoB.count {
                flushBuffer(&bufAtoB, offset: &offAtoB, to: fdB, broken: &brokenWriteB)
            }
        }
    }

    @inline(__always)
    private func offsetLess(_ a: Int, _ b: Int) -> Bool {
        a < b
    }
}
