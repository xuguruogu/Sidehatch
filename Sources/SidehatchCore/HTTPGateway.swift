import Foundation

private final class RedirectHostGuard: NSObject, URLSessionTaskDelegate {
    let allowedHosts: [String]
    let customHeaderName: String?

    init(allowedHosts: [String], customHeaderName: String?) {
        self.allowedHosts = allowedHosts
        self.customHeaderName = customHeaderName
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let host = request.url?.host, HostMatcher.matches(host: host, patterns: allowedHosts) else {
            completionHandler(nil)
            return
        }
        var updated = request
        if request.url?.host?.lowercased() != task.originalRequest?.url?.host?.lowercased(),
           let header = customHeaderName {
            updated.setValue(nil, forHTTPHeaderField: header)
        }
        completionHandler(updated)
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        handleChallenge(challenge, completionHandler: completionHandler)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        handleChallenge(challenge, completionHandler: completionHandler)
    }

    private func handleChallenge(
        _ challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        // Decline optional TLS client-certificate requests so CFNetwork never scans system/corporate
        // keychains (such as tools.keychain) or prompts for private-key access on REST API calls.
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodClientCertificate {
            completionHandler(.useCredential, nil)
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

public enum HTTPGateway {
    public static func classifyTier(method: String, urlPath: String, readPostPatterns: [String]) -> AccessTier {
        let upper = method.uppercased()
        if ["GET", "HEAD", "OPTIONS"].contains(upper) {
            return .read
        }
        if upper == "POST" && readPostPatterns.contains(where: { HostMatcher.globMatch(text: urlPath, pattern: $0) }) {
            return .read
        }
        return .write
    }

    private static func executeOnce(
        request: URLRequest,
        allowedHosts: [String],
        customHeaderName: String?,
        bypassSystemProxy: Bool
    ) -> (data: Data?, response: HTTPURLResponse?, error: Error?) {
        let cfg = URLSessionConfiguration.ephemeral
        if bypassSystemProxy {
            cfg.connectionProxyDictionary = [:]
        }
        let guardDelegate = RedirectHostGuard(allowedHosts: allowedHosts, customHeaderName: customHeaderName)
        let session = URLSession(configuration: cfg, delegate: guardDelegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        let sem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var responseData: Data?
        nonisolated(unsafe) var httpResp: HTTPURLResponse?
        nonisolated(unsafe) var reqError: Error?

        session.dataTask(with: request) { data, resp, err in
            responseData = data
            httpResp = resp as? HTTPURLResponse
            reqError = err
            sem.signal()
        }.resume()
        sem.wait()
        return (responseData, httpResp, reqError)
    }

    public static func perform(
        url: URL,
        method: String,
        headers: [String: String],
        authHeader: (name: String, value: String)?,
        body: String?,
        outputURL: URL?,
        allowedHosts: [String],
        timeout: Double
    ) -> (response: AirlockResponse, statusCode: Int) {
        let clampedTimeout = max(5.0, min(600.0, timeout))
        let deadline = Date().addingTimeInterval(clampedTimeout)
        var req = URLRequest(url: url, timeoutInterval: clampedTimeout)
        req.httpMethod = method.uppercased()
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        if let body = body {
            req.httpBody = body.data(using: .utf8)
            if req.value(forHTTPHeaderField: "Content-Type") == nil {
                req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            }
        }
        if let auth = authHeader {
            req.setValue(auth.value, forHTTPHeaderField: auth.name)
        }

        // First try using standard system settings; only retry direct on fast proxy/TLS connect failures
        // (never double-wait when the first attempt already hit a timeout).
        var attempt = executeOnce(request: req, allowedHosts: allowedHosts, customHeaderName: authHeader?.name, bypassSystemProxy: false)
        if let firstErr = attempt.error as NSError? {
            let isTimedOut = (firstErr.domain == NSURLErrorDomain && firstErr.code == NSURLErrorTimedOut)
            let remaining = deadline.timeIntervalSinceNow
            if !isTimedOut && remaining >= 2.0 {
                var retryReq = req
                retryReq.timeoutInterval = max(2.0, remaining)
                let directAttempt = executeOnce(request: retryReq, allowedHosts: allowedHosts, customHeaderName: authHeader?.name, bypassSystemProxy: true)
                if directAttempt.error == nil || directAttempt.response != nil {
                    attempt = directAttempt
                }
            }
        }

        if let err = attempt.error {
            return (AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch http failed: \(err.localizedDescription)\n"), 0)
        }

        let status = attempt.response?.statusCode ?? 0
        let ok = (200..<300).contains(status)
        let payload = attempt.data ?? Data()

        if let outURL = outputURL {
            guard ok else {
                let errBody = String(data: payload.prefix(4096), encoding: .utf8) ?? ""
                return (AirlockResponse(ok: false, exitCode: 1, stderr: "HTTP \(status): \(errBody)\n"), status)
            }
            do {
                try FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try payload.write(to: outURL, options: .atomic)
                let meta: [String: Any] = ["output": outURL.path, "size_bytes": payload.count, "status": status]
                let json = (try? JSONSerialization.data(withJSONObject: meta, options: [.prettyPrinted, .sortedKeys]))
                    .flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
                return (AirlockResponse(ok: true, exitCode: 0, stdout: json + "\n"), status)
            } catch {
                return (AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch failed writing output file: \(error)\n"), status)
            }
        }

        let bodyStr = String(data: payload, encoding: .utf8) ?? "<binary \(payload.count) bytes>"
        let truncated = ProcessRunner.truncate(bodyStr)
        if ok {
            return (AirlockResponse(ok: true, exitCode: 0, stdout: truncated + (truncated.hasSuffix("\n") ? "" : "\n")), status)
        }
        return (AirlockResponse(ok: false, exitCode: 1, stderr: "HTTP \(status): \(truncated)\n"), status)
    }
}
