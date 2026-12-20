import Foundation

struct PreparedAuthorizedExec: Sendable {
    let profile: CapabilityProfile
    let tier: AccessTier
    let summary: String
    let actualBin: String
    let args: [String]
    let safeExecCwd: String
    let baseChildEnv: [String: String]
}

extension ExecutionEngine {
    func prepareAuthorizedExec(_ req: ExecRequestPayload, cwd: String?) -> Result<PreparedAuthorizedExec, AirlockResponse> {
        let home = PathUtils.realUserHome()
        let snapshot = currentPolicySnapshot()

        let resolvedExec = PathUtils.canonicalPath(req.executable, homeDir: home)
        let execBasename = URL(fileURLWithPath: resolvedExec).lastPathComponent
        var targetFileToVerify = resolvedExec
        var pythonScriptArg: String?

        if execBasename == "python3" || execBasename == "python" {
            if let scriptArg = ProcessRunner.extractPythonScriptPath(args: req.args, cwd: cwd ?? home) {
                pythonScriptArg = scriptArg
                targetFileToVerify = scriptArg
            }
        }

        let candidateProfiles = snapshot.profiles.filter { prof in
            guard prof.kind == .proxiedExec else { return false }
            if let explicit = req.profileId, !explicit.isEmpty {
                return prof.id == explicit
            }
            if let script = pythonScriptArg {
                return prof.allowedDirectories.contains { PathUtils.isInsideDirectory(script, directory: $0, homeDir: home) }
            }
            return prof.allowedExecutables.contains { PathUtils.canonicalPath($0, homeDir: home) == resolvedExec }
                || prof.allowedDirectories.contains { PathUtils.isInsideDirectory(resolvedExec, directory: $0, homeDir: home) }
        }

        guard let profile = candidateProfiles.first else {
            return .failure(
                AirlockResponse(
                    ok: false,
                    exitCode: 2,
                    stderr: "Sidehatch exec: '\(targetFileToVerify)' is not covered by any registered proxied-exec profile.\n"
                )
            )
        }
        guard profile.enabled else {
            return .failure(
                AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec: profile '\(profile.id)' is disabled in the menu bar.\n")
            )
        }

        let fileName = URL(fileURLWithPath: targetFileToVerify).lastPathComponent
        if profile.blockedFilenames.contains(fileName) {
            recordAudit(AuditEntry(profileId: profile.id, tier: .write, allowed: false, durationMs: 0, summary: fileName, reason: "Blocked filename"))
            return .failure(
                AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec: '\(fileName)' is blocked by profile policy.\n")
            )
        }

        let inAllowedDir = profile.allowedDirectories.contains { PathUtils.isInsideDirectory(targetFileToVerify, directory: $0, homeDir: home) }
        let inAllowedExec = profile.allowedExecutables.contains { PathUtils.canonicalPath($0, homeDir: home) == targetFileToVerify }
        guard inAllowedDir || inAllowedExec else {
            return .failure(
                AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec: '\(targetFileToVerify)' is outside profile '\(profile.id)' allowed paths.\n")
            )
        }

        if let trustErr = ProcessRunner.verifyOwnerAndPermissions(path: targetFileToVerify) {
            return .failure(
                AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec security check failed: \(trustErr)\n")
            )
        }

        let tier = ProcessRunner.classifyExecTier(fileName: fileName, args: req.args, writeKeywords: profile.writeKeywords)
        let shortArgs = req.args.prefix(5).joined(separator: " ")
        let summary = "\(fileName) \(shortArgs)".trimmingCharacters(in: .whitespaces)

        let writeAuth = authorizeWriteIfNeeded(tier: tier, profile: profile, summary: summary, cwd: cwd)
        if !writeAuth.ok {
            recordAudit(AuditEntry(profileId: profile.id, tier: tier, allowed: false, durationMs: 0, summary: summary, reason: writeAuth.error))
            return .failure(
                AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: \(writeAuth.error ?? "write locked")\n")
            )
        }

        var childEnv = ProcessRunner.buildHostEnvironment(envFiles: profile.envFiles)
        for (envKey, secretName) in profile.envSecrets {
            if let val = (try? policyStore.getStringSecret(secretName)) ?? nil, !val.isEmpty {
                childEnv[envKey] = val
            }
        }

        let actualBin = pythonScriptArg != nil ? ProcessRunner.resolveSystemTool("python3") : targetFileToVerify
        let safeExecCwd = Self.selectExecWorkingDirectory(
            requestedCwd: cwd,
            args: req.args,
            scriptPath: pythonScriptArg,
            fallbackDir: layout.baseDir.path,
            homeDir: home
        )
        return .success(
            PreparedAuthorizedExec(
                profile: profile,
                tier: tier,
                summary: summary,
                actualBin: actualBin,
                args: req.args,
                safeExecCwd: safeExecCwd,
                baseChildEnv: childEnv
            )
        )
    }

    func executePreparedExec(
        _ prepared: PreparedAuthorizedExec,
        timeout: Double,
        liveStream: ProcessRunner.LiveStreamConfig? = nil,
        watchClientPID: pid_t? = nil,
        onSpawned: (@Sendable (pid_t) -> Void)? = nil
    ) -> AirlockResponse {
        let started = Date()
        var childEnv = prepared.baseChildEnv
        let profile = prepared.profile

        final class BlockedHostDeduplicator: @unchecked Sendable {
            private let lock = NSLock()
            private var seen: Set<String> = []

            func shouldRecord(_ host: String) -> Bool {
                let key = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !key.isEmpty else { return false }
                lock.lock()
                defer { lock.unlock() }
                return seen.insert(key).inserted
            }
        }

        var activeProxy: DomainFenceProxy?
        if profile.enforceChildSandbox {
            let profileIdCopy = profile.id
            let dedup = BlockedHostDeduplicator()
            do {
                let proxy = try DomainFenceProxy(allowedHosts: profile.allowedHosts) { [weak self] blockedHost in
                    guard dedup.shouldRecord(blockedHost) else { return }
                    self?.recordAudit(
                        AuditEntry(
                            profileId: profileIdCopy,
                            tier: .read,
                            allowed: false,
                            durationMs: 0,
                            summary: "CONNECT \(blockedHost)",
                            reason: "Outbound host blocked by domain fence"
                        )
                    )
                }
                activeProxy = proxy
                var comps = URLComponents()
                comps.scheme = "http"
                comps.host = "localhost"
                comps.port = Int(proxy.port)
                if let proxyEndpoint = comps.string {
                    for proto in ["HTTPS", "HTTP"] {
                        let key = "\(proto)_" + "PROXY"
                        childEnv[key] = proxyEndpoint
                        childEnv[key.lowercased()] = proxyEndpoint
                    }
                    let existingNoProxy = childEnv["NO_PROXY"] ?? childEnv["no_proxy"] ?? ""
                    var entries = existingNoProxy
                        .split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespaces) }
                        .filter { !$0.isEmpty }
                    for loopHost in ["localhost", "127.0.0.1", "::1"] where !entries.contains(loopHost) {
                        entries.append(loopHost)
                    }
                    let mergedNoProxy = entries.joined(separator: ",")
                    childEnv["NO_PROXY"] = mergedNoProxy
                    childEnv["no_proxy"] = mergedNoProxy
                }
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch failed to start domain fence proxy: \(error)\n")
            }
        }
        defer { activeProxy?.stop() }

        let res = ProcessRunner.runSubprocess(
            executable: prepared.actualBin,
            args: prepared.args,
            cwd: prepared.safeExecCwd,
            env: childEnv,
            timeout: timeout,
            liveStream: liveStream,
            watchClientPID: watchClientPID,
            onSpawned: onSpawned
        )
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        let isTimeout = res.exitCode == 124
        let excerpt = res.exitCode == 0 ? nil : ProcessRunner.extractErrorExcerpt(stderr: res.stderr, stdout: res.stdout)
        recordAudit(
            AuditEntry(
                profileId: profile.id,
                tier: prepared.tier,
                allowed: true,
                durationMs: elapsed,
                summary: prepared.summary,
                exitCode: res.exitCode,
                timedOut: isTimeout,
                errorExcerpt: excerpt
            )
        )
        return res
    }

    func handleProxiedExec(
        _ req: ExecRequestPayload,
        cwd: String?,
        timeout: Double,
        liveStream: ProcessRunner.LiveStreamConfig? = nil,
        watchClientPID: pid_t? = nil
    ) -> AirlockResponse {
        switch prepareAuthorizedExec(req, cwd: cwd) {
        case .failure(let errResp):
            return errResp
        case .success(let prepared):
            return executePreparedExec(prepared, timeout: timeout, liveStream: liveStream, watchClientPID: watchClientPID)
        }
    }

    /// Avoid setting subprocess CWD inside macOS TCC-protected folders (`~/Documents`, `~/Desktop`, `~/Downloads`)
    /// when executing standalone scripts/CLIs (e.g. under `~/.agents/skills/...`) whose arguments do not use relative paths.
    private static func selectExecWorkingDirectory(
        requestedCwd: String?,
        args: [String],
        scriptPath: String?,
        fallbackDir: String,
        homeDir: String
    ) -> String {
        guard let reqCwd = requestedCwd, !reqCwd.isEmpty else {
            return fallbackDir
        }
        if !PathUtils.isInsideTCCProtectedHomeFolder(reqCwd, homeDir: homeDir) {
            return reqCwd
        }
        if let script = scriptPath, PathUtils.isInsideTCCProtectedHomeFolder(script, homeDir: homeDir) {
            return reqCwd
        }
        let needsCallerCwd = args.contains { tok in
            guard !tok.isEmpty, !tok.hasPrefix("-"), !tok.hasPrefix("/"), !tok.hasPrefix("~") else {
                return false
            }
            return tok.contains("/") || tok.hasPrefix(".")
        }
        return needsCallerCwd ? reqCwd : fallbackDir
    }
}
