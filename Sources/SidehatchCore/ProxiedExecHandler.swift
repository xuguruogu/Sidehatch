import Foundation

extension ExecutionEngine {
    func handleProxiedExec(_ req: ExecRequestPayload, cwd: String?, timeout: Double) -> AirlockResponse {
        let started = Date()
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
            return AirlockResponse(
                ok: false,
                exitCode: 2,
                stderr: "Sidehatch exec: '\(targetFileToVerify)' is not covered by any registered proxied-exec profile.\n"
            )
        }
        guard profile.enabled else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec: profile '\(profile.id)' is disabled in the menu bar.\n")
        }

        let fileName = URL(fileURLWithPath: targetFileToVerify).lastPathComponent
        if profile.blockedFilenames.contains(fileName) {
            recordAudit(AuditEntry(profileId: profile.id, tier: .write, allowed: false, durationMs: 0, summary: fileName, reason: "Blocked filename"))
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec: '\(fileName)' is blocked by profile policy.\n")
        }

        let inAllowedDir = profile.allowedDirectories.contains { PathUtils.isInsideDirectory(targetFileToVerify, directory: $0, homeDir: home) }
        let inAllowedExec = profile.allowedExecutables.contains { PathUtils.canonicalPath($0, homeDir: home) == targetFileToVerify }
        guard inAllowedDir || inAllowedExec else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec: '\(targetFileToVerify)' is outside profile '\(profile.id)' allowed paths.\n")
        }

        if let trustErr = ProcessRunner.verifyOwnerAndPermissions(path: targetFileToVerify) {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch exec security check failed: \(trustErr)\n")
        }

        let tier = ProcessRunner.classifyExecTier(fileName: fileName, args: req.args, writeKeywords: profile.writeKeywords)
        let shortArgs = req.args.prefix(5).joined(separator: " ")
        let summary = "\(fileName) \(shortArgs)".trimmingCharacters(in: .whitespaces)

        let writeAuth = authorizeWriteIfNeeded(tier: tier, profile: profile, summary: summary, cwd: cwd)
        if !writeAuth.ok {
            recordAudit(AuditEntry(profileId: profile.id, tier: tier, allowed: false, durationMs: 0, summary: summary, reason: writeAuth.error))
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: \(writeAuth.error ?? "write locked")\n")
        }

        var childEnv = ProcessRunner.buildHostEnvironment(envFiles: profile.envFiles)
        for (envKey, secretName) in profile.envSecrets {
            if let val = (try? policyStore.getStringSecret(secretName)) ?? nil, !val.isEmpty {
                childEnv[envKey] = val
            }
        }

        var activeProxy: DomainFenceProxy?
        if profile.enforceChildSandbox {
            let profileIdCopy = profile.id
            do {
                let proxy = try DomainFenceProxy(allowedHosts: profile.allowedHosts) { [weak self] blockedHost in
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
                }
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch failed to start domain fence proxy: \(error)\n")
            }
        }
        defer { activeProxy?.stop() }

        let actualBin = pythonScriptArg != nil ? ProcessRunner.resolveSystemTool("python3") : targetFileToVerify
        let res = ProcessRunner.runSubprocess(
            executable: actualBin,
            args: req.args,
            cwd: cwd ?? home,
            env: childEnv,
            timeout: timeout
        )
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        recordAudit(AuditEntry(profileId: profile.id, tier: tier, allowed: res.exitCode == 0, durationMs: elapsed, summary: summary))
        return res
    }
}
