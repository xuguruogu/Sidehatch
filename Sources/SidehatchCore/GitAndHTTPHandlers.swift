import Foundation

extension ExecutionEngine {
    func handleGit(args rawArgs: [String], cwd: String?, timeout: Double, liveStream: ProcessRunner.LiveStreamConfig? = nil) -> AirlockResponse {
        let started = Date()
        var idx = 0
        var explicitRepo: String?
        while idx < rawArgs.count {
            let tok = rawArgs[idx]
            if tok == "-C" {
                guard idx + 1 < rawArgs.count else {
                    return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: -C requires a directory.\n")
                }
                explicitRepo = rawArgs[idx + 1]
                idx += 2
                continue
            }
            if tok.hasPrefix("-C") && tok.count > 2 {
                explicitRepo = String(tok.dropFirst(2))
                idx += 1
                continue
            }
            break
        }

        guard idx < rawArgs.count else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: missing subcommand.\n")
        }

        let subcmd = rawArgs[idx]
        let subArgs = Array(rawArgs[(idx + 1)...])
        let parseRes = ProcessRunner.parseAndValidateGitFlags(subcmd: subcmd, subArgs: subArgs)
        guard let positionals = parseRes.positionals else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: \(parseRes.error ?? "disallowed flag")\n")
        }

        let tier: AccessTier
        if Self.allowedGitReadSubcommands.contains(subcmd) {
            tier = .read
        } else if Self.allowedGitWriteSubcommands.contains(subcmd) {
            tier = .write
        } else if subcmd == "submodule" {
            let action = positionals.first ?? "status"
            if action == "status" {
                tier = .read
            } else if action == "update" || action == "sync" {
                tier = .write
            } else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git submodule: action '\(action)' is not whitelisted.\n")
            }
        } else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: subcommand '\(subcmd)' is not whitelisted for remote proxy.\n")
        }

        let baseDir = PathUtils.expandTilde(explicitRepo ?? cwd ?? PathUtils.realUserHome())
        let gitProfiles = currentPolicySnapshot().profiles.filter { $0.enabled && $0.kind == .git }
        guard !gitProfiles.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: no enabled 'git' profile found.\n")
        }

        var requiredHosts: [String] = []
        if subcmd == "clone" {
            guard let url = positionals.first, let host = HostMatcher.extractGitHost(url) else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git clone: requires a valid HTTPS or SSH remote URL.\n")
            }
            requiredHosts = [host]
        } else {
            let remotes = ProcessRunner.readGitRemotes(repoDir: baseDir)
            if subcmd == "submodule" {
                let subURLs = ProcessRunner.readSubmoduleURLs(repoDir: baseDir)
                for u in subURLs {
                    guard let h = HostMatcher.extractGitHost(u) else {
                        return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git submodule: invalid submodule URL '\(u)'.\n")
                    }
                    requiredHosts.append(h)
                }
                if requiredHosts.isEmpty, let originURLs = remotes["origin"] {
                    requiredHosts = originURLs.compactMap { HostMatcher.extractGitHost($0) }
                }
            } else if subArgs.contains("--all") {
                for (_, urls) in remotes {
                    for u in urls {
                        guard let h = HostMatcher.extractGitHost(u) else {
                            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: unrecognized remote URL '\(u)'.\n")
                        }
                        requiredHosts.append(h)
                    }
                }
            } else {
                let spec = positionals.first ?? ProcessRunner.defaultBranchRemote(repoDir: baseDir)
                if let urls = remotes[spec], !urls.isEmpty {
                    for u in urls {
                        guard let h = HostMatcher.extractGitHost(u) else {
                            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: non-network or invalid remote URL '\(u)'.\n")
                        }
                        requiredHosts.append(h)
                    }
                } else if let directHost = HostMatcher.extractGitHost(spec) {
                    requiredHosts = [directHost]
                } else {
                    return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: unknown remote '\(spec)' in \(baseDir).\n")
                }
            }
        }

        guard !requiredHosts.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: could not verify target remote host in \(baseDir).\n")
        }

        let isInternalRelayPath = PathUtils.isInsideDirectory(baseDir, directory: layout.baseDir.path)
        guard let matchedProfile = gitProfiles.first(where: { prof in
            let hostsOK = requiredHosts.allSatisfy { HostMatcher.matches(host: $0, patterns: prof.allowedHosts) }
            let pathOK = isInternalRelayPath || PathUtils.isSafeWorkspacePath(baseDir, allowedRoots: prof.workspaceRoots).ok
            return hostsOK && pathOK
        }) else {
            let summary = "git \(subcmd) (\(requiredHosts.joined(separator: ",")))"
            recordAudit(AuditEntry(profileId: "git", tier: tier, allowed: false, durationMs: 0, summary: summary, reason: "Host or workspace outside allowlist"))
            return AirlockResponse(
                ok: false,
                exitCode: 2,
                stderr: "Sidehatch git: remote host(s) \(requiredHosts) or path '\(baseDir)' are not authorized by any active git profile.\n"
            )
        }

        let summary = "git \(subcmd) \(subArgs.joined(separator: " "))".trimmingCharacters(in: .whitespaces)
        let writeAuth = authorizeWriteIfNeeded(tier: tier, profile: matchedProfile, summary: summary, cwd: baseDir)
        if !writeAuth.ok {
            recordAudit(AuditEntry(profileId: matchedProfile.id, tier: tier, allowed: false, durationMs: 0, summary: summary, reason: writeAuth.error))
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: \(writeAuth.error ?? "write locked")\n")
        }

        let gitPath = ProcessRunner.resolveSystemTool("git")
        let hostEnv = ProcessRunner.buildHostEnvironment(envFiles: [])
        var result = ProcessRunner.runSubprocess(
            executable: gitPath,
            args: ["-C", baseDir, subcmd] + subArgs,
            cwd: baseDir,
            env: hostEnv,
            timeout: timeout,
            liveStream: liveStream
        )
        if tier == .read,
           timeout > 5.0,
           liveStream == nil,
           ProcessRunner.isTransientGitTransportFailure(stderr: result.stderr, exitCode: result.exitCode) {
            Thread.sleep(forTimeInterval: 0.8)
            let remainingTimeout = max(5.0, timeout - Date().timeIntervalSince(started))
            result = ProcessRunner.runSubprocess(
                executable: gitPath,
                args: ["-C", baseDir, subcmd] + subArgs,
                cwd: baseDir,
                env: hostEnv,
                timeout: remainingTimeout,
                liveStream: nil
            )
        }
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        let excerpt = result.exitCode == 0 ? nil : ProcessRunner.extractErrorExcerpt(stderr: result.stderr, stdout: result.stdout)
        recordAudit(
            AuditEntry(
                profileId: matchedProfile.id,
                tier: tier,
                allowed: true,
                durationMs: elapsed,
                summary: summary,
                exitCode: result.exitCode,
                timedOut: result.exitCode == 124,
                errorExcerpt: excerpt
            )
        )
        return result
    }

    func handleHTTP(_ req: HTTPRequestPayload, timeout: Double) -> AirlockResponse {
        let started = Date()
        guard let profile = currentPolicySnapshot().profiles.first(where: { $0.id == req.profileId && $0.kind == .http }) else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch http: unknown http profile '\(req.profileId)'.\n")
        }
        guard profile.enabled else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch http: profile '\(profile.id)' is currently disabled in the menu bar.\n")
        }

        let fullURLString: String
        if let existingScheme = URL(string: req.pathOrURL)?.scheme, !existingScheme.isEmpty {
            fullURLString = req.pathOrURL
        } else if let base = profile.baseURL, !base.isEmpty {
            let trimmedBase = base.hasSuffix("/") ? String(base.dropLast()) : base
            let rel = req.pathOrURL.first == "/" ? req.pathOrURL : ("/" + req.pathOrURL)
            fullURLString = trimmedBase + rel
        } else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch http: relative path given, and profile '\(profile.id)' has no baseURL.\n")
        }

        guard let url = URL(string: fullURLString),
              let scheme = url.scheme?.lowercased(), scheme == "https",
              let host = url.host else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch http: only valid https URLs are allowed.\n")
        }

        guard HostMatcher.matches(host: host, patterns: profile.allowedHosts) else {
            recordAudit(AuditEntry(profileId: profile.id, tier: .read, allowed: false, durationMs: 0, summary: "HTTP \(req.method) \(host)", reason: "Host not in allowedHosts"))
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch http: host '\(host)' is outside allowedHosts \(profile.allowedHosts).\n")
        }

        let tier = HTTPGateway.classifyTier(method: req.method, urlPath: url.path, readPostPatterns: profile.readPostPathPatterns)

        var validatedOutputURL: URL?
        if let outRaw = req.outputPath, !outRaw.isEmpty {
            let outExpanded = PathUtils.expandTilde(outRaw)
            let parentDir = URL(fileURLWithPath: outExpanded).deletingLastPathComponent().path
            let check = PathUtils.isSafeWorkspacePath(parentDir, allowedRoots: profile.allowedOutputRoots)
            guard check.ok else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch http output rejected: \(check.error ?? "")\n")
            }
            validatedOutputURL = URL(fileURLWithPath: check.resolved).appendingPathComponent(URL(fileURLWithPath: outExpanded).lastPathComponent)
        }

        let summary = "HTTP \(req.method.uppercased()) \(host)\(url.path)"
        let writeAuth = authorizeWriteIfNeeded(tier: tier, profile: profile, summary: summary, cwd: nil)
        if !writeAuth.ok {
            recordAudit(AuditEntry(profileId: profile.id, tier: tier, allowed: false, durationMs: 0, summary: summary, reason: writeAuth.error))
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: \(writeAuth.error ?? "write locked")\n")
        }

        var authPair: (name: String, value: String)?
        if let auth = profile.auth {
            guard let secret = (try? policyStore.getStringSecret(auth.secretName)) ?? nil, !secret.isEmpty else {
                return AirlockResponse(
                    ok: false,
                    exitCode: 2,
                    stderr: "Sidehatch http: secret '\(auth.secretName)' is not stored in Sidehatch Encrypted Vault yet. Configure it in Sidehatch Preferences.\n"
                )
            }
            let headerVal = auth.valueTemplate.replacingOccurrences(of: "{{secret}}", with: secret)
            authPair = (auth.headerName, headerVal)
        }

        let outcome = HTTPGateway.perform(
            url: url,
            method: req.method,
            headers: req.headers,
            authHeader: authPair,
            body: req.body,
            outputURL: validatedOutputURL,
            allowedHosts: profile.allowedHosts,
            timeout: timeout
        )
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        let exitCode: Int32 = outcome.response.ok ? 0 : max(1, outcome.response.exitCode)
        let excerpt = outcome.response.ok ? nil : ProcessRunner.extractErrorExcerpt(stderr: outcome.response.stderr, stdout: outcome.response.stdout)
        recordAudit(
            AuditEntry(
                profileId: profile.id,
                tier: tier,
                allowed: true,
                durationMs: elapsed,
                summary: "\(summary) [\(outcome.statusCode)]",
                exitCode: exitCode,
                timedOut: exitCode == 124,
                errorExcerpt: excerpt
            )
        )
        return outcome.response
    }
}
