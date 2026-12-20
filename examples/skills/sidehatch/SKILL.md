---
name: sidehatch
description: Route whitelisted network operations (Git remote fetch/pull/push, authenticated REST API calls, and domain-fenced CLI/Python skills) through the local Sidehatch macOS menu-bar airlock without unlocking full sandbox network access, control built-in Keep Mac Awake / Caffeine sleep prevention (`sidehatch awake`), supervise daemon-owned detached background pipelines (`sidehatch bg`) across AI turn boundaries, and autonomously test/install/hot-reload Sidehatch itself (`sidehatch self-update` / `sidehatch reload`). Use whenever running Git remote commands, calling registered internal/external APIs, executing network- or Docker-dependent skill scripts, keeping the Mac awake, running multi-stage background pipelines, updating Sidehatch, or proposing a new domain/service capability for human approval.
---

# Sidehatch Capability Airlock

Sidehatch is a macOS menu-bar capability broker (`~/Applications/Sidehatch.app`) that bridges offline AI sandboxes to explicitly whitelisted host operations via a zero-socket POSIX FIFO airlock (`$HOME/.agents/sidehatch/`).

## When to Use

- Running remote Git operations (`git fetch`, `git pull`, `git push`, `git ls-remote`, `git clone`, `git submodule update`) against approved Git hosts
- Calling authenticated HTTPS APIs or downloading build artifacts where credentials live in Sidehatch's encrypted Host Vault
- Running third-party or local Skill scripts (`python3 ...` or CLI tools) whose directories or executables are registered in Sidehatch
- Controlling macOS idle system & display sleep prevention (`sidehatch awake on|off|toggle|status` / `sidehatch caffeine`, replacing `Caffeine.app` directly inside `Sidehatch.app`)
- Launching daemon-owned detached multi-step background jobs (`sidehatch bg start` / `status` / `wait` / `list` / `cancel`) that survive AI agent single-turn step-limit cutoffs and client disconnects while automatically holding a macOS anti-sleep power assertion (`IOPMAssertion` + `ProcessInfo` activity)
- Autonomously testing, installing, and hot-reloading `Sidehatch.app` after modifying Sidehatch's source code (`sidehatch self-update` / `sidehatch reload`)
- Onboarding a new service or domain by submitting a structured policy proposal (`sidehatch policy propose`) for human approval in the native macOS UI

## Core Execution Rules

1. **Run in Offline Sandbox Mode**: Sidehatch communicates exclusively over local files and POSIX FIFOs inside `$HOME/.agents/sidehatch/`. Run all Sidehatch commands and shimmed commands in standard local/offline mode without requesting full sandbox network elevation.
2. **Inspect Active Capabilities First**: Read `$HOME/.agents/sidehatch/manifest.json` (or run `$HOME/.agents/sidehatch/bin/sidehatch status`) to check active profiles, active background jobs, anti-sleep lock status, and whether the Write Access Valve is currently unlocked or read-only.
3. **Prefer Transparent PATH Shims for Existing Commands**: Source `$HOME/.agents/sidehatch/env.sh` at the start of shell commands (`source "$HOME/.agents/sidehatch/env.sh"`). Once sourced:
   - `git fetch`, `git pull`, `git push`, and `git submodule update` automatically route through Sidehatch (sharing a single `flock`-serialized bare relay per `--git-common-dir` across worktrees with `--thin` target-only ref sync for multi-GiB monorepos) while `git status`, `git diff`, `git commit`, and `git rebase` run locally at native speed.
   - `python3 <registered-skill-script.py> ...` automatically routes through Sidehatch's domain-fenced host runner with zero-socket live `stdout`/`stderr` streaming, automatic macOS idle-sleep prevention while active, and adaptive timeouts (`1500s–7200s`) while ordinary local Python scripts run locally.
4. **Use Daemon-Owned Detached Jobs (`sidehatch bg`) for >15m or Multi-Stage Pipelines**:
   - Regular synchronous `sidehatch exec` / `python3` shim invocations terminate their subprocess group (`exit 130`) if the calling AI turn ends or disconnects.
   - For multi-stage pipelines (e.g. `mr-wait --land` -> dual-track `pb_remote.py` -> 4-stage P6N rollout) or waits exceeding ~15 minutes, launch via `sidehatch bg start --id <job_id> ...` (or `--step "s1=..." --step "s2=..."`). Every step is validated upfront against `CapabilityProfile` and `writeValve`, runs inside `Sidehatch.app` with `watchClientPID = nil` and an active macOS anti-sleep assertion, logs to `~/.agents/sidehatch/airlock/jobs/<job_id>/output.log`, and never dies when an AI turn ends.
5. **Autonomous Self-Update After Editing Sidehatch Code**: Run `sidehatch self-update --repo /path/to/Sidehatch`. It runs `make test`, runs `make install`, verifies bundle ownership/permissions and code signature, waits for in-flight requests and detached background jobs to drain, hot-reloads the running `Sidehatch.app` daemon across the FIFO airlock, and verifies `newPID != oldPID`.
6. **Propose New Capabilities Instead of Guessing**: If a required domain, REST service, or skill directory is not listed in `manifest.json`, write a `PolicyProposal` JSON file (providing all non-optional `CapabilityProfile` fields) to `/tmp/sidehatch-proposal.json` and run `$HOME/.agents/sidehatch/bin/sidehatch policy propose --reason "<concise reason>" --file /tmp/sidehatch-proposal.json`.

## Direct CLI Reference

```bash
# 1. Load transparent PATH shims (git, python3, registered CLIs)
source "$HOME/.agents/sidehatch/env.sh"

# 2. Check live daemon status, Keep-Awake state, detached background jobs, and enabled profiles
sidehatch status

# 2b. Built-in Keep Mac Awake (Caffeine replacement: System + Display or --system-only)
sidehatch awake status
sidehatch awake on                  # Keep Mac & Display awake indefinitely
sidehatch awake on --minutes 60     # Keep Mac awake for 60 minutes
sidehatch awake toggle              # Toggle indefinite Keep-Awake (same as ⌘-Click menu bar)
sidehatch awake off                 # Auto-Only (prevents sleep automatically while tasks run)

# 3. Authenticated secret-blind HTTPS call or artifact download
sidehatch http <profile-id> GET projects
sidehatch http <profile-id> GET "https://api.github.com/repos/org/repo/releases" --output /tmp/releases.json

# 4. Run a script or binary under a specific proxied-exec profile (live streaming, up to 7200s)
sidehatch exec --timeout 3600 --profile <profile-id> python3 "$HOME/.agents/skills/demo/client.py" --arg value

# 5. Daemon-owned detached background pipeline (survives turn step-limit cutoffs & client reconnects; holds anti-sleep lock)
sidehatch bg start --id fkvsql-release \
  --step "mr=python3 ~/.agents/skills/gongfeng/scripts/gongfeng.py mr-wait wxg-infra/fkvsql --iid 1489 --land" \
  --step "rollout=python3 ~/.agents/skills/fkvsql-ops/scripts/fkvsql_cluster_ops.py release-pipeline mmtestfkvsql --apply"
sidehatch bg status fkvsql-release --tail-lines 40 --json
sidehatch bg wait fkvsql-release --timeout 3600 --json
sidehatch bg list
sidehatch bg cancel fkvsql-release

# 6. Supervise 1..N concurrent long-running jobs in ONE quiet outer loop (zero short polling)
sidehatch wait --mode all --fail-fast --timeout 3600 --json \
  --cmd "docker=python3 ~/.agents/skills/patchbuild/scripts/pb_remote.py -q docker ..." \
  --cmd "ci=python3 ~/.agents/skills/devops/scripts/poll_ci.py --preset fkvsql --resolve-commit <SHA>"

# 7. Propose a new capability profile and wait for native UI approval
sidehatch policy propose --reason "Enable read-only access to docs API" --file /tmp/sidehatch-proposal.json

# 8. Autonomous self-update, graceful daemon hot-reload, and git-relay + bg-job GC
sidehatch self-update --repo "$HOME/Documents/cpp/Sidehatch"
sidehatch reload --wait-idle 30
sidehatch gc
```

## Anti-Wakeup & Cross-Turn Continuation Protocol

- **Never poll status endpoints in tight outer tool loops**: Use each skill's built-in blocking watcher (`handoff-wait`, `pb_remote.py -q` / `wait-build`, `p6n_ops.py wait` / `--poll`, `poll_ci.py`, `gongfeng.py mr-wait`, `perf_ops.py wait`), **`sidehatch wait`** for concurrent jobs, or **`sidehatch bg start`** for multi-stage pipelines that outlive a single AI turn.
- **Maximize background status wait intervals**: When a single outer watcher or `sidehatch bg wait` backgrounds in an AI host, always pass the maximum wait window (`WaitDurationSeconds: 45`) and bounded output (`OutputCharacterCount: 2000`). Note that `sidehatch bg wait` returns exit code `75` (`wait_expired: true`) if its wait window elapses while the detached job continues running cleanly inside `Sidehatch.app`.

## Gotchas

- **Exit Code `77` (Menu-Bar App Not Running or Paused)**: If `sidehatch` exits with code `77`, inform the user to launch `~/Applications/Sidehatch.app` (or Option-click its menu-bar shield icon to resume).
- **Exit Code `75` (`reload` busy or `bg wait` window elapsed while job still running)**: Not a job failure — the in-flight request or detached `bg` job is still running cleanly.
- **Write Valve Locked**: When Sidehatch is in `Locked (Read-Only)` mode, write operations (`git push`, `POST`/`PUT`/`DELETE`, `sidehatch reload`, or write-keyword scripts, including `sidehatch bg start` steps) trigger a native macOS one-click prompt (`Allow Once` / `Unlock Writes for 15m` / `Deny`).
- **Script Permissions (`0755`)**: `proxied-exec` verifies script ownership (`uid == getuid()` or `0`) and rejects group- or world-writable scripts (`chmod 755 <script.py>`).
