---
name: sidehatch
description: Route whitelisted network operations (Git remote fetch/pull/push, authenticated REST API calls, and domain-fenced CLI/Python skills) through the local Sidehatch macOS menu-bar airlock without unlocking full sandbox network access. Use whenever running Git remote commands, calling registered internal/external APIs, executing network-dependent skill scripts, or proposing a new domain/service capability for human approval.
---

# Sidehatch Capability Airlock

Sidehatch is a macOS menu-bar capability broker that bridges offline AI sandboxes to explicitly whitelisted host operations via a zero-socket POSIX FIFO airlock (`$HOME/.agents/sidehatch/`).

## When to Use

- Running remote Git operations (`git fetch`, `git pull`, `git push`, `git ls-remote`, `git clone`, `git submodule update`) against approved Git hosts
- Calling authenticated HTTPS APIs or downloading build artifacts where credentials live in macOS Keychain
- Running third-party or local Skill scripts (`python3 ...` or CLI tools) whose directories or executables are registered in Sidehatch
- Onboarding a new service or domain by submitting a structured policy proposal (`sidehatch policy propose`) for human approval in the native macOS UI

## Core Execution Rules

1. **Run in Offline Sandbox Mode**: Sidehatch communicates exclusively over local files and POSIX FIFOs inside `$HOME/.agents/sidehatch/`. Run all Sidehatch commands and shimmed commands in standard local/offline mode without requesting full sandbox network elevation.
2. **Inspect Active Capabilities First**: Read `$HOME/.agents/sidehatch/manifest.json` (or run `$HOME/.agents/sidehatch/bin/sidehatch status`) to check active profiles, shims path, and whether the Write Access Valve is currently unlocked or read-only.
3. **Prefer Transparent PATH Shims for Existing Commands**: Source `$HOME/.agents/sidehatch/env.sh` at the start of shell commands (`source "$HOME/.agents/sidehatch/env.sh"`). Once sourced:
   - `git fetch`, `git pull`, `git push`, and `git submodule update` automatically route through Sidehatch while `git status`, `git diff`, `git commit`, and `git rebase` run locally at native speed.
   - `python3 <registered-skill-script.py> ...` automatically routes through Sidehatch's domain-fenced host runner while ordinary local Python scripts run locally.
4. **Propose New Capabilities Instead of Guessing**: If a required domain, REST service, or skill directory is not listed in `manifest.json`, write a `PolicyProposal` JSON file to `/tmp/sidehatch-proposal.json` and run `$HOME/.agents/sidehatch/bin/sidehatch policy propose --reason "<concise reason>" --file /tmp/sidehatch-proposal.json`. Sidehatch.app will display a native macOS approval card (with Keychain secret input) and resume in the same turn once approved.

## Direct CLI Reference

```bash
# 1. Load transparent PATH shims (git, python3, registered CLIs)
source "$HOME/.agents/sidehatch/env.sh"

# 2. Check live daemon status and enabled profiles
sidehatch status

# 3. Authenticated secret-blind HTTPS call or artifact download
sidehatch http <profile-id> GET projects
sidehatch http <profile-id> GET "https://api.github.com/repos/org/repo/releases" --output /tmp/releases.json

# 4. Run a script or binary under a specific proxied-exec profile
sidehatch exec --profile <profile-id> python3 "$HOME/.agents/skills/demo/client.py" --arg value

# 5. Propose a new capability profile and wait for native UI approval
sidehatch policy propose --reason "Enable read-only access to docs API" --file /tmp/sidehatch-proposal.json
```

## Gotchas

- **Exit Code `77` (Menu-Bar App Not Running or Paused)**: If `sidehatch` exits with code `77`, inform the user to launch `Sidehatch.app` (or Option-click its menu-bar shield icon to resume).
- **Write Valve Locked**: When Sidehatch is in `Locked (Read-Only)` mode, write operations (`git push`, `POST`/`PUT`/`DELETE`, or write-keyword scripts) trigger a native macOS one-click prompt (`Allow Once` / `Unlock Writes for 15m` / `Deny`). Wait for the command to return so the user's click completes it seamlessly.
