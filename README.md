# Sidehatch

**A Caffeine-style macOS menu-bar capability airlock for isolated AI coding agents.**

Modern macOS AI agents (Gemini Desktop, Codex CLI, Claude, Cursor) run local commands inside restricted OS sandboxes where outbound networking, `/Applications/*`, and `AF_UNIX` sockets (such as `docker.sock`) are blocked. Developers are typically forced into an all-or-nothing choice: approve repetitive network dialogs on every `git push`, API query, or CI status poll, or turn off network isolation altogether.

**Sidehatch** keeps your AI agent's network isolation intact while punching narrow, domain-pinned, human-auditable capability holes across a **zero-socket POSIX FIFO airlock** — controlled live from your macOS menu bar.

## Key Features

- **Built-In Keep Mac Awake (Full `Caffeine.app` Replacement) & Automatic Task Anti-Sleep**:
  - Lives quietly in the macOS status bar (`LSUIElement`, zero Dock clutter) with a bespoke geometric **Sidehatch Porthole Aperture** icon (`->` Read-Only, `<->` Read + Write, dimmed diagonal bar when Paused, plus a crisp top-right indicator pip and countdown badge `☕30m` when Keep-Awake is active).
  - **Standalone Keep-Awake Modes (`sidehatch awake` / Menu Bar / `⌘-Click`)**: Directly manages macOS `IOKit` `PreventUserIdleSystemSleep` and `PreventUserIdleDisplaySleep` power assertions (`Auto Only`, `30m`, `1h`, `2h`, `4h`, or `Indefinitely`) so you can uninstall `Caffeine.app`. **`⌘-Click`** on the status bar icon toggles Keep-Awake immediately (or enable **Caffeine Replacement** click mode in Preferences so **Left-click** toggles Keep-Awake and **Right-click** opens the menu).
  - **Automatic Active-Task Anti-Sleep (`0%` Idle Overhead)**: Even when manual Keep-Awake is set to `Auto Only`, Sidehatch automatically holds a reference-counted idle-system-sleep assertion whenever any foreground request or detached `sidehatch bg` pipeline is running, preventing Mac sleep and client stream disconnects during 30–90 minute CI, build, or rollout runs.
  - **Persistent Runtime, Keep-Awake & Write Access Modes**: Remembers your chosen Write Access state (`Read-Only`, `15 Minutes`, `1 Hour`, or `Allow Writes Indefinitely`), Keep-Awake mode, and `Active`/`Paused` state across app restarts and macOS reboots.
- **Daemon-Owned Detached Background Pipelines (`sidehatch bg`)**:
  - Supervises single- or multi-step whitelisted jobs (`sidehatch bg start` / `status` / `wait` / `list` / `cancel`) directly inside `Sidehatch.app` with `watchClientPID = nil`, upfront `CapabilityProfile` + Write Valve authorization on every `--step`, per-step `DomainFenceProxy` sandboxing, fail-fast progression, and crash-safe `status.json` + `output.log` under `~/.agents/sidehatch/airlock/jobs/<job_id>/`.
  - Completely immune to AI agent single-turn step-limit cutoffs or client reconnects: disconnecting from `sidehatch bg wait` detaches only the watcher without killing the running pipeline.
- **Native Visual Audit Log (`⌘L`) & Atomic Crash-Safe JSONL**:
  - Searchable, filterable macOS audit viewer (`All` / `OK` / `Failed` / `Blocked` / `Writes`) that distinguishes **policy blocks** (`allowed: false`) from **allowed commands returning non-zero exit codes or timeouts** (`allowed: true`, `exitCode`, `timedOut`, `errorExcerpt`).
  - Concurrent worker threads append via serialized `O_APPEND` writes with automatic `10 MiB` log rotation and startup JSONL self-healing.
- **Zero-Socket Airlock IPC (`0%` Idle CPU), Kernel `kqueue` Supervision & Outer-Loop `sidehatch wait`**:
  - Uses `DispatchSource` (`kqueue`: `EVFILT_VNODE` on `airlock/requests` + `EVFILT_PROC` `.exit` on both child processes and calling clients + `120ms` stream FIFO nudge coalescing) over POSIX `mkfifo` and atomic file envelopes under `$HOME/.agents/sidehatch/airlock` (`0700`) — zero `0.5s`/`1.5s` busy-polling timers.
  - Automatically infers `1500s–7200s` timeouts for long-running external waits (compilation, remote `tmux`/`agy` handoffs, CI pipelines, and rollout watchers) so transparent `python3` shims never abort prematurely at `300s`.
  - Built-in **`sidehatch wait` (`watch`)** outer-loop supervisor blocks internally via `kqueue` `EVFILT_PROC` across `1..N` heterogeneous concurrent jobs (`--cmd "<label>=<cmd>"`, `--mode all|any`, `--fail-fast`, `--json`), buffering noisy logs to `/tmp/sidehatch-wait-*.log`.
- **Three Zero-Glue Integration Modes**:
  1. **`git` Domain Gateway & Shared Common-Dir Relay**: Pin allowed Git hosts (e.g., `github.com` or enterprise Git servers). Reuses host SSH keys and `ssh-agent`, enforces an explicit safe Git flag allowlist, separates `read` (`fetch`, `pull`, `ls-remote`) from `write` (`push`, `clone`, `submodule update`), and shares a single `flock`-serialized bare relay per `--git-common-dir` across all linked Git worktrees (`sidehatch gc` reclaims idle relays).
  2. **`http` Secret-Blind Gateway**: Pin allowed HTTPS domains and store API credentials in Sidehatch's **AES-256-GCM Host Vault** (isolated under `Application Support/Sidehatch` with `0700`/`0600` permissions — zero repetitive macOS Keychain `cdhash` popups across ad-hoc rebuilds, and declining spurious TLS client-certificate prompts). Sidehatch injects auth headers (`Bearer` or custom header templates) on the host side and strips them on cross-host redirects so isolated processes never see plaintext credentials.
  3. **`proxied-exec` Domain-Fenced Runner & Process-Group Lifecycle**: Run existing unmodified multi-script Skills or CLIs (`python3`, `gh`, Docker runners, etc.) inside dedicated POSIX process groups (`POSIX_SPAWN_SETPGROUP`) with Vault secrets injected in memory, outbound traffic fenced through an ephemeral loopback `CONNECT` proxy, process-group `SIGTERM` -> grace window -> `SIGKILL` timeout reaping, and bounded pipe drain so leaked background grandchildren never wedge worker threads.
- **Autonomous Agent Self-Update (`sidehatch self-update` & `sidehatch reload`)**:
  - After modifying Sidehatch's source code inside an offline sandbox (where macOS Seatbelt blocks `/usr/bin/open` LaunchServices calls), an AI agent can run `sidehatch self-update --repo /path/to/Sidehatch`.
  - Runs the unit test suite (`make test`), builds/signs/installs `Sidehatch.app` and CLI shims (`make install`), verifies bundle ownership/permissions and `codesign --verify --deep --strict`, drains in-flight requests and detached background jobs, hot-reloads the running menu-bar daemon over the FIFO airlock (gated by the Write Access Valve), and verifies `newPID != oldPID` via live `ping`.
- **Tamper-Proof Policy Seal & Agent-Proposed Onboarding**:
  - Active policies and persisted preferences are sealed with a 256-bit **HMAC-SHA256 key stored in Sidehatch's Host Vault**, preventing unauthorized edits to policy files on disk.
  - Agents can call `sidehatch policy propose --reason "..." --file proposal.json` to open a native macOS visual approval dialog (with an inline secure field to save required secrets directly into the encrypted Host Vault) and resume execution in the same turn upon approval.

## Requirements

- macOS 14 (Sonoma) or later
- Swift 5.10 / Swift 6 toolchain (Xcode or Command Line Tools, zero external dependencies)

## Build & Install

```bash
make test
make app
make install
```

`make install` compiles native Release binaries (`SidehatchApp` and `sidehatch`), generates `AppIcon.icns`, bundles and ad-hoc signs `~/Applications/Sidehatch.app`, and installs the CLI client to `$HOME/.agents/sidehatch/bin/sidehatch`.

## Usage

### 1. Transparent Mode (Existing Skills & Git)

```bash
source "$HOME/.agents/sidehatch/env.sh"

git pull --rebase origin main
git push -u origin feat/my-change

python3 "$HOME/.agents/skills/my-ci-skill/scripts/poll_ci.py" --build 123
```

### 2. Keep Mac Awake (Caffeine), Detached Background Jobs & Direct CLI

```bash
sidehatch status

# Built-in Keep Mac Awake (Caffeine replacement: System + Display or System-only)
sidehatch awake on                  # Keep Mac & Display awake indefinitely
sidehatch awake on --minutes 60     # Keep Mac awake for 1 hour
sidehatch awake toggle              # Instant toggle (same as ⌘-Click on menu bar icon)
sidehatch awake off                 # Return to Auto-Only (prevents sleep while tasks run)

# Daemon-owned detached multi-stage background pipeline
sidehatch bg start --id my-release \
  --step "ci=python3 $HOME/.agents/skills/devops/scripts/poll_ci.py --build 123" \
  --step "deploy=python3 $HOME/.agents/skills/deploy/scripts/rollout.py --apply"
sidehatch bg wait my-release --timeout 3600 --json
sidehatch bg list

# Autonomous build + test + install + graceful menu-bar daemon hot-reload from an offline sandbox
sidehatch self-update --repo "$HOME/Documents/cpp/Sidehatch"
sidehatch reload --wait-idle 30
sidehatch gc
```

## License

MIT License. See [LICENSE](LICENSE).
