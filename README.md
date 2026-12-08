# Sidehatch

**A Caffeine-style macOS menu-bar capability airlock for isolated AI coding agents.**

Modern macOS AI agents (Gemini Desktop, Codex CLI, Claude, Cursor) run local commands inside restricted OS environments where outbound networking is turned off. Developers are typically forced into an all-or-nothing choice: approve repetitive network dialogs on every `git push`, API query, or CI status poll, or turn off network isolation altogether.

**Sidehatch** keeps your AI agent's network isolation intact while punching narrow, domain-pinned, human-auditable capability holes across a **zero-socket POSIX FIFO airlock** — controlled live from your macOS menu bar.

## Key Features

- **Caffeine-Style Menu-Bar Control (`LSUIElement`)**:
  - Lives quietly in the macOS status bar with no Dock clutter and a bespoke geometric **Sidehatch Porthole Aperture** icon (`->` Read-Only, `<->` Read + Write, dimmed diagonal bar when Paused).
  - **Right-click** opens the native **Preferences** window (`⌘,`); **Option-click (`⌥` + Click)** toggles `Active` vs. `Paused` (or switch to Classic Caffeine click mode where Left-click toggles On/Off and Right-click opens the menu).
  - **Persistent Runtime & Write Access Modes**: Remembers your chosen Write Access state (`Read-Only`, `15 Minutes`, `1 Hour`, or `Allow Writes Indefinitely`) and `Active`/`Paused` state across app restarts and macOS reboots.
- **Native Visual Audit Log (`⌘L`)**: Searchable, filterable macOS audit viewer (`All` / `Allowed` / `Blocked` / `Writes`) with per-request latency, profile attribution, full command/endpoint details, and persistent history across restarts.
- **Zero-Socket Airlock IPC (`0%` Idle CPU)**: Uses `DispatchSource` (`kqueue`) over POSIX `mkfifo` and atomic file envelopes under `$HOME/.agents/sidehatch/airlock` (`0700`), working inside strict offline environments where sockets are unavailable.
- **Three Zero-Glue Integration Modes**:
  1. **`git` Domain Gateway**: Pin allowed Git hosts (e.g., `github.com` or your enterprise Git server). Reuses host SSH keys and `ssh-agent`, enforces an explicit safe Git flag allowlist, and separates `read` (`fetch`, `pull`, `ls-remote`) from `write` (`push`, `clone`, `submodule update`).
  2. **`http` Secret-Blind Gateway**: Pin allowed HTTPS domains and store API credentials in Sidehatch's **AES-256-GCM Host Vault** (isolated under `Application Support/Sidehatch` with `0700`/`0600` permissions — zero repetitive macOS Keychain `cdhash` popups across ad-hoc rebuilds, and declining spurious TLS client-certificate prompts). Sidehatch injects auth headers (`Bearer` or custom header templates) on the host side and strips them on cross-host redirects so isolated processes never see plaintext credentials.
  3. **`proxied-exec` Domain-Fenced Runner**: Run existing unmodified multi-script Skills or CLIs (`python3`, `gh`, etc.) on the host with Vault secrets injected in memory and outbound traffic routed through an ephemeral loopback `CONNECT` proxy that blocks any domain outside `allowedHosts`.
- **Transparent `PATH` Shims (Zero Code or Skill Edits)**: Sourcing `$HOME/.agents/sidehatch/env.sh` prepends lightweight native Mach-O shims (`git`, `python3`, and registered CLIs). Local `git status`/`diff`/`commit` and ordinary Python scripts run natively inside the workspace; remote Git commands and registered Skill directories transparently cross the FIFO airlock.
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

`make install` compiles native Release binaries (`SidehatchApp` and `sidehatch`), generates `AppIcon.icns`, bundles and ad-hoc signs `Sidehatch.app`, and installs the CLI client to `$HOME/.agents/sidehatch/bin/sidehatch`.

## Usage

### 1. Transparent Mode (Existing Skills & Git)

```bash
source "$HOME/.agents/sidehatch/env.sh"

git pull --rebase origin main
git push -u origin feat/my-change

python3 "$HOME/.agents/skills/my-ci-skill/scripts/poll_ci.py" --build 123
```

### 2. Direct CLI Mode

```bash
sidehatch status
sidehatch http github-api GET /repos/org/project/pulls
sidehatch policy propose --reason "Enable GitHub Git & REST access" --file examples/profiles/github-and-ci.json
```

## License

MIT License. See [LICENSE](LICENSE).
