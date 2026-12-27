# DiskSage

**Safe Disk Ops for AI Developers & Coding Agents.**

DiskSage is a single-binary Rust tool combining a fast parallel APFS physical-block disk scanner, surgical Dev/AI toolchain cleanup rules, a 12-tool **stdio MCP Server** for Claude Code / Cursor / Antigravity / Codex, a safe WeChat & scattered-file organizer, and a zero-build embedded local Web UI.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## Why DiskSage?

General-purpose macOS cleaners don't understand AI & developer workstations, while raw `du` / `rm -rf` scripts run by humans or coding agents carry real data-loss risk. DiskSage solves both:

- **Understands modern AI/Dev bloat**: `uv`, `pnpm`/`npm`/`yarn`, Rust `target/` (surgical — deletes `debug`/`release`/`incremental`/`tmp` while preserving custom `target/dist/` or `target/ffmpeg-*`), multiple `git worktree` checkouts, HuggingFace Hub (`models--*`/`datasets--*` without breaking shared `blobs`), Ollama & LM Studio weights, Conda envs (preserving `base`), Xcode `DerivedData` & `CoreSimulator`, Android SDK/NDK/AVD, JetBrains caches, Docker pruning with `Docker.raw` compaction verification, oversized `.log` truncation, and Apple Silicon legacy Intel `/usr/local/Cellar` (strictly skipped on Intel Macs).
- **Hard safety guardrails built into the executor**:
  - **Strict scan provenance**: CLI, Web UI, and MCP all reject any cleanup path not traced back to a persisted `scan_id` (blocking prompt-injected arbitrary paths).
  - **Real-time process conflict blocking (`Tier 3`)**: Hard-refuses cleanup when Cursor, Notion, WeChat, WeCom, Lark, Docker, JetBrains, Ollama, LM Studio, Xcode Simulator, or an executable inside a target directory is currently running.
  - **Git dirty protection**: Primary source repos are never flagged as junk; dirty worktrees/copies are never eligible for Tier 1 and require explicit opt-in (`--allow-dirty` / `allow_dirty: true`), defaulting to OS Trash.
  - **Strictly unprivileged**: Never invokes `sudo` or hidden privilege elevation; root-owned paths emit copyable `AdvisoryOnly` commands.
  - **Conservative Time Machine snapshot thinning**: Optionally runs `tmutil thinlocalsnapshots` sized strictly to reclaimed bytes so APFS actually hands space back.
- **Native MCP Server (zero extra API cost)**: Let Claude Code, Cursor, Antigravity, or Codex act as the semantic brain over 12 structured MCP tools — or run standalone with BYOK (OpenAI-compatible / Gemini / Anthropic) or local Ollama using redacted metadata only (never uploads file contents).
- **WeChat 3.x/4.x & Scattered File Organizer**: Auto-detects macOS WeChat 3.x/4.x received files plus `~/Downloads`/`~/Desktop`, deduplicates with SHA-256, aligns to your existing `~/Documents` folder skeleton, **strictly locks WeChat sources to read-only `CopyVerify`**, and logs every mutation to JSONL for one-command `undo`.

---

## Install

### From Source (Rust stable, edition 2021)

```bash
git clone https://github.com/johnathonstarkwill-jpg/disksage.git
cd disksage
cargo install --path crates/disksage-cli
```

### Build a macOS Universal Binary (`arm64` + `x86_64`)

```bash
./scripts/build-universal.sh
# Output: ./target/universal-apple-darwin/release/disksage
```

### Homebrew (once released to a tap)

See [`Formula/disksage.rb`](Formula/disksage.rb) for the release tap formula (`brew install johnathonstarkwill-jpg/tap/disksage`).

---

## Quickstart

### 1. Check Environment & MCP Readiness

```bash
disksage doctor
```

Checks macOS Full Disk Access (TCC) probes, local toolchains (`git`, `docker`, `pnpm`, `tmutil`, `brew`), AI config status, and installed MCP hosts (Claude Code, Cursor, Antigravity, Codex) with copy-paste setup commands.

### 2. Fast Read-Only Physical-Block Scan

```bash
disksage scan
disksage scan --path ~/workdir --json
```

- Counts physical disk blocks (`st_blocks * 512`), deduplicates hardlinks by `(st_dev, st_ino)`, flags sparse files (`Docker.raw`), skips macOS `SF_DATALESS` iCloud placeholders without triggering downloads, and reports TCC blindspots transparently.
- Stores compact `< 5 MB` JSON snapshots under `~/Library/Application Support/DiskSage/` (override via `DISKSAGE_DATA_DIR`).

### 3. Preview & Apply Safe Tier 1 Cleanup

```bash
# Default is always --dry-run
disksage clean --tier1 --dry-run

# Apply zero-loss Tier 1 caches + thin Time Machine local snapshots by reclaimed bytes
disksage clean --tier1 --apply --thin-snapshots
```

### 4. Connect as an MCP Server (`disksage mcp`)

Use your existing coding agent as the semantic brain — no separate API key required:

```bash
# Claude Code
claude mcp add disksage -- "$(which disksage)" mcp
```

Or add to `~/.claude.json`, `~/.cursor/mcp.json`, or `~/.gemini/antigravity/mcp_config.json`:

```json
{
  "mcpServers": {
    "disksage": {
      "command": "/path/to/disksage",
      "args": ["mcp"]
    }
  }
}
```

**12 MCP Tools:**
- **Read-only & Planning**: `scan_disk`, `get_scan_summary`, `inspect_directory`, `scan_wechat_and_scattered`, `list_plans`, `get_rollback_history`, `create_cleanup_plan`, `create_organize_plan`
- **Two-phase Execution (default `dry_run: true`)**: `execute_cleanup_plan`, `execute_organize_plan`, `undo_run`, `thin_tm_snapshots`

### 5. Launch the Embedded Local Web UI

```bash
disksage ui --port 8787
```

- Zero frontend build chain (`web/index.html`, `style.css`, `app.js` embedded directly via `rust-embed`).
- Binds strictly to `127.0.0.1`, generates a per-launch 64-hex session token stripped from `#token=` into `sessionStorage`, validates `Host` and `Origin` against CSRF/DNS rebinding, masks API keys, and streams progress over SSE (`/api/events`).

### 6. Optional Standalone AI Diagnosis (BYOK / Local Ollama)

```bash
disksage config set-ai --provider ollama --model qwen2.5:14b
# Or OpenAI-compatible / Gemini / Anthropic (stored with 0600 perms, or via env vars)
disksage config set-ai --provider openai-compat --model gpt-4o-mini --api-key sk-...

disksage analyze --scope all
disksage organize --plan <plan-id> --target ~/Documents --dry-run
disksage organize --plan <plan-id> --apply
disksage undo <run-id>
```

---

## Architecture

```text
Single Rust Binary: disksage
├─ CLI (scan / doctor / analyze / clean / organize / undo / ui / mcp / config)
├─ Stdio JSON-RPC 2.0 MCP Server (12 tools, provenance & Tier 3 guardrails)
├─ Localhost 127.0.0.1 Axum + SSE Server + Embedded Zero-Build Web UI (web/)
└─ crates/disksage-core
   ├─ scanner    jwalk/rayon parallel traversal, st_blocks, inode dedup, SF_DATALESS, APFS/TM
   ├─ rules      Risk-tiered Dev/AI rules (Tier 1 Safe / Tier 2 Review / Tier 3 Protected)
   ├─ safety     Hardcoded blacklist, symlink containment, live process & git-dirty checks
   ├─ organizer  WeChat 3.x/4.x + Downloads/Desktop atomic bundles, SHA-256 dedup, 2-level skeleton
   ├─ ai         Redacted ContextPacket, strict JSON schema parser, OpenAI/Gemini/Anthropic/Ollama
   └─ executor   Two-phase dry-run/apply, WeChat CopyVerify lock, JSONL undo, TM thinning, Docker.raw check
```

## macOS Full Disk Access (TCC)

DiskSage never runs `sudo`. To let it inspect TCC-protected directories (`~/.Trash`, Safari, WeChat containers), grant **Full Disk Access** to your terminal app or MCP host:

```bash
open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
```

Then restart your terminal and verify with `disksage doctor`.

## License

[MIT](LICENSE)
