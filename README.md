# pi-blacklist-guard

Zero-prompt, deny-only blacklist guard for the [Pi](https://pi.dev/) coding agent.

Blocks sensitive file paths (`.env`, `~/.ssh/*`, `~/.aws/*`, `~/.pi/agent/auth.json`, etc.) and destructive bash commands (`rm -rf`, `sudo`, `git push -f`, `git reset --hard`, etc.) — **without ever showing interactive approval dialogs**.

## Why

Heavyweight permission extensions often enforce fail-closed interactive prompts for shell wrappers (`nohup`, `flock`, `timeout`, `xargs`, `env`, `bash -c`), partial AST parse failures, or policy edits. In multi-session workflows (such as Orca worktrees or automated subagents), those prompts get in the way while all you really want is a deterministic denylist.

`pi-blacklist-guard` borrows the core matching and anti-evasion ideas from `@gotgenes/pi-permission-system`, stripped down to pure `allow` / `deny` with zero dependencies:

- **Last-match-wins wildcard rules** (`*`, `?`, `~`/`$HOME`/`${HOME}` expansion, optional trailing `" *"` args — so `*.env.example: "allow"` cleanly overrides `*.env.*: "deny"`).
- **Symlink-aware path gating** across built-in file tools (`read`, `write`, `edit`, `ls`, `find`, `grep`), MCP tools, extension tools, and bash path arguments/redirections. Evaluates both lexical spellings and `realpath`-resolved targets independently so a symlink aliasing `.env` (even if named `.env.example`) is still denied.
- **Shell-aware bash analysis** with zero runtime dependencies:
  - Proper quoting, escaping, comments, and heredoc skipping (no false positives on `echo "rm -rf"`, `git commit -m "..."`, heredoc text, or `python3 -c` / `rg` / `jq` inline scripts).
  - Splits chained/piped commands (`&&`, `||`, `;`, `|`, subshells) and recursively inspects `$(...)` and backtick substitutions.
  - Unwraps indirection wrappers (`nohup`, `flock`, `timeout`, `env`, `time`, `nice`, `stdbuf`, `setsid`, `xargs`, `watch`, `find -exec`, `fd -x`, `bash -c`, `eval`) to enforce `deny` rules on the wrapped command — while silently allowing benign wrapped commands.
  - Tracks sequential literal `cd` changes to resolve relative paths and probes existing bare filenames (e.g. `cd ~/.ssh && cat id_rsa`).
- **Hot-reloading config** with safe fallback if `config.json` has a syntax error.

## Install

```bash
pi install git:github.com/yang-dongxu/pi-blacklist-guard
```

Or install from a local checkout:

```bash
pi install ~/repo/pi-blacklist-guard
```

## Configuration

On first load, the extension seeds:

```text
~/.pi/agent/state/pi-blacklist-guard/config.json
```

from [`config.example.json`](./config.example.json). Edits take effect automatically on the next tool call.

Rules use last-match-wins order within `path` and `bash`:

```json
{
  "enabled": true,
  "path": {
    "*": "allow",
    "*.env": {
      "action": "deny",
      "reason": "Environment files may contain secrets."
    },
    "*.env.*": "deny",
    "*.env.example": "allow",
    "~/.ssh/*": "deny"
  },
  "bash": {
    "*": "allow",
    "sudo *": "deny",
    "rm -rf *": "deny",
    "git push -f *": "deny"
  }
}
```

## Commands

- `/blacklist-guard status` — show active state, deny rule counts, and config path
- `/blacklist-guard off` — disable guard for the current session only
- `/blacklist-guard on` — re-enable guard for the current session
- `/blacklist-guard reload` — force reload `config.json`

## Test

```bash
npm test
```

## License

MIT
