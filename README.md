# SafePrompt plugin for Claude Code

Checks untrusted text for prompt injection before Claude acts on it. It does two things:

- **Read hook.** Before Claude's Read tool opens a file, the hook checks the file's text with the SafePrompt API. If the file is flagged as a prompt injection, the read is blocked and Claude never sees the text.
- **MCP server and skill.** Connects Claude Code to the SafePrompt MCP server at `https://mcp.safeprompt.dev/mcp`, with a skill that tells Claude to check web pages, emails, comments and tool output before acting on them.

## Install

In Claude Code:

```
/plugin marketplace add ianreboot/safeprompt-plugin
/plugin install safeprompt@safeprompt
```

Or from a shell:

```
claude plugin marketplace add ianreboot/safeprompt-plugin
claude plugin install safeprompt@safeprompt
```

Claude Code asks for your SafePrompt API key when you enable the plugin. Get a free key at https://dashboard.safeprompt.dev (10,000 checks a month, no card). The Read hook needs Node 18 or later on your PATH.

MCP server only, without the hook or the skill:

```
claude mcp add --transport http safeprompt https://mcp.safeprompt.dev/mcp --header "X-SafePrompt-Api-Key: $SAFEPROMPT_API_KEY"
```

## The Read hook

### What it sends, and what it never sends

These are never sent, whatever the scope:

- Secret files by name: `.env` and its variants, keys and certificates (`*.pem`, `*.key`, `id_rsa`), `credentials` files, `.npmrc`, `.yarnrc.yml`, `.netrc`, `.pypirc`, `.git-credentials`, `.claude.json`, shell history, Terraform state. A secret-named file that is committed to a repository (such as `.env.example`) is not sent either; Claude Code shows a notice that it was not checked.
- Anything in a home dotfolder or `~/Library` (`~/.config`, `~/.ssh`, `~/.aws` ...), and anything under a `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.azure`, `.m2` or `.gem` folder anywhere. Names are compared without case, and symlinks are checked by both their own path and their target. Packages other people wrote that sit in home folders (`node_modules` anywhere, `~/.claude/plugins`, `~/.cargo/registry`) are checked.
- Files that contain a credential in a known format: a private key block, or a GitHub, Stripe live, AWS, Slack, npm, Google, GitLab, Anthropic or OpenAI key. The file is not sent, and the read is handled like a check that could not finish: blocked by default, or read unchecked with a warning when `fail_mode` is `open`. Nothing is cut out of a file before it is sent, so an injection can't hide inside a fake key. Placeholders such as `github_pat_XXXXXXXX` and a key header with no key body don't count. Of 2,608 third-party docs files from npm packages, none was held back.
- Gitignored files. The exception is third-party dependency folders such as `node_modules`, `vendor` and `site-packages`, which are always checked because other people wrote them.
- Files in a repository you listed as trusted (see Settings).

Everything else in scope is sent as it is. The hook does not look for passwords written in ordinary files (`password: ...`), so keep those in `.env` or another gitignored file.

Scope: by default, documentation and data files: README, CHANGELOG, `AGENTS.md`, `CLAUDE.md`, `*.md`, `*.txt`, `*.rst`, `*.html`, `*.json`, `*.yaml`, `*.toml` and similar. A symlink counts as in scope if its own name or its target's is. Source code and lock files are checked only when you set the scope to `all`.

Up to 221,000 characters are checked: from the start of the file, or, when Claude reads a large file from a line offset, from that line. If more of the file is shown than was checked, Claude Code shows a notice.

Each verdict is cached on your machine by a hash of the text, for 7 days. Reading the same text again costs no check.

The hook runs git with repository hooks and fsmonitor commands switched off, so a downloaded repository's `.git/config` cannot run a command through it.

### What happens on a verdict

- **Safe:** the read goes ahead as normal. Your usual permission rules still apply.
- **Flagged:** the read is blocked. Claude is told which file was flagged and why, and is asked to tell you instead of reading the file another way.
- **The check could not finish** (network error, timeout, service error): the hook retries once, then blocks the read by default. Set `fail_mode` to `open` to let it go ahead with a warning instead. Every check finishes within 25 seconds, inside Claude Code's 30-second hook limit, so a slow check is blocked by the hook rather than skipped by Claude Code.
- **Rejected key or monthly limit reached:** the read goes ahead unchecked, with a warning, so a billing problem doesn't stop your work.

### Measured cost

Measured on 1 December 2026 against the production API, in the default (balanced) mode, from a laptop:

- Latency: we ran the hook on 200 README and changelog files from third-party npm packages, one at a time, with no cache. Time per checked file, including the API call:

  | File size | Files | Median | 90th percentile | Slowest |
  |---|---|---|---|---|
  | Up to 10,000 characters | 153 | 2.0 s | 2.6 s | 4.5 s |
  | 10,000 to 45,000 | 43 | 2.5 s | 3.5 s | 4.8 s |
  | Over 45,000 (sent as one batch) | 4 | 3.7 s | 4.1 s | 4.1 s |

  A cached file takes no API call.
- Blocked clean files: 0 of the 200 were flagged. All 200 are ordinary package documentation.
- Checks that could not finish: 0 of the 200 on the final run. An earlier run, before the hook retried, had 2 of 200; with one retry, all 47 of the largest files, those 2 included, finished.
- Checks per session: across 71 Claude Code sessions on one developer's machine over 60 days, the median session read 6 files, and 0 of them were in the default scope. At the 90th percentile a session read 35 files, 6 in scope, 4 of them distinct. With the cache, a session at the 90th percentile used about 4 checks. These sessions are one person's work, so treat this as one data point, not an average.

### Limits

- It covers the Read tool. Text Claude gets through Bash (`cat`, `gh issue view`), WebFetch, Grep or other MCP servers is not checked by the hook. The skill asks Claude to check that text with the MCP tools, which Claude decides when to call.
- It checks files as text. It does not look inside images or PDFs, which Claude reads by its own path.
- If Node is missing or the hook crashes, Claude Code treats that as a non-blocking error and the read goes ahead.
- A file with a secret-like name or in a secret folder (`.env.example`, `.docker/README.md`) is never sent, so Claude reads it unchecked even when `fail_mode` is `closed`. A repository can use such a name to put text past the hook. When the file is committed to the repository, Claude Code shows a notice that it was not checked.
- Git settings come from the repository on your machine. `trusted_repos` trusts a repository by its `origin`, and gitignored files are skipped by the repository's own ignore rules (`.gitignore`, `.git/info/exclude`). A repository you unpacked from an archive brings its own `.git` folder, so it can claim a trusted origin or ignore its own files. Files committed to a repository you cloned can't be gitignored, so they are always checked. Remotes containing `..`, `@` or `%` in the path are never treated as trusted.
- A Read from a line offset in a file over 20 MB can't be checked, so it is blocked when `fail_mode` is `closed`.
- If Claude asks Read for more than 221,000 characters at once, only the first 221,000 are checked, and Claude Code shows a notice.

### Settings

Set these in `/plugin` under SafePrompt:

| Setting | Values | Default |
|---|---|---|
| `scope` | `docs`, `all`, `off` | `docs` |
| `fail_mode` | `closed` (block the read), `open` (read unchecked, with a warning) | `closed` |
| `trusted_repos` | Comma-separated git remote prefixes never sent, for example `github.com/your-org` | empty |

## The MCP tools

- `validate_prompt` checks one text, up to 50,000 characters.
- `validate_prompts` checks several texts in one call.

Each result says whether the text is safe. If it is not, the result gives the threat category and the reasoning. Claude decides when to call these tools, so they are a soft layer; the Read hook is the hard gate for files. To check every input in your own app, call the HTTP API or use the LangChain handler. See https://docs.safeprompt.dev.

The MCP tools do not inspect tool descriptions from other MCP servers.

## Privacy

Text that the hook or the tools check is sent to the SafePrompt API at api.safeprompt.dev for analysis. See https://safeprompt.dev/privacy for retention and sharing.

## Development

```
node --test test/
claude plugin validate ./
```

## Support

https://safeprompt.dev/contact

## License

MIT
