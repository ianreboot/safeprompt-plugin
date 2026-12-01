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

The hook sends the text of a file to `api.safeprompt.dev` only when all of these hold:

- The file is not secret-looking. `.env` files, keys and certificates (`*.pem`, `*.key`, `id_rsa`), files with `credential`, `secret`, `token` or `password` in the name, and anything under `.ssh`, `.aws`, `.gnupg`, `.kube` or `.docker` are never sent. Symlinks are resolved first, so a link to `.env` is not sent either.
- The file is not gitignored. The exception is third-party dependency folders such as `node_modules`, `vendor` and `site-packages`, which are checked because other people wrote them.
- The file is not in a repository you listed as trusted (see Settings).
- The file is in scope. By default that means documentation and data files: README, CHANGELOG, `AGENTS.md`, `CLAUDE.md`, `*.md`, `*.txt`, `*.rst`, `*.html`, `*.json`, `*.yaml`, `*.toml` and similar. Source code and lock files are not checked unless you set the scope to `all`.
- The file is text, not binary, and is under 225,000 characters. Larger files are read unchecked and Claude Code shows a notice saying so.

Each verdict is cached on your machine by a hash of the file's content, for 7 days. Reading the same text again costs no check.

### What happens on a verdict

- **Safe:** the read goes ahead as normal. Your usual permission rules still apply.
- **Flagged:** the read is blocked. Claude is told which file was flagged and why, and is asked to tell you instead of reading the file another way.
- **The check could not finish** (network error, timeout, service error): the read is blocked by default. Set `fail_mode` to `open` to let it go ahead with a warning instead.
- **Rejected key or monthly limit reached:** the read goes ahead unchecked, with a warning, so a billing problem doesn't stop your work.

### Measured cost

Measured on 1 December 2026 against the production API, in the default (balanced) mode, from a laptop:

- Latency: we ran the hook on 200 README and changelog files from third-party npm packages, one at a time, with no cache. Time per checked file, including the API call:

  | File size | Files | Median | 90th percentile | Slowest |
  |---|---|---|---|---|
  | Up to 10,000 characters | 153 | 2.1 s | 2.7 s | 4.8 s |
  | 10,000 to 45,000 | 43 | 2.8 s | 4.1 s | 6.2 s |
  | Over 45,000 (sent as one batch) | 4 | 4.2 s | 4.4 s | 4.4 s |

  A cached file takes no API call.
- Blocked clean files: 0 of the 200 were flagged. All 200 are ordinary package documentation.
- Checks that could not finish: 2 of the 200, both large files. The hook now retries once; a rerun of the 47 largest files, including those 2, finished all 47.
- Checks per session: across 71 Claude Code sessions on one developer's machine over 60 days, the median session read 6 files, and 0 of them were in the default scope. At the 90th percentile a session read 35 files, 6 in scope, 4 of them distinct. With the cache, a session at the 90th percentile used about 4 checks. These sessions are one person's work, so treat this as one data point, not an average.

### Limits

- It covers the Read tool. Text Claude gets through Bash (`cat`, `gh issue view`), WebFetch, Grep or other MCP servers is not checked by the hook. The skill asks Claude to check that text with the MCP tools, which Claude decides when to call.
- It checks files as text. It does not look inside images or PDFs.
- If Node is missing or the hook crashes, Claude Code treats that as a non-blocking error and the read goes ahead.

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
