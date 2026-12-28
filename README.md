# agvet

`agvet` is a read-only, single-binary Go CLI for auditing AI agent configuration state, skill/instruction supply-chain risks, and MCP integrity.

## Installation

Install with Go:

```sh
go install github.com/ossamartinaaron09-ui/agvet/cmd/agvet@v0.1.0
```

Or download a static binary from [GitHub Releases](https://github.com/ossamartinaaron09-ui/agvet/releases).

## Quickstart

Scan the current repository:

```sh
agvet scan .
```

Fail on Medium severity findings and emit SARIF for CI:

```sh
agvet scan --strict
agvet scan . --strict --sarif > agvet.sarif
```

Create and verify a deterministic integrity lockfile (`agents.lock`):

```sh
agvet lock
agvet verify
```

## Commands

- `agvet scan [path] [--json] [--sarif] [--strict] [--ignore-file path]`
- `agvet lock [path] [--output agents.lock] [--ignore-file path]`
- `agvet verify [path] [--lockfile agents.lock] [--json] [--ignore-file path]`
- `agvet version`

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean scan or repository matches `agents.lock` |
| `1` | High/Critical findings (or Medium+ with `--strict`), or lockfile mismatch |
| `2` | CLI usage, I/O, or lockfile parse error |

## Demo

Reproducible terminal recording script at 1.0x speed: [`demo.tape`](demo.tape).
Exact captured output from `clean_repo` and `vulnerable_repo` fixtures: [`assets/demo.txt`](assets/demo.txt).

```sh
vhs demo.tape
```

## Checks

- **State (`AGV-STATE-001`..`004`)**: Hardcoded provider tokens, high-entropy literals, wildcard shell allowlists (`Bash(*)`, `full-auto`, `npm publish`, `rm -rf`, `curl | sh`, `git push --force`), and unignored local agent state files.
- **Supply Chain (`AGV-SC-001`..`003`)**: Hidden prompt injections in HTML comments, Markdown link titles, code blocks, and MCP schemas; invisible zero-width, bidi override, Unicode Tag, and mixed-script homoglyph characters; stealth exfiltration commands (`base64 -d | sh`, `curl` with env interpolation, webhooks, credential path reads).
- **Integrity (`AGV-INT-001`..`003`)**: Missing or empty `deny` permission rules, direct `.env` file bindings, and plaintext credentials inside MCP server `env` blocks.
- **Lockfile (`agvet lock` / `agvet verify`)**: Canonicalized SHA-256 digests of instruction files, MCP server metadata (without secret values), and agent permission lists.

## Known Limitations & False Positives

- **Regex and entropy heuristics vs. AST/semantic analysis**: Detection relies on deterministic regexes, JSON/TOML structure checks, and Shannon entropy rather than full Markdown/shell AST parsing or LLM semantic intent analysis. Long opaque literals can trigger `AGV-STATE-002` unless replaced with environment variable placeholders (`${VAR}`), and obfuscated multi-step shell payloads outside known patterns may not be matched.
- **Placeholder and test-fixture false positives**: Documentation or test fixtures in `SKILL.md` or `AGENTS.md` showing example tokens, `base64 -d | sh`, or `~/.ssh` paths will trigger findings; exclude fixture or reference directories via `.agvetignore`.
- **Homoglyph and Unicode scope**: `AGV-SC-002` inspects mixed Latin+Cyrillic/Greek tokens, bidirectional override/isolate characters (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E..U+200F`), Unicode Tag characters (`U+E0000..U+E007F`), and a fixed set of zero-width characters; pure non-Latin scripts or confusables outside Cyrillic/Greek are not flagged.
- **No dynamic execution or sandbox inspection**: `agvet` performs static, read-only inspection within the target directory and skips symlinks; it does not execute MCP servers, inspect runtime container/sandbox isolation, or read user-global configuration files outside the repository.
