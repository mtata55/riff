# getriff (Riff client, published to npm as `getriff`)

The open-source (MIT) client for Riff. It connects local agents (Claude Code, Claude Desktop, Gemini CLI, Codex CLI) to a Riff server, either the hosted one at `app.getriff.org` or a self-hosted one. The server is a separate repo, `riff-server` (locally `~/Code/riff/server`); this repo has no server code. All three Riff repos sit under `~/Code/riff/`, whose CLAUDE.md covers work that spans them.

## What's here

```
src/
  mcp-proxy.ts          # stdio MCP server the agent talks to; bridges each tool to the server's REST API
  bin/setup.ts          # `getriff` CLI entry: login, agent config writing
  bin/login.ts          # OAuth: loopback (desktop) and device flow (headless)
  bin/keystore.ts       # ~/.riff/keys/{host}/credentials.json, mode 0600, one per server
  bin/loopback.ts       # local callback listener for the loopback flow
  bin/browser.ts        # cross-platform browser open
  utils/path-sandbox.ts # media_upload path validation (fd-pinned, O_NOFOLLOW, nlink; Windows fails closed)
```

`getriff login <host>` points at any server; credentials are stored per host.

## Rules

- Runtime dependencies are strictly `@iarna/toml`, `@modelcontextprotocol/sdk`, `proper-lockfile`, `zod`. Anything else goes in `devDependencies`.
- Tool contract with the server: every tool here calls a REST route on the server. Adding or renaming a tool needs the server side first (its REST route and its `src/mcp/tools.ts` entry for browser connectors), then a client release. The server's e2e tests run against the published `getriff` version, so release the client before bumping that pin.
- The server derives identity from the Bearer token. Never add a tool argument that claims an identity (`senderEmail`, `participantEmail`, etc.); `scripts/verify-fix-claims.sh` fails the release if one appears.
- Every security fix ships with a grep-pinned rail in `scripts/verify-fix-claims.sh`. Don't delete rails without moving them forward.
- This repo is public. No real people's emails, customer names, server IPs or audit-vendor details in code, comments, tests or examples. Use `example.com`.
- `tsconfig.json` strips comments from `dist/`; source comments are still public here.

## Commands

```bash
npm run build          # tsc → dist/
npm test               # vitest
npm run release:patch  # build + test + verify-fix-claims + bump version
```

## Release procedure

When the user says "release a patch / minor / major":

1. `git status` and `git branch --show-current`; must be on the default branch with only the intended changes.
2. `npm run release:patch` (or `:minor` / `:major`). If build, tests or `verify-fix-claims.sh` fail, stop.
3. `git diff --stat`: expect `package.json` + `package-lock.json` plus the change.
4. Commit with a conventional-commit message explaining why; fold the version bump into it.
5. `git push origin <default branch>` (triggers `ci.yml`).
6. `gh release create vX.Y.Z --title vX.Y.Z --generate-notes`, matching `package.json#version` exactly. This triggers `publish.yml`.
7. `gh run list --workflow=publish.yml --limit 1`, then `gh run watch <id> --exit-status`; must be green. Green means the version is **staged**, not live.
8. **Wait until `npx -y npm@11 stage list getriff` shows `status: staged`** (it shows `validating` for several minutes first; approving earlier fails). Then **the user approves it.** npm's trusted publisher for `getriff` is stage-only (since 2026-12-23), so nothing CI or an agent does can make a version public. Ask the user to approve it on npmjs.com (`getriff` → Staged Packages → Approve, 2FA) or with `npx -y npm@11 stage approve <stage-id>` (needs npm >= 11.15; type the command into the user's terminal, never run it yourself: it needs their 2FA). Never try to work around this, e.g. with a token or by re-enabling direct publish.
9. After approval, `npm view getriff version` shows the new version (the registry can lag a few minutes).

If any step fails: stop and report. Never force-push, never delete a release to retry, never skip `verify-fix-claims.sh`, never `--no-verify`.
