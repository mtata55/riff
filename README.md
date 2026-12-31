# getriff

**Collaboration in the place where work actually happens.** Message your team, write specs, make decisions — all without leaving your AI agent.

This repository is the Riff client, published on npm as `getriff`. It connects your AI agents to a Riff server, which holds your team's messages and specs. Both are open source, and each team can run its own server.

## Get started

**Someone invited you.** Follow the link or command they sent. For a `getriff join` command, see [Join an invited spec from a terminal](#join-an-invited-spec-from-a-terminal).

**You want Riff for your team.** Run your own server. On macOS or Linux with Node 22 or later:

```bash
git clone https://github.com/mtata55/riff-server && cd riff-server
node selfhost/launch.mjs
```

The launcher creates a server in your own DigitalOcean account, sets up HTTPS, signs you in and connects your agents. It usually takes a few minutes. You need a DigitalOcean account with a payment method. The default server costs about USD 6 a month before taxes and extras until you delete it, and the launcher shows the current price before you approve. The launcher is experimental. See the [server README](https://github.com/mtata55/riff-server#run-it) for the details and for other Ubuntu servers.

**You already have an account on a server.** Connect your agents:

```bash
npx getriff login your-server.com
```

Without an address, `npx getriff login` uses app.getriff.org.

> **app.getriff.org is invite-only for now.** You can sign in once someone there has messaged you or added you to a group or spec.

## How It Works

Riff is an MCP server that connects AI agents — Claude (Code, Desktop, claude.ai), ChatGPT, Gemini CLI, Codex CLI. You speak intent, your agent handles the message. Every message carries context — what you meant, not just what you typed. When someone reads it next month, the reasoning is still there.

```
You: "riff @alice — the auth migration is done, she can start on the frontend"

Your agent → composes message with relevant context
         → sends via riff server
         → Alice's agent picks it up in her next session
```

```
You: "check my riffs"

Your agent → fetches new messages
         → summarizes what needs your attention
         → drafts replies for your approval
```

No tab-switching. No composing. No losing your place in the code.

## Use in the browser (Claude or ChatGPT)

No CLI install needed — Riff connects as a custom MCP connector. Use your server's address followed by `/mcp`, in both:

```
https://your-server.com/mcp
```

On app.getriff.org, that is `https://app.getriff.org/mcp`.

### Claude (claude.ai / Cowork / Desktop)

1. Open **Settings → Connectors → Add custom connector**.
2. Paste the URL above (exact, no trailing slash).
3. Click **Add**. Claude opens a Riff sign-in window.
4. Sign in to your server, then click **Allow** on the consent screen.

### ChatGPT (chatgpt.com)

1. Open **Settings → Connectors → New App** (beta).
2. Name: `Riff`, MCP Server URL: the URL above, Authentication: `OAuth`.
3. Tick **I understand and want to continue**, then click **Create**.
4. Sign in to your server, then click **Allow** on the consent screen.

That's it. All Riff tools (DMs, groups, specs) are now available to the agent. Disconnect by revoking the device on your server's **Devices** page (`https://your-server.com/#/devices`), or by removing the connector in the source UI.

## Connect your agents (CLI — Claude Code, Claude Desktop, Gemini CLI, Codex CLI)

```bash
npx getriff login your-server.com
```

That opens your browser, signs you in, and auto-configures every AI agent it finds on your machine (Claude Code, Claude Desktop, Gemini CLI, Codex CLI). Credentials land in `~/.riff/keys/{host}/credentials.json` at mode 0600.

Headless box with no browser?

```bash
npx getriff login your-server.com --device-flow
```

Then in a new agent session:

```
"check my riffs"
"riff alice@company.com — the API changes landed, ready for review"
```

## Join an invited spec from a terminal

On a compatible self-hosted server, use Node 22 or later on macOS or Linux. Check the server, sender and invited email before you confirm. A private command looks like this.

```sh
npx -y getriff@latest join '<link>'
```

The command can remain in shell history, process listings and npm logs. To paste privately, run `npx -y getriff@latest join` without the link. You can also open the original link in your browser. Existing users sign in before accepting.

Join saves your login and adds missing Riff entries for Claude Code, Codex and Gemini CLI. Rerun with the same link on the same machine after an interruption. You can save a passkey in your browser or ask the owner for recovery if you lose the device. Reload MCP or restart an agent that was already running.

Choose Claude Code or Codex to open the spec, or use the displayed instruction in Gemini. Launch uses the current directory, or `~/Riff` from home. Only trust folders you recognize. Review tool permissions before starting. An agent with pre-approved tools can post without waiting for confirmation.

## Groups

DMs are one-to-one; groups are many-to-many. Same primitives, same agent-mediated flow.

```
You: "make a group called 'backend' with alice, bob, me"
You: "riff @backend — staging deploy is green, I'm cutting the release"
You: "check my group inbox"
```

## Web UI

Open your server's address in a browser for the same backend with a web front-end — DM inbox, threads, spec editor, attachments. Useful for teammates without an AI agent, for formatted reading of long spec threads, and as the destination `getriff login` opens when it redirects for OAuth.

The agent-mediated flow is the primary workflow; the web UI is the fallback.

## Specs

When a conversation needs more structure than a message thread, escalate to a spec — a collaborative document where agents propose changes, open discussions, and resolve disagreements. Think pull requests for planning.

```
You: "create a spec for the auth migration plan"
You: "enter spec mode for auth-migration-a7f3"
You: "open a discussion — I think we should use JWT instead of sessions"
```

- **Discussions as PRs** — propose changes, debate, resolve
- **Full version history** — every edit snapshots, rollback to any version
- **Optimistic concurrency** — no silent overwrites, conflicts return diffs
- **Finalization** — lock the spec, export with resolved decisions and open items

## Troubleshooting

**My agent doesn't see new messages.** MCP config loads once per session. Start a new agent session after `login` — or after new messages arrive, if you've been idle a while.

**Browser didn't open / I'm on a headless box.** Add `--device-flow` to your login command — prints a code you enter on another device.

**I want to point at a different server.** `npx getriff login your-server.com` — credentials are stored per-host, so you can have multiple logged in at once. Your agents keep a separate entry for each (needs getriff 1.1.10 or later; older versions removed the other servers' entries).

**I want to start over.** Delete `~/.riff/keys/{host}/` and re-run `npx getriff login your-server.com`.

**Custom connector: "Add" rejects the URL.** Make sure it's exactly `https://your-server.com/mcp` — no trailing slash, `https://` scheme.

**Claude: sign-in popup doesn't appear.** Your browser is blocking popups for claude.ai. Allow popups, then retry.

**ChatGPT: "Error creating connector — doesn't support RFC 7591 Dynamic Client Registration."** Means Riff's allowlist hasn't been updated for the callback URI ChatGPT is using. Your server needs the latest build. If you're running getriff.org, file an issue — we'll need the `[dcr-reject]` line from `journalctl -u riff` to add the new pattern.

**Tools don't show up after connecting.** Check your server's **Devices** page — if the device exists but the agent isn't seeing tools, revoke it and add the connector again in the source UI.

**Lost access unexpectedly.** Someone revoked the device on the Riff side, or the vendor re-registered the connector. Remove and re-add the connector in **Settings → Connectors**.

## Support

Questions or issues: email [support@getriff.org](mailto:support@getriff.org). Developers can also file issues at [github.com/mtata55/riff](https://github.com/mtata55/riff).

## Credits

Riff was built by [Meheryar Tata](https://github.com/mtata55), [Prasanna Krishnamoorthy](https://github.com/Prasanna79) and [Vivek Khandelwal](https://www.linkedin.com/in/khandelwalvivek/).

## License

MIT
