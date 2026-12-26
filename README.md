# Meldkin Desktop Client

Open-source local MCP agent that connects your local workspace to **Gemini Web**, **Claude Web**, and **ChatGPT Web** through a single endpoint (`https://mcp.meldkin.com/mcp`) — without uploading your repository to the cloud.

## Quick Start (3 Steps)

1. **Download the client:** Grab the latest release archive for **Windows (`x86_64`)** or **Linux (`x86_64`)** from [GitHub Releases](https://github.com/solo-code-com/meldkin_client/releases/latest) and extract it (keep `skills-catalog/` next to the binary).
   - *Windows SmartScreen note:* Unsigned beta binaries may trigger a SmartScreen prompt. Click **More info → Run anyway**, or build from source below.
   - *macOS users:* Prebuilt macOS binaries are not included in this beta release yet — please build from source using Cargo below.
2. **Create a Beta account & Device Token:** Sign up at `https://mcp.meldkin.com/beta/register` (or sign in at `https://mcp.meldkin.com/account`), register a device, and copy the one-time `device_token`.
3. **Configure & Connect:** Run `meldkin-desktop`, open `http://127.0.0.1:18099` in your browser, paste your `device_token` in **Settings**, add workspace directories in **Roots**, then connect `https://mcp.meldkin.com/mcp` as a custom MCP connector in your AI Web client.

## Custom Skill Directories

`meldkin-desktop` automatically discovers `skills-catalog/` next to the binary (65 curated MIT skills included). You can add extra local skill directories in the **Skills** tab of the local dashboard.

## Build from Source

```bash
cargo build --release -p meldkin-desktop
```

The release binary is output to `target/release/meldkin-desktop` (or `target\release\meldkin-desktop.exe` on Windows).

## License

MIT — see [LICENSE](LICENSE).
