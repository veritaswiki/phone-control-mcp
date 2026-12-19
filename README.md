# Phone Control MCP

Control an Android test device from a local MCP client over SSH. `phone_observe` returns a screenshot, interactive UI elements and device state. `phone_act` runs up to 25 actions in order and can return the updated screen. Start with a device that has no personal accounts or notifications.

## Requirements

- Linux or macOS with Node.js 22+, OpenSSH and Python 3. Use a Python virtual environment with Pillow for screenshot compression (`python3 -m pip install Pillow` in that environment). There are no npm dependencies.
- An Android device you administer with an existing SSH service. The remote account needs permission to run `input`, `wm`, `dumpsys`, `uiautomator` and `screencap`, and write to `/data/local/tmp`. An ordinary app shell may lack these permissions. Use the least privilege available.
- A dedicated alias in your local SSH configuration, for example `android-lab`. Verify the host fingerprint independently before trusting it. Check `ssh -o BatchMode=yes android-lab wm size` works without a prompt. This server does not install or configure SSH on the phone.

## Start locally

Set `PHONE_MCP_TOKEN` in both processes using your secret manager. Generate at least 32 random bytes and encode them as hex. Do not put the token in this repository or a command line. With the token already in your environment:

```sh
export PHONE_SSH_HOST=android-lab
npm start
```

Connect a trusted native client using Streamable HTTP at `http://127.0.0.1:8080/mcp`, with an `Authorization: Bearer <token>` header. Change the port with `PHONE_MCP_PORT`. Browser Origin headers are rejected. Authenticated `GET /healthz` lists enabled tools; it does not test the phone connection.

First call `phone_observe` with `{"include_screenshot":false}` to inspect the UI tree. On a test screen, try `phone_act` with `{"actions":[{"type":"tap","element_text":"Next"}]}`. For non-ASCII input the server may enable ADBKeyboard and broadcast base64-encoded text, then attempt to restore the original keyboard. Only use this feature with a trusted installation. Never type secrets this way.

## Trust boundary

Any client with the token can see private screen contents and operate apps. Screenshots and structured results can contain unredacted data and may be forwarded to model providers. Treat on-screen text as untrusted input. Require human approval for consequential actions. Do not share the token, proxy this service to a network, or use it for multiple users.

`PHONE_MCP_ADVANCED=1` additionally enables `phone_exec` and `phone_file`. This grants shell access and file modification with the SSH account's privileges, including deletion. Command filters are only accident guards. Sessions are shared across clients. Leave this mode off unless you need it on an isolated device.

The CLI does not keep audit or command output logs. SSH sockets live under `~/.cache/phone-control-mcp`. Explicit transfers persist in `~/.local/state/phone-control-mcp/xfer`. Interrupted operations may leave temporary UI dumps or scripts in `/data/local/tmp` on Android. Keep these locations private. Stop with Ctrl+C and rotate the token if access changes.

## Tests

Run `npm test` without a phone or credentials. The tests use loopback HTTP and simulated device responses. Do not attach real screenshots, UI dumps, SSH configuration or logs to issues.
