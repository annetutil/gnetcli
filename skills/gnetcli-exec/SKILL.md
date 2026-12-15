---
name: gnetcli-exec
description: >-
  Execute network-device commands through annetutil/gnetcli using its official
  GitHub release CLI, with a Go-library fallback when needed. Handle SSH
  authentication, choose the correct device profile, and verify command
  output/error/status. Use when asked to run commands through gnetcli, query a
  MikroTik/RouterOS or another supported device with gnetcli, or automate an
  interactive network CLI without a gRPC service. Not for developing vendor
  drivers, deploying gnetcli servers, or changing network configuration unless
  the user explicitly authorizes those changes.
---

# Execute commands with Gnetcli

Use Gnetcli for the device interaction, not an OpenSSH remote command or a
substitute device service. OpenSSH may inspect connection settings or provide an
explicitly authorized local transport tunnel, but its output is not evidence
that a command ran through Gnetcli.

## Prepare the CLI and connection

1. Identify the actual device address, port, login, OS/profile, exact commands
   and approved scope. Ask for missing connection details rather than guessing
   users, trying passwords, or scanning.
2. Download the **CLI asset** from the official
   [GitHub releases](https://github.com/annetutil/gnetcli/releases), using
   [release selection and verification](references/releases.md). Match the OS
   and architecture, verify SHA-256, record the resolved release tag and run
   `-h`. No source checkout or Go installation is required for this path. Do not
   download the server asset or silently install emulation/software.
3. Follow [CLI commands and result checks](references/cli.md). Use flags and
   devtype names supported by the downloaded version, not assumptions from a
   different checkout. **RouterOS uses `ros`, not `mikrotik` or `routeros`**.
   The profile adjusts terminal-login options itself; normally pass the base
   username without manually adding a `+...` suffix.

Keep downloaded binaries and private command results in a temporary directory
or user-approved cache, outside source repositories. Do not change project
versions, branches, dependencies or device settings to make a query work.

## Authentication and host keys

- Prefer the existing `SSH_AUTH_SOCK` agent. Check availability with `ssh-add -l`
  without dumping key material; signing through the agent needs no private-key
  extraction or forwarding to the device.
- Inspect `ssh -G ALIAS` for non-secret connection settings. Do not equate
  Gnetcli config support with OpenSSH: pass the actual resolvable address,
  explicit port and login. The checked release's `-use-ssh-config` builds
  credentials, not `HostName`, `Port`, `ProxyJump` or `ProxyCommand` routing.
  Credential lookup uses the supplied `-hostname`; an alias-only identity entry
  must not be assumed to match its resolved IP. Do not silently edit SSH config.
- For a password, use a protected local file and `-password-file` only if `-h`
  lists it. Do not put secret values in chat, argv, source, logs or fixtures.
  Without supplied password credentials, an auth failure does not produce an
  interactive password prompt: stop and ask for a secure local setup.
- The checked v1.3.26 CLI has no host-key verification option; `-use-ssh-config`
  does not add one. Disclose this limitation. If verification is required, do
  not silently bypass it or claim the CLI checked `known_hosts`.
- For requirements the release CLI cannot meet (such as enforced host-key
  checking or a directly supplied identity file), explain the limitation and
  use [the optional Go API example](references/go-api.md) only with an available,
  user-approved source checkout. This is a fallback, not an installation
  prerequisite. It supports `-identity-file` without printing key contents;
  encrypted keys should be loaded into the existing agent by the user.

## Verify and report

A successful download or SSH connection is not task completion. Require:

- No transport/context error and an acceptable process exit code.
- A valid result for **each exact requested command**, with `status == 0`, empty
  `error`, and output consistent with that command. CLI exit code 0 alone does
  not prove command success; do not hide device errors with `-q`.
- For `/system resource print`, actual RouterOS resource fields such as
  `version`, `uptime` and `board-name`; do not count a mock response, banner,
  permission failure or unrelated output as a successful live test.

Queries do not authorize reboot, upgrade, configuration writes or credential
changes. Supply `-question` answers only for explicitly approved interactions,
never a blanket "yes". On authentication failure, stop and clarify the user or
secure credential source; do not cycle through accounts. On a timeout,
distinguish connect/login/prompt/echo/read stages before changing limits.
Debug/trace data can be sensitive: keep it private and redact before sharing.
Do not patch prompt regexes or dependencies as an incidental workaround.

Report the release tag, asset/platform, profile, exact command, status, relevant
output and limitations. Distinguish live execution from offline checks. Do not
save real target details, credentials or raw device output in the reusable skill.
