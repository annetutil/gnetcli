# Direct CLI execution

Download and verify the official release using [release setup](releases.md).
That workflow sets `work` to a private temporary directory and `BIN` to the
verified CLI executable. A source checkout and Go compiler are not required.
Use the selected binary's `-h` as the flag contract.

## One command with agent authentication

These are documentation-only addresses and usernames. Substitute the approved
actual target and login, and apply the host-key caveat in `SKILL.md` first.

```bash
umask 077
RESULT="$work/result.json"
"$BIN" -hostname 192.0.2.1 -port 22 -login operator -devtype ros \
  -command '/system resource print' -json > "$RESULT"
```

The CLI uses `SSH_AUTH_SOCK` by default, even without `-use-ssh-config`.
For another vendor, use the registered devtype shown by the current binary's
help and a command valid for that OS. A custom device YAML is passed through
`-dev-conf` only when the task needs an existing external profile.

For password authentication, add `-password-file /path/to/private-password` if
`-h` lists it. This file must be UTF-8; one final LF/CRLF is stripped, other
content is preserved. Use mode 600 (and a private directory), never print its
contents, and do not pass `-password` together with `-password-file`.

## Multiple commands and questions

The examined CLI splits the `-command` value on actual newline characters:

```bash
"$BIN" -hostname router.example.test -port 22 -login operator -devtype cisco \
  -command "$(printf 'show clock\nshow version')" -json > "$RESULT"
```

Do not use a literal backslash-n in ordinary single quotes. Do not assume stdin
is equivalent to a command list: the examined `-command -` path reads all stdin
as one command payload, unlike the newline-splitting `-command` argument.

`-question 'QUESTION:::ANSWER'` may be repeated. The CLI uses
`cmd.NewAnswerWithNL`, which appends a newline. Inspect the actual question and
get authorization for any changing action before providing an answer. Do not
invent device-specific confirmation text.

## Check the result, not only the process

`-json` emits an array of objects with `cmd`, `output`, `error`, and `status`.
Diagnostics go to stderr. The CLI can exit 0 with a nonzero device status.
After checking the process exit code, validate against the exact command list:

```bash
python3 - "$RESULT" '/system resource print' <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    rows = json.load(source)
expected = sys.argv[2:]
if not isinstance(rows, list) or len(rows) != len(expected):
    raise SystemExit("Missing or extra command results")
for row, command in zip(rows, expected):
    if row.get("cmd") != command or row.get("status") != 0 or row.get("error") != "":
        raise SystemExit("Device command failed or did not match the request")
    print(row["output"])
PY
```

A successful JSON check does not replace checking expected command content and
permission errors that a vendor's error regex might not recognize. Keep stdout
and stderr distinct, and do not use a pipeline that masks the runner's failure.

## Process-specific network failures

If Gnetcli reports `No route to host`, distinguish transport reachability from
Gnetcli parsing or authentication. A bounded route/TCP check to the approved
address is sufficient; do not scan ports or change router/firewall settings.
When SSH reaches authentication in the user's terminal but the agent process
cannot open TCP to the same address, compare execution environments and, on
macOS, ask the user to check the application's Local Network permission. This
is a possible cause, not proof. Do not bypass OS access controls by moving the
request into another app. Retry after the user fixes the approved access path.

## Optional source inspection

If behavior cannot be established from release help and documentation, inspect
the matching release tag's source. A source checkout is not a normal setup step;
never substitute unrelated local HEAD behavior for the downloaded version:

- `cmd/cli/cli.go`: flags, credential defaults, input splitting, result formatting.
- `pkg/devconf/devconf.go:InitDefaultDeviceMapping`: supported profile names.
- `pkg/server/server.go:BuildCredsFromSSHConfig` and `pkg/credentials/credentials.go`:
  the limited credentials-only SSH config integration.
- `pkg/streamer/ssh/ssh.go:NewStreamer/GetConfig`: host-key default and agent use.
- `pkg/device/ros/device.go`: terminal username suffix, prompt and error parsing.
