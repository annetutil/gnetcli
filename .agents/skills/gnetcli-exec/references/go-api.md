# Optional Go API fallback with verified host keys

The normal path downloads a ready-made CLI release and needs no source checkout.
Use this fallback only when the release CLI cannot meet the task requirements
and a user-approved Gnetcli checkout is available. It uses Gnetcli's device
mapping, SSH streamer and `Device.ExecuteCtx`, not OpenSSH command execution. It does not
start a gRPC service or modify the checkout's dependencies.

Copy the Go block below into a private temporary `main.go` outside the checkout.
From the verified module directory, build it with the module's current versions:

```bash
cd "$GNETCLI_ROOT"
work=$(mktemp -d)
# Save the Go block below as "$work/main.go".
go build -mod=readonly -o "$work/gnetcli-api" "$work/main.go"
"$work/gnetcli-api" -hostname 192.0.2.1 -port 22 -login operator -devtype ros \
  -known-hosts "$HOME/.ssh/known_hosts" -command '/system resource print'
```

This example accepts one command per invocation and outputs the same JSON
array shape as the CLI. The target key must already be trusted in `known_hosts`;
non-default ports use the standard `[host]:port` entry. It uses only the existing
SSH agent, an explicitly authorized identity file, or a protected password file.
Use `-identity-file /path/to/private-key` to select a specific unencrypted key;
this disables implicit agent use for that invocation. An encrypted key must be
loaded into the agent by the user, not decrypted with a passphrase in argv.
It intentionally does not interpret SSH aliases, jump hosts or config options.
Use an explicit local tunnel only when approved, preserve host-key verification
for the actual device, and describe that transport accurately.

```go
package main

import (
    "context"
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "os"
    "path/filepath"
    "strings"
    "time"
    "unicode/utf8"

    "github.com/annetutil/gnetcli/pkg/cmd"
    "github.com/annetutil/gnetcli/pkg/credentials"
    "github.com/annetutil/gnetcli/pkg/devconf"
    gssh "github.com/annetutil/gnetcli/pkg/streamer/ssh"
    "go.uber.org/zap"
    "golang.org/x/crypto/ssh"
    "golang.org/x/crypto/ssh/knownhosts"
)

type result struct {
    Cmd string `json:"cmd"`
    Output string `json:"output"`
    Error string `json:"error"`
    Status int `json:"status"`
}

func run() error {
    home, err := os.UserHomeDir()
    if err != nil {
        return err
    }
    host := flag.String("hostname", "", "Actual device address")
    port := flag.Int("port", 22, "SSH port")
    login := flag.String("login", "", "Device login")
    devtype := flag.String("devtype", "", "Registered Gnetcli profile")
    command := flag.String("command", "", "One exact authorized command")
    kh := flag.String("known-hosts", filepath.Join(home, ".ssh", "known_hosts"), "Trusted host keys")
    passwordFile := flag.String("password-file", "", "Optional protected UTF-8 password file")
    identityFile := flag.String("identity-file", "", "Explicit authorized SSH private key; use instead of agent")
    flag.Parse()
    if *host == "" || *devtype == "" || *command == "" || flag.NArg() != 0 || *port < 1 || *port > 65535 {
        return errors.New("hostname, devtype, command and a valid port are required; no positional arguments")
    }
    if *login == "" {
        *login = credentials.GetLogin()
    }
    hostKeyCheck, err := knownhosts.New(*kh)
    if err != nil {
        return fmt.Errorf("load trusted host keys: %w", err)
    }
    options := []credentials.CredentialsOption{credentials.WithUsername(*login)}
    if *identityFile != "" {
        key, err := os.ReadFile(*identityFile)
        if err != nil {
            return fmt.Errorf("read authorized identity file: %w", err)
        }
        if _, err := ssh.ParsePrivateKey(key); err != nil {
            var encrypted *ssh.PassphraseMissingError
            if errors.As(err, &encrypted) {
                return errors.New("encrypted identity: ask the user to load it into the SSH agent, then omit -identity-file")
            }
            return errors.New("unable to parse authorized identity file")
        }
        options = append(options, credentials.WithPrivateKeys([][]byte{key}))
    } else {
        options = append(options, credentials.WithSSHAgentSocket(credentials.GetDefaultAgentSocket()))
    }
    if *passwordFile != "" {
        data, err := os.ReadFile(*passwordFile)
        if err != nil {
            return fmt.Errorf("read password file: %w", err)
        }
        if !utf8.Valid(data) {
            return errors.New("password file is not UTF-8")
        }
        value := string(data)
        if strings.HasSuffix(value, "\n") {
            value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
        }
        options = append(options, credentials.WithPassword(credentials.Secret(value)))
    }
    profiles, err := devconf.InitDeviceMapping(zap.NewNop(), "")
    if err != nil {
        return err
    }
    factory, ok := profiles[*devtype]
    if !ok {
        return fmt.Errorf("unknown Gnetcli profile %q", *devtype)
    }
    connector := gssh.NewStreamer(*host, credentials.NewSimpleCredentials(options...),
        gssh.WithPort(*port),
        gssh.WithOnConfig(func(config *ssh.ClientConfig) error {
            config.HostKeyCallback = hostKeyCheck
            return nil
        }),
    )
    dev := factory(connector)
    defer dev.Close()
    ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
    defer cancel()
    if err := dev.Connect(ctx); err != nil {
        return fmt.Errorf("Gnetcli connect: %w", err)
    }
    response, err := dev.ExecuteCtx(ctx, cmd.NewCmd(*command,
        cmd.WithCmdTimeout(30*time.Second), cmd.WithReadTimeout(20*time.Second)))
    if err != nil {
        return fmt.Errorf("Gnetcli execute: %w", err)
    }
    row := result{Cmd: *command, Output: string(response.Output()),
        Error: string(response.Error()), Status: response.Status()}
    if err := json.NewEncoder(os.Stdout).Encode([]result{row}); err != nil {
        return err
    }
    if row.Status != 0 || row.Error != "" {
        return errors.New("device command failed; inspect JSON status/error")
    }
    return nil
}

func main() {
    if err := run(); err != nil {
        fmt.Fprintln(os.Stderr, err)
        os.Exit(1)
    }
}
```

The context bounds the entire connect/execute operation; the command and read
limits bound their respective stages. Increase them only for a demonstrated
need, not to mask incorrect prompt/echo detection. The ROS driver owns terminal
setup; do not replace it with a generic shell or append login flags twice.
For another supported OS, change `-devtype` and the command, not the transport.
