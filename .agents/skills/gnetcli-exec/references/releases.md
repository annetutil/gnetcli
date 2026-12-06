# Download the official release CLI

Use [annetutil/gnetcli releases](https://github.com/annetutil/gnetcli/releases),
not a fork, the repository source archive, a server binary or `go install`.
Resolve the current stable release once through GitHub's API, or use the exact
release tag requested by the user. Record the resolved tag rather than relying
on an unrecorded moving `latest` URL.

The following example uses curl, Python 3 and a private temporary directory.
It chooses a real CLI asset, verifies the GitHub asset's SHA-256 digest and
extracts only the regular `cli` file. It does not modify a checkout or install
anything globally. For a pinned release, replace `/releases/latest` with
`/releases/tags/TAG` in the metadata URL.

```bash
set -eu
umask 077
work=$(mktemp -d)
curl --fail --location --silent --show-error --proto '=https' \
  --connect-timeout 10 --max-time 30 \
  https://api.github.com/repos/annetutil/gnetcli/releases/latest \
  -o "$work/release.json"

python3 - "$work" <<'PY'
import json
import platform
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
release = json.loads((root / "release.json").read_text())
if release.get("draft") or release.get("prerelease"):
    raise SystemExit("Expected a stable published release")
goos = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
goarch = {"arm64": "arm64", "aarch64": "arm64",
          "x86_64": "amd64", "AMD64": "amd64"}.get(platform.machine())
if not goos or not goarch:
    raise SystemExit("Unsupported OS/architecture; ask before choosing another runtime")
tag = release["tag_name"]
assets = {asset["name"]: asset for asset in release["assets"]}
name = f"cli-{tag}-{goos}-{goarch}.tar.gz"
if name not in assets and (goos, goarch) == ("darwin", "arm64"):
    # Use existing Rosetta only. Never install it implicitly.
    fallback = f"cli-{tag}-darwin-amd64.tar.gz"
    if fallback in assets:
        check = subprocess.run(["/usr/bin/arch", "-x86_64", "/usr/bin/true"],
                               capture_output=True)
        if check.returncode == 0:
            name = fallback
            print("No native arm64 asset; using amd64 with existing Rosetta", file=sys.stderr)
if name not in assets:
    raise SystemExit("No compatible CLI asset; report available assets and ask how to proceed")
asset = assets[name]
digest = asset.get("digest") or ""
if not digest.startswith("sha256:") or len(digest) != 71:
    raise SystemExit("No SHA-256 asset digest; obtain a trusted published SHA-256 checksum first")
if not asset["browser_download_url"].startswith(
        "https://github.com/annetutil/gnetcli/releases/download/"):
    raise SystemExit("Unexpected asset download origin")
(root / "asset.json").write_text(json.dumps(asset))
print("Selected release", tag, "asset", name)
PY

url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["browser_download_url"])' "$work/asset.json")
curl --fail --location --silent --show-error --proto '=https' \
  --connect-timeout 10 --max-time 120 "$url" -o "$work/cli.tar.gz"

python3 - "$work" <<'PY'
import hashlib
import json
import shutil
import sys
import tarfile
from pathlib import Path

root = Path(sys.argv[1])
asset = json.loads((root / "asset.json").read_text())
expected = asset["digest"].split(":", 1)[1]
if hashlib.sha256((root / "cli.tar.gz").read_bytes()).hexdigest() != expected:
    raise SystemExit("SHA-256 mismatch; do not execute the download")
with tarfile.open(root / "cli.tar.gz", "r:gz") as archive:
    members = [m for m in archive.getmembers()
               if m.isfile() and Path(m.name).name == "cli"]
    if len(members) != 1:
        raise SystemExit("Expected exactly one regular CLI executable")
    with archive.extractfile(members[0]) as source, (root / "cli").open("xb") as output:
        shutil.copyfileobj(source, output)
(root / "cli").chmod(0o700)
PY

BIN="$work/cli"
"$BIN" -h
```

As checked on 2026-12-06, v1.3.26 supplies `cli-v1.3.26-linux-amd64.tar.gz`
and `cli-v1.3.26-darwin-amd64.tar.gz`, but no native arm64 CLI. The example
prefers a native asset if a future release adds one. On Apple Silicon, amd64
needs already installed Rosetta; on other unsupported platforms, do not rename
an incompatible binary or pretend an asset exists. Do not install emulation
without the user's approval.

GitHub's asset digest verifies download integrity over HTTPS; it is not an
independent signature. A `.md5` sidecar is not a substitute for SHA-256. If the
API lacks the digest, use a trusted official SHA-256 manifest covering the
**selected CLI archive**, or stop and explain the missing verification.

Read the downloaded binary's `-h` before using it. In checked v1.3.26,
`-password-file`, `-use-ssh-config`, `-command`, `-json` and `-devtype ros` exist;
`-identity-file` and a host-key-checking flag do not. Do not mix Go-example flags
or server flags into a release CLI invocation.
