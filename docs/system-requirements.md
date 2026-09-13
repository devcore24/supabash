# System Requirements (Manual Install)

Supabash is designed for **Linux** (Kali/Ubuntu/Debian/WSL2). If you don’t use `install.sh`, you must install the required system binaries yourself.

## Debian/Ubuntu/Kali (APT)

Packages used across current wrappers are shown below; optional scanners such as Hydra and Nikto are not prerequisites for every baseline audit. Prefer `install.sh` for registry-pinned tools and installation checks.

```bash
sudo apt-get update -y
sudo apt-get install -y \
  python3 python3-pip python3-venv \
  git curl wget jq unzip \
  nmap masscan nikto sqlmap hydra gobuster ffuf whatweb \
  postgresql-client \
  sslscan dnsenum
```

Notes:
- On Ubuntu, you may need to enable `universe` for some packages: `sudo add-apt-repository universe && sudo apt-get update -y`.
- `rustscan`, `httpx`, `nuclei`, `trivy`, `enum4linux`, `ffuf`, and `searchsploit` are not consistently available as APT packages across distros/versions; `install.sh` includes automated install paths for several of these, and will skip (with warnings) anything it can’t find.
- Ubuntu 24.04 does not ship `enum4linux` as an APT package in many setups; prefer `enum4linux-ng` (installed by `install.sh`).
- Deferred tools in the historical [roadmap](../TODO.md) are not installation requirements. A working baseline does not require the entire optional toolset.

### Optional tools (manual alternatives)

#### httpx (HTTP probing / alive web targets)
Install from GitHub release (Linux example):
```bash
(
set -euo pipefail
tag="v1.10.0"
ver="${tag#v}"
asset="httpx_${ver}_linux_amd64.zip"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL -o "$tmpdir/$asset" "https://github.com/projectdiscovery/httpx/releases/download/${tag}/${asset}"
curl -fsSL -o "$tmpdir/checksums.txt" "https://github.com/projectdiscovery/httpx/releases/download/${tag}/httpx_${ver}_checksums.txt"
(cd "$tmpdir" && grep -E "[[:space:]]${asset}$" checksums.txt | sha256sum -c -)
unzip -q "$tmpdir/$asset" -d "$tmpdir/unpacked"
sudo install -m 0755 "$tmpdir/unpacked/httpx" /usr/local/bin/httpx
rm -rf "$tmpdir"
trap - EXIT
)
```

#### subfinder (subdomain discovery)
Install from GitHub release (Linux example):
```bash
(
set -euo pipefail
tag="v2.14.0"
ver="${tag#v}"
asset="subfinder_${ver}_linux_amd64.zip"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL -o "$tmpdir/$asset" "https://github.com/projectdiscovery/subfinder/releases/download/${tag}/${asset}"
curl -fsSL -o "$tmpdir/checksums.txt" "https://github.com/projectdiscovery/subfinder/releases/download/${tag}/subfinder_${ver}_checksums.txt"
(cd "$tmpdir" && grep -E "[[:space:]]${asset}$" checksums.txt | sha256sum -c -)
unzip -q "$tmpdir/$asset" -d "$tmpdir/unpacked"
sudo install -m 0755 "$tmpdir/unpacked/subfinder" /usr/local/bin/subfinder
rm -rf "$tmpdir"
trap - EXIT
)
```

#### katana (crawler/spider)
Install from GitHub release (Linux example):
```bash
(
set -euo pipefail
tag="v1.6.1"
ver="${tag#v}"
asset="katana_${ver}_linux_amd64.zip"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL -o "$tmpdir/$asset" "https://github.com/projectdiscovery/katana/releases/download/${tag}/${asset}"
curl -fsSL -o "$tmpdir/checksums.txt" "https://github.com/projectdiscovery/katana/releases/download/${tag}/katana-${ver}-checksums.txt"
(cd "$tmpdir" && grep -E "[[:space:]]${asset}$" checksums.txt | sha256sum -c -)
unzip -q "$tmpdir/$asset" -d "$tmpdir/unpacked"
sudo install -m 0755 "$tmpdir/unpacked/katana" /usr/local/bin/katana
rm -rf "$tmpdir"
trap - EXIT
)
```

#### enum4linux-ng (SMB enumeration)
```bash
sudo apt-get install -y smbclient samba-common-bin python3-impacket python3-ldap3 python3-yaml
sudo curl -fsSL https://raw.githubusercontent.com/cddmp/enum4linux-ng/v1.3.10/enum4linux-ng.py -o /usr/local/bin/enum4linux-ng
sudo chmod +x /usr/local/bin/enum4linux-ng
sudo sed -i '1c\#!/usr/bin/python3' /usr/local/bin/enum4linux-ng
```

#### searchsploit (Exploit-DB offline reference search)
On Kali Linux, `searchsploit` is commonly available via:
```bash
sudo apt-get install -y exploitdb
```

#### browser-use (browser-driven agentic validation)
```bash
pipx install uv
uv python install 3.12
pipx install --python "$(readlink -f "$(uv python find --managed-python 3.12)")" "browser-use==0.13.7"
pipx ensurepath
browser-use install
```

Supabash uses the isolated installation's Python interpreter and browser-use
library for guarded scans. That path enforces the engagement's exact origins
with `Browser.allowed_domains`. Native CLI runs, named sessions, and custom
commands are not accepted for guarded execution because they cannot provide the
same preventive boundary; the legacy deterministic CLI fallback is disabled.

These commands are for a fresh installation. For a broken or older installation, prefer
`./install.sh --upgrade-tools`: it recreates the named isolated environment with the
current pinned package, verifies the interpreter and public launcher, and installs browser
assets. Do not combine `pipx install --force` with `--python`: that does not reliably
recreate the old interpreter. No user-site pip fallback is used.

If only browser asset installation failed, retry after fixing the error shown in its log:
```bash
browser-use install
```

Credential options for Supabash:
- export `BROWSER_USE_API_KEY` in the shell that runs `supabash`
- or set `tools.browser_use.api_key` in `config.yaml`
- or set `tools.browser_use.api_key_env` and let Supabash map that env var to `BROWSER_USE_API_KEY`

An owner-only, gitignored `config.yaml` is a supported way to keep local keys; no `.env` file is required. Environment variables are an alternative. Never commit the private configuration or put real credentials in `config.yaml.example`.

#### NetExec (optional AD/Windows checks)

NetExec is not required for the network/web readiness baseline. The latest local install attempt failed while compiling its `aardwolf` dependency because Rust/Cargo was unavailable; the current installer does not yet provision that prerequisite, and repeated upgrade attempts alone will not repair it.

Keep this optional integration outside unattended client reporting until both installation and authentication-result interpretation are validated. A supplied credential being accepted does not by itself establish a vulnerability. See [known limitations](release-scope.md#known-limitations). Do not install an additional AD toolset merely to make every optional Doctor row green.

#### WPScan (native or optional Docker)

[Upstream WPScan](https://github.com/wpscanteam/wpscan/blob/master/README.md)
requires Ruby >=3.3 for version 4.x. The installer checks this before attempting a
pinned gem install. It does not upgrade system Ruby. On Ubuntu 24.04, the simpler path is:

```bash
# Docker must already work as your normal user; no automatic Docker setup occurs.
./install.sh --upgrade-tools --wpscan-docker
supabash doctor --deep
```

The installer pulls `wpscanteam/wpscan:v<tested-version>` and pins the launcher to the
downloaded image digest. There is no fallback to `latest`, no runtime image pull, and no
replacement of an existing native `wpscan` command. Supabash's wrapper and Doctor use the
same registry candidate selection for `wpscan` and `wpscan-docker`.

The container runs with the caller's UID/GID and Linux host networking. Only its dedicated
database/cache directory is mounted; project files, credentials, and the Docker socket
are not mounted. File-based CLI options unsupported by the launcher fail explicitly.
Host WPScan configuration and authentication environment variables are not imported;
use `tools.wpscan.api_token` in your private Supabash configuration so the wrapper passes
the intended token explicitly, or provide `--api-token` when invoking the shim directly.
Use Supabash's report output options instead of WPScan's file-output flags. A container
startup probe is not proof of fresh vulnerability data or a working WPScan API token.
The Docker installer also runs `wpscan-docker --update` to initialize the dedicated
database. If that fails, fix the reported error and retry that command; no scan success
is inferred from the version probe alone.
WPScan 4.x no longer enumerates plugins automatically. To request that coverage, set
`tools.wpscan.enumerate` explicitly (for example `vp,vt` for vulnerable plugins/themes).
Supabash preserves your selection rather than silently enabling broader enumeration.

#### Trivy APT signature warnings

The installer refreshes known legacy Trivy entries in `/etc/apt/sources.list.d/trivy.list`
using the [official repository key/source](https://github.com/aquasecurity/trivy-repo/blob/main/README.md)
before its first APT update. Custom/mixed entries are not silently rewritten. The normal
Trivy install uses a pinned checksummed `.deb`, so new installs do not add a Trivy APT source.
Never use `trusted=yes` or disable signature checks to work around an expired/missing key.

## Runtime notes

- `katana` is enabled by default in the current config template and participates in deep web baseline coverage unless disabled.
- `tools.nuclei.rate_limit` is the main runtime throttle for both baseline and targeted Nuclei scans.
- `tools.nuclei.normal_mode_broad_rate_limit` is optional and affects only the broad multi-target baseline pass in `normal` mode.
- Set `tools.nuclei.normal_mode_broad_rate_limit: 0` to fully honor `tools.nuclei.rate_limit`.
- SQLMap target harvesting is conservative: Supabash strips evidence suffixes from harvested URLs and blocks object-store listing-style query params such as `list-type`, `prefix`, and `delimiter` from becoming automatic SQLMap targets.
- `postgresql-client` provides `psql` and `pg_isready`, which Supabash uses for safe PostgreSQL readiness/auth-posture checks. If `psql` is missing, Supabash falls back to `pg_isready` and records a degraded posture signal instead of claiming auth was verified.

## Python dependencies
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
