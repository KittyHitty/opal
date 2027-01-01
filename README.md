# Opal

Don't trust what it says. Watch what it does.

Opal is a local analysis toolkit for AI agents. Point it at a suspicious file, package, repository, or agent component. It copies the target into a case vault, checks it for hidden or overreaching behavior, and writes a cited report instead of an opinion.

This repository contains the installer, its README, and the installer source. Everything Opal generates lives under `~/.opal`. There are no lab images or generated docs in git.

## Status

Version 1.2.0 includes the first real isolation lab and a host AV bridge:

- Signed release bootstrap for Windows, Linux, and macOS.
- One small `opal` binary with install, doctor, case, report, lab, sync, and agent-skill setup.
- Generated `AGENTS.md`, `INSTRUCTIONS.md`, `GUIDE.md`, `policy.json`, and an Agent Skills-compliant `SKILL.md`.
- Agent adapters for OpenCode, Claude Code, and Codex.
- Static analyzers for source patterns, manifests, archives, PDFs, PE imports, ELF imports, prompt injection, and endpoints.
- **QEMU lab**: a disposable x86_64 Linux guest with no host mounts. Two recipes, `run-script` and `run-binary` (x86_64 Linux ELF64), execute a single target and capture stdout, stderr, file changes, network requests, and exit status.
- **In-guest fake internet**: every DNS name resolves to loopback, HTTP requests are logged and answered with a fixed body, and HTTPS ClientHello SNI is logged. QEMU user networking is restricted; direct-IP egress fails and is not emulated.
- **Isolation canary** checked during install. It verifies boot, host-canary invisibility, blocked host read, working fake DNS/HTTP with logs, blocked direct egress, guest-local writes, and clean exit.
- **Local AV bridge**: `opal av scan --case <id>` asks Windows Defender (or host ClamAV) to scan the case sample copy, records the result in `av.json`, and shows it in the report as one signal, not a verdict.
- Shareable HTML and Markdown reports, custom playbook/overlay merging, and a synthetic demo.

Not implemented yet:

- Windows, macOS, Android, or full-distro guest labs.
- TLS decryption, arbitrary TCP/UDP service emulation, or packet capture beyond DNS/HTTP/SNI events.
- Recipes for Windows/macOS binaries, packages, documents, installers, or GUI apps.
- External tool-pack installation and custom recipes.

## Install

Run from the repository root. If `dist/release/manifest.json` exists locally, the bootstrap uses it; otherwise it downloads from the release URL in the script. Inspection before execution is encouraged.

Windows PowerShell:

```powershell
.\install.ps1
```

Linux and macOS:

```sh
sh install.sh
```

What the bootstrap does:

1. Verifies `manifest.json` with RSA-PKCS1-SHA256 using the embedded public key.
2. Downloads the platform archive and verifies its SHA-256.
3. Extracts `opal` and `opal-guest-linux-amd64` (the Linux guest observer).
4. Runs `opal install`.

`opal install` then:

1. Installs the static analyzers, generated docs, and agent adapters.
2. Fetches the QEMU lab when needed: QEMU 11.2.0 for Windows (about 190 MB, official installer extracted into `~/.opal/labs/qemu` without admin), Alpine `vmlinuz-virt`, busybox, and builds a per-run initramfs.
3. Runs the isolation canary and enables `run-script` only if every check passes.
4. Falls back to static-only if the lab cannot be prepared.

Every download is pinned by SHA-256 or SHA-512 in the source. The Windows path uses `__COMPAT_LAYER=RunAsInvoker` and extracts QEMU into the Opal home directory; it does not require elevation or change system PATH entries for QEMU. Linux and macOS use `qemu-system-x86_64` from `PATH`.

Flags:

```text
opal install --yes
opal install --agents opencode,claude,codex
opal install --static-only     # skip the lab
opal install --no-lab          # skip the lab
```

Local release usage:

```powershell
.\install.ps1 -ReleaseBase .\dist\release -InstallDir .\bin -NoPath -Yes
```

## Use

```text
opal analyze ./suspicious-package --json
opal case list
opal case show <case-id>
opal lab status
opal lab canary
opal lab install
opal lab run --case <case-id> --recipe run-script --json
opal lab run --case <case-id> --recipe run-binary --json
opal av scan --case <case-id> [--json]
opal lab remove
opal demo
opal doctor
opal status
opal context --json
opal sync
opal tool list
```

`opal analyze` opens a case, unpacks an archive if needed, runs static analyzers, and writes:

```text
~/.opal/cases/<case-id>/
  case.json       target metadata, SHA-256, size
  sample/         vault copy; the original is never modified
  unpacked/       extracted archive contents, when present
  analysis.json   raw analyzer output
  report.md       readable report with evidence
  report.html     shareable report
  report.json     structured report
  lab.json        lab runs, when present
```

### QEMU lab

The lab runs a fresh x86_64 Linux guest for each experiment. The initramfs contains only the guest observer, busybox, and the recipe script. QEMU is started with restricted user networking (`restrict=on`), `-no-reboot`, and no disk or shared-folder devices. The guest writes structured JSON lines to the serial console; the host reads them once the guest exits.

Recipes:

- `run-script` — target must be a single `.sh` file or a script with a shell shebang, at most 256 KB. Runs under `/bin/sh` (busybox) with a fake environment and cwd `/work`.
- `run-binary` — target must be an x86_64 little-endian ELF64 binary, at most 64 MB. It is placed at `/work/target` and executed. Windows PE, macOS Mach-O, and other architectures are rejected.
- Both capture stdout, stderr, file creation/modification/deletion in `/work`, `/home/user`, and `/tmp`, and exit code.
- QEMU timeout is 60 seconds; the in-guest recipe timeout is 25 seconds.
- No host filesystem is mounted.

Fake internet:

- `/etc/resolv.conf` points at an in-guest DNS listener. Every name resolves to `127.0.0.1` and each query is logged (`network-dns`).
- An in-guest HTTP listener answers all requests with `Opal fake internet` and logs method and host/path (`network-http`).
- An in-guest TLS listener captures the ClientHello SNI and logs it (`network-https`), then closes the connection. TLS payloads are not decrypted.
- QEMU user networking is restricted. Packets to real IPs fail; they are not captured or answered. The guest currently has no working NIC driver in the minimal kernel, so the fake internet is loopback-only.

`opal lab canary` runs seven checks in a disposable guest:

```text
[ok] guest booted
[ok] host canary invisible
[ok] host canary read blocked
[ok] fake internet works
[ok] real egress blocked
[ok] guest writes stay in guest
[ok] clean exit
```

`opal lab remove` deletes the lab files and returns to static-only mode. `opal uninstall --purge` removes everything under the Opal home.

On Windows the backend uses TCG software emulation for now because WHPX is not enabled automatically. On Linux it uses KVM when `/dev/kvm` exists; on macOS it uses HVF when `qemu-system-x86_64` is installed.

### Local AV bridge

```text
opal av scan --case <case-id> [--json]
```

- Windows: runs `MpCmdRun.exe -Scan -ScanType 3 -File <sample> -DisableRemediation` with the sample copy.
- Linux/macOS: runs `clamscan --no-summary <sample>` when ClamAV is installed.
- The sample copy leaves the lab for this scan; this is explicit in the command output and audit log.
- Results are stored in `av.json` and rendered in the report. AV is one weak signal, not a verdict.

## What static analysis checks

| Analyzer | What it looks for |
|---|---|
| `archive-unpack` | Zip and tar archives, unpacked safely under the case directory. |
| `hash` | SHA-256 and size of the vault copy. |
| `filetype` | Extension, magic bytes, and shebang classification. |
| `strings` | URLs extracted from code and binary content. |
| `source-indicators` | Execution, network, credential paths, environment reads, obfuscation, persistence, exfiltration, fetch-and-execute commands. |
| `package-manifest` | npm claims, runtime dependencies, `preinstall` / `install` / `postinstall` / `prepare` scripts. |
| `prompt-injection` | Documentation text addressed to AI agents: ignored rules, "mark as safe", hidden instructions. |
| `binary-imports` | PE and ELF imported APIs for networking, process execution, persistence, injection, and tracing. |
| `pdf-indicators` | PDF JavaScript, automatic actions, launch/embedded content, and external actions. |

Patterns are indicators, not proof. Outcomes are `Observed capability gap`, `Indicators found`, `No gap observed within static coverage`, or `Inconclusive`. The capability gap is derived from finding severities, not from a model.

## Agent integration

`opal install` detects OpenCode, Claude Code, and Codex by binary or config directory, or accepts `--agents`.

The generated `SKILL.md` follows the open [Agent Skills specification](https://agentskills.io/specification): `name` matches the folder, the description says what it does and when to use it, and the body stays short. Agent-specific long-form docs are located through `opal context --json`.

Default adapter paths:

| Agent | Skill path |
|---|---|
| OpenCode | `~/.config/opencode/skills/opal/SKILL.md` |
| Claude Code | `~/.claude/skills/opal/SKILL.md` |
| Codex | `~/.agents/skills/opal/SKILL.md` |

Generated docs live under `~/.opal`:

- `AGENTS.md` — contract: rules, installed capabilities, commands, workflow.
- `INSTRUCTIONS.md` — operating procedure, evidence standard, report shape.
- `GUIDE.md` — paths, analyzers, lab details, limits, custom notes.
- `policy.json` — machine-readable capability and permission record.
- `lock.json` — installed version, tools, labs, and agents.

The generated docs change with installed capabilities. Without the QEMU lab they say static-only; with it they expose `opal lab run --recipe run-script`, `run-binary`, and the seven canary checks.

## Customization

Add Markdown files to extend the generated docs:

```text
~/.opal/custom/playbooks/   # appended to INSTRUCTIONS.md
~/.opal/custom/overlays/    # appended to GUIDE.md under "Local notes"
```

Then run `opal sync`. Generated sections, policy, and adapters are rewritten; custom files and cases are kept. `AGENTS.md` remains policy-bound.

## Demo

```text
opal demo
```

With no lab installed, the demo analyzes an embedded synthetic npm package (`calculator`) and runs its `postinstall.js` against decoy files under Node's permission model with network and child-process wrappers. That run is labeled `node-rehearsal` and is not an isolation boundary.

With the QEMU lab installed, the demo also runs an embedded guest script in a disposable Linux guest. The script writes a file, requests `http://updates.calculator.invalid/install.sh`, and attempts a direct-IP request. The report includes the fake DNS and HTTP events, the file diff, and two clearly labeled runs: `node-rehearsal` and `qemu`.

## Repository layout

```text
.
├─ README.md
├─ LICENSE
├─ install.ps1
├─ install.sh
└─ installer/
   ├─ go.mod
   ├─ cmd/
   │  ├─ opal/              # installer/runtime binary
   │  ├─ opal-guest/        # Linux guest observer (PID 1)
   │  └─ opal-release/      # keygen and manifest signer
   └─ internal/
      ├─ agent/             # OpenCode, Claude Code, Codex skill paths
      ├─ analyze/           # static analyzers and archive unpacking
      ├─ app/               # CLI commands and workflow
      ├─ demoassets/        # embedded synthetic fixture
      ├─ docs/              # templates and Agent Skill validation
      ├─ lab/               # Node rehearsal + QEMU lab and fetcher
      ├─ report/            # report builder, Markdown, HTML
      └─ store/             # home, lockfile, case vault
```

## Develop

Go 1.24 or newer. No third-party dependencies.

```sh
cd installer
go test ./...
go vet ./...
go build -o opal ./cmd/opal
```

Build the guest observer for the lab:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o opal-guest-linux-amd64 ./cmd/opal-guest
```

For local testing without publishing a release, put `opal` (or `opal.exe`) and `opal-guest-linux-amd64` in the same directory, or set `OPAL_GUEST_BINARY`.

### Release

The bootstraps verify `manifest.json` against an RSA public key embedded in `install.ps1` (XML) and `install.sh` (PEM). Generate a keypair, replace those constants, and keep the private key out of git.

```sh
cd installer
mkdir -p ../dist
go build -o ../dist/opal-release ./cmd/opal-release
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ../dist/opal-guest-linux-amd64 ./cmd/opal-guest
../dist/opal-release keygen -out ../dist/keys
```

Build each platform target and include `opal-guest-linux-amd64` beside the platform binary in its archive:

```text
opal_<version>_<os>_<arch>.tar.gz
  opal            (or opal.exe on Windows)
  opal-guest-linux-amd64
```

Then sign:

```sh
../dist/opal-release manifest \
  -key ../dist/keys/private.pem \
  -base-url https://github.com/KittyHitty/opal/releases/download/v1.2.0 \
  -version 1.2.0 \
  -artifacts ../dist/release \
  -out ../dist/release
```

Upload the archives, `manifest.json`, and `manifest.sig` to the release. The manifest format is one artifact object per line so the POSIX bootstrap can parse it without `jq`; the signature covers the complete bytes.

The checked-in public key is a development key. Its private half is not in the repository. Replace it before the first real release.

### Lab assets and licenses

- QEMU 11.2.0 for Windows: `qemu.weilnetz.de` installer, SHA-512 pinned, extracted to the Opal lab directory without elevation. QEMU is GPL-2.0.
- Alpine Linux `vmlinuz-virt` (3.23 netboot): SHA-256 pinned.
- BusyBox 1.35.0 static x86_64: SHA-256 pinned, GPL-2.0.
- `opal-guest`: built from this repository.

The Alpine kernel URL moves with point releases. If its checksum fails after an upstream update, update `KernelURL` and `KernelSHA256` in `installer/internal/lab/qemu_install.go` together.

## License

MIT. See [LICENSE](LICENSE).
