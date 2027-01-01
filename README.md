# Opal

Don't trust what it says. Watch what it does.

Opal is a local analysis toolkit for AI agents. Point it at a suspicious file, package, repository, or agent component. It copies the target into a case vault, checks it for hidden or overreaching behavior, and writes a cited report instead of an opinion.

This repository contains the installer, its README, and the installer source. Everything Opal generates lives under `~/.opal`. There are no labs, tool images, or generated docs in git.

## Status

Version 1.0.0 is the static-analysis core.

Implemented in this build:

- Signed release bootstrap for Windows, Linux, and macOS.
- One small `opal` binary with install, doctor, case, report, sync, and agent-skill setup.
- Generated `AGENTS.md`, `INSTRUCTIONS.md`, `GUIDE.md`, `policy.json`, and an Agent Skills-compliant `SKILL.md`.
- Agent adapters for OpenCode, Claude Code, and Codex.
- Static analyzers for source patterns, manifests, archives, PDFs, PE imports, ELF imports, prompt injection, and endpoints.
- Vaulted cases, JSON and Markdown reports, a shareable HTML report, and custom playbook/overlay merging.
- A synthetic `opal demo` with a labeled Node rehearsal run.

Not implemented in this build:

- Isolation labs. Arbitrary targets are never executed. The generated docs and reports say so.
- A Windows, macOS, or Linux guest VM, fake-network gateway, or native-app recipes.
- Local antivirus bridge.
- Installation of external tool packs or custom recipes.

The build is structured so a lab provider can be added without changing the case, policy, or report formats. Until one ships, treat Opal as a static triage tool.

## Install

The bootstraps pin a development public key and default to `https://github.com/getopal/opal/releases/latest/download`. Replace both with your own release location and key before publishing.

Download and inspect the script before running it.

Windows PowerShell:

```powershell
.\install.ps1
```

Linux and macOS:

```sh
sh install.sh
```

The bootstrap verifies `manifest.json` with RSA-PKCS1-SHA256, verifies the artifact checksum, extracts `opal`, and runs `opal install`. It needs no Node, Python, Java, Docker, or admin rights.

Useful flags:

```text
opal install --yes
opal install --agents opencode,claude,codex
opal install --static-only
```

The default is static-only in this build. `--yes` skips the confirmation prompt.

To test a local release without publishing anything:

```powershell
# Windows
.\install.ps1 -ReleaseBase .\release -InstallDir .\bin -NoPath -Yes
```

```sh
# Linux and macOS
OPAL_RELEASE_BASE=./release OPAL_INSTALL_DIR=./bin sh install.sh --yes
```

## Use

```text
opal analyze ./suspicious-package --json
opal case list
opal case show <case-id>
opal demo
opal doctor
opal status
opal context --json
opal sync
opal tool list
```

`opal analyze` opens a case, unpacks an archive if needed, runs the static analyzers, and writes:

```text
~/.opal/cases/<case-id>/
  case.json       target metadata, SHA-256, size
  sample/         vault copy; the original is never modified
  unpacked/       extracted archive contents, when present
  analysis.json   raw analyzer output
  report.md       readable report with evidence
  report.html     shareable report
  report.json     structured report
  lab.json        lab or rehearsal run, when present
```

Outcomes are deliberately narrow:

- `Observed capability gap` — at least one high-severity indicator was found.
- `Indicators found` — only medium- or low-severity indicators were found.
- `No gap observed within static coverage` — no rules matched. This is not a verdict that the target is safe.
- `Inconclusive` — no files could be inspected.

## What gets checked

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

Patterns are indicators, not proof. A high-severity finding means the artifact contains a capability worth explaining, not that it was observed doing harm. The full limits are in the generated `GUIDE.md`.

## Agent integration

`opal install` detects OpenCode, Claude Code, and Codex by binary or config directory, or accepts `--agents`.

The generated `SKILL.md` follows the open [Agent Skills specification](https://agentskills.io/specification): `name` matches the folder, the description says what it does and when to use it, and the body stays short. The skill locates its long-form docs through `opal context --json` instead of hard-coding home-directory paths.

Default adapter paths:

| Agent | Skill path |
|---|---|
| OpenCode | `~/.config/opencode/skills/opal/SKILL.md` |
| Claude Code | `~/.claude/skills/opal/SKILL.md` |
| Codex | `~/.agents/skills/opal/SKILL.md` |

Generated docs live under `~/.opal`:

- `AGENTS.md` — the contract: rules, installed capabilities, commands, workflow.
- `INSTRUCTIONS.md` — operating procedure, evidence standard, report shape.
- `GUIDE.md` — paths, analyzers, outcomes, archive limits, custom notes.
- `policy.json` — machine-readable capability and permission record.
- `lock.json` — installed version, tools, labs, and agents.

The skill only uses commands that exist in the binary. The prompt is not the security boundary: for arbitrary targets this build does not execute anything at all.

## Customization

Add Markdown files to extend the generated docs:

```text
~/.opal/custom/playbooks/   # appended to INSTRUCTIONS.md
~/.opal/custom/overlays/    # appended to GUIDE.md under "Local notes"
```

Then run:

```text
opal sync
```

`AGENTS.md`, `policy.json`, and the generated sections are rewritten. Custom files and cases are kept. `opal uninstall` removes generated files and adapters; add `--purge` to remove cases and custom files too.

## Demo

```text
opal demo
```

`opal demo` writes an embedded synthetic npm package named `calculator`, analyzes it statically, and runs its `postinstall.js` against decoy files under Node's permission model with network and child-process wrappers.

The report labels that run `node-rehearsal`, lists its note, and records the blocked operations. It is a fixture for showing the report format and event timeline. It is not a sandbox for untrusted targets, and the code says so in the report, the docs, and the source.

If Node is not installed, `opal demo` still runs static analysis and skips the rehearsal step.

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
   │  ├─ opal/              # the single installer/runtime binary
   │  └─ opal-release/      # keygen and manifest signer for releases
   └─ internal/
      ├─ agent/             # OpenCode, Claude Code, Codex skill paths
      ├─ analyze/           # static analyzers and archive unpacking
      ├─ app/               # CLI commands and workflow
      ├─ demoassets/        # embedded synthetic fixture
      ├─ docs/              # templates and Agent Skill validation
      ├─ lab/               # rehearsal runner and future lab boundary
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

Cross-compile checks:

```sh
GOOS=linux GOARCH=amd64 go build -o /tmp/opal-linux ./cmd/opal
GOOS=darwin GOARCH=arm64 go build -o /tmp/opal-darwin ./cmd/opal
GOOS=windows GOARCH=amd64 go build -o /tmp/opal.exe ./cmd/opal
```

### Release

The bootstraps verify `manifest.json` against an RSA public key embedded in `install.ps1` (XML) and `install.sh` (PEM). Generate a keypair, replace those constants, and keep the private key out of git.

```sh
cd installer
go build -o ../dist/opal-release ./cmd/opal-release
../dist/opal-release keygen -out ../dist/keys
```

Build `opal` for each target, put each binary in a `.tar.gz` named `opal_<version>_<os>_<arch>.tar.gz`, then sign:

```sh
../dist/opal-release manifest \
  -key ../dist/keys/private.pem \
  -base-url https://github.com/<org>/<repo>/releases/download/v1.0.0 \
  -version 1.0.0 \
  -artifacts ../dist/release \
  -out ../dist/release
```

Upload the artifacts, `manifest.json`, and `manifest.sig` to the release. The manifest format is one artifact object per line so the POSIX bootstrap can parse it without `jq`; the signature covers the complete bytes.

The checked-in public key is a development key. Its private half is not in the repository. Replace it before the first real release.

## License

MIT. See [LICENSE](LICENSE).
