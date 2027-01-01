#!/bin/sh
# Opal bootstrap for Linux and macOS. Downloads a signed release and runs `opal install`.
set -eu

if [ -n "${OPAL_RELEASE_BASE:-}" ]; then
  RELEASE_BASE="$OPAL_RELEASE_BASE"
else
  script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
  if [ -f "$script_dir/dist/release/manifest.json" ]; then
    RELEASE_BASE="$script_dir/dist/release"
  else
    RELEASE_BASE="https://github.com/KittyHitty/opal/releases/latest/download"
  fi
fi
INSTALL_DIR="${OPAL_INSTALL_DIR:-$HOME/.local/bin}"

PUBKEY_PEM='-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuQkyipnwAH9+mqU0O4y4
FoBDc+Zc6xZv/19430wmfpLkbsKMxnGAXuRzfxw0XVgrTmIrKoFDa+erraeIcNth
/UqVR9Iflwo9vZt0red31RSPz6Rfs4wnRdEXdBIRAX/64smpu6hBw6RDmJC4aCMX
AQ0zhw+Fa54c6CPq5LghHtjXtGjJDrA1aXy8EBhSFbeK78ArG1smEAMvg9AmIpws
/SXIDCwey58ADHdsybP98bPX9Ya4DoyvDqNRJL7eqTonubnMCfz1zfb6R/aMW67G
C8G+N3wCp7h3e8w+qgJUGVv3F/hobD3yYDytk1cTgUESF0JK2VwtR71qdic8itUn
AQIDAQAB
-----END PUBLIC KEY-----'

fail() {
  printf 'Opal installer: %s\n' "$1" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is required"
}

fetch() {
  src="$1"
  dst="$2"
  case "$src" in
    http://*|https://*)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$src" -o "$dst" || fail "download failed: $src"
      elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dst" "$src" || fail "download failed: $src"
      else
        fail "curl or wget is required"
      fi
      ;;
    file://*)
      cp "${src#file://}" "$dst" || fail "cannot read $src"
      ;;
    *)
      cp "$src" "$dst" || fail "cannot read $src"
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "sha256sum or shasum is required"
  fi
}

need tar
need openssl

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported operating system: $(uname -s)" ;;
esac

case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac

RELEASE_BASE="${RELEASE_BASE%/}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/opal-install.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT INT TERM HUP

printf 'Verifying Opal release manifest...\n'
fetch "$RELEASE_BASE/manifest.json" "$tmp/manifest.json"
fetch "$RELEASE_BASE/manifest.sig" "$tmp/manifest.sig"
printf '%s\n' "$PUBKEY_PEM" > "$tmp/public.pem"
openssl base64 -d -A -in "$tmp/manifest.sig" -out "$tmp/manifest.sig.bin" 2>/dev/null || fail "manifest signature is not valid base64"
if ! openssl dgst -sha256 -verify "$tmp/public.pem" -signature "$tmp/manifest.sig.bin" "$tmp/manifest.json" >/dev/null 2>&1; then
  fail "manifest signature verification failed"
fi

line="$(grep -F "\"os\":\"$os\",\"arch\":\"$arch\"" "$tmp/manifest.json" | head -n 1 || true)"
[ -n "$line" ] || fail "no build for $os/$arch in this release"
url="$(printf '%s\n' "$line" | sed -n 's/.*"url":"\([^"]*\)".*/\1/p')"
sha="$(printf '%s\n' "$line" | sed -n 's/.*"sha256":"\([^"]*\)".*/\1/p')"
[ -n "$url" ] && [ -n "$sha" ] || fail "malformed release manifest"

version="$(sed -n 's/^  "version": "\([^"]*\)".*/\1/p' "$tmp/manifest.json")"
printf 'Downloading Opal %s for %s/%s...\n' "${version:-unknown}" "$os" "$arch"
fetch "$RELEASE_BASE/$(basename "$url")" "$tmp/opal.tar.gz"
actual="$(sha256_file "$tmp/opal.tar.gz")"
[ "$actual" = "$sha" ] || fail "artifact checksum mismatch"

mkdir -p "$INSTALL_DIR"
tar -xzf "$tmp/opal.tar.gz" -C "$INSTALL_DIR"
chmod +x "$INSTALL_DIR/opal"
[ -x "$INSTALL_DIR/opal" ] || fail "release archive did not contain opal"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) printf 'Note: add %s to your PATH to run opal from any directory.\n' "$INSTALL_DIR" >&2 ;;
esac

exec "$INSTALL_DIR/opal" install "$@"
