#!/usr/bin/env sh
# NeuroSploit CLI installer for Linux and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/JoasASantos/NeuroSploit/v5.0.2/install-cli.sh | sh
#
# Pin the tag in that URL. `main` is a moving target, and a pipe to a shell runs whatever is there at
# the moment you run it — which is exactly the thing this script then refuses to do with the binary.
#
# What it does: works out your platform, downloads the release archive, **verifies it against the
# checksum the release publishes**, and puts `neurosploit` and `agents_md/` somewhere you can use them.
# A checksum mismatch aborts and deletes the download; a release with no checksum is a loud warning
# rather than a refusal, because older releases predate SHA256SUMS and this script should still install
# them when you ask for one by name.
#
# This is the CLI only. `install.sh` in the same repository sets up the Docker Compose stack, which is a
# different thing entirely, and issue #171 was partly about how easy that was to confuse.
#
# Options, all optional:
#   NS_REF=v5.0.2     the release to install (default: the latest one GitHub reports)
#   NS_DIR=~/.local   where to put it (default: ~/.local, so bin/ is usually already on PATH)
#   NS_NO_VERIFY=1    install without checking the checksum. Do not.

set -eu

SLUG='JoasASantos/NeuroSploit'
FALLBACK_REF='v5.0.2'
DIR="${NS_DIR:-$HOME/.local}"
REF="${NS_REF:-}"

c_info='\033[36m'; c_ok='\033[32m'; c_warn='\033[33m'; c_bad='\033[31m'; c_off='\033[0m'
info() { printf "${c_info}[*]${c_off} %s\n" "$*"; }
ok()   { printf "${c_ok}[+]${c_off} %s\n" "$*"; }
warn() { printf "${c_warn}[!]${c_off} %s\n" "$*" >&2; }
die()  { printf "${c_bad}[x]${c_off} %s\n" "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }
have curl || have wget || die 'need curl or wget'
fetch() { if have curl; then curl -fsSL "$1"; else wget -qO- "$1"; fi; }
fetch_to() { if have curl; then curl -fsSL "$1" -o "$2"; else wget -qO "$2" "$1"; fi; }

# ---------------------------------------------------------------- platform
case "$(uname -s)" in
  Linux)  os=linux ;;
  Darwin) os=macos ;;
  *) die "unsupported system: $(uname -s). On Windows, download the release archive from https://github.com/JoasASantos/NeuroSploit/releases, or run the console with Docker." ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=x64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
label="$os-$arch"

# ---------------------------------------------------------------- version
if [ -z "$REF" ]; then
  REF="$(fetch "https://api.github.com/repos/$SLUG/releases/latest" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
fi
if [ -z "$REF" ] && have git; then
  # No API needed: the tag list over plain git answers when the API is rate-limited.
  REF="$(git ls-remote --tags --refs "https://github.com/$SLUG.git" 'v*' 2>/dev/null |
    sed 's|.*/||' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1 || true)"
fi
if [ -z "$REF" ]; then
  REF="$FALLBACK_REF"
  warn "GitHub could not be reached, so the version was not looked up."
  warn "Installing the built-in fallback $REF, which may be older than the current release."
  warn "To install a specific version instead:  NS_REF=v5.0.2 sh install-cli.sh"
fi

asset="neurosploit-$REF-$label.tar.gz"
info "NeuroSploit $REF — $label → $DIR"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

info "downloading $asset"
fetch_to "https://github.com/$SLUG/releases/download/$REF/$asset" "$tmp/$asset" ||
  die "no release asset $asset for $REF. Check the release page for what was published."

# ---------------------------------------------------------------- verify
#
# The hash is computed here and compared against what the release says. A mismatch means the bytes are
# not the bytes that were built, whatever the reason, and nothing is installed.
sha_of() {
  if have sha256sum; then sha256sum "$1" | cut -d' ' -f1
  elif have shasum; then shasum -a 256 "$1" | cut -d' ' -f1
  elif have openssl; then openssl dgst -sha256 "$1" | awk '{print $NF}'
  else echo ''
  fi
}

got="$(sha_of "$tmp/$asset")"
if [ "${NS_NO_VERIFY:-}" = '1' ]; then
  warn "NS_NO_VERIFY=1: the download was not verified. sha256 $got"
elif [ -z "$got" ]; then
  warn "no sha256 tool on this machine (sha256sum, shasum or openssl) — nothing verified this download."
else
  want="$(fetch "https://github.com/$SLUG/releases/download/$REF/$asset.sha256" 2>/dev/null |
    grep -oE '^[0-9a-f]{64}' | head -n 1 || true)"
  if [ -z "$want" ]; then
    want="$(fetch "https://github.com/$SLUG/releases/download/$REF/SHA256SUMS" 2>/dev/null |
      grep -F " $asset" | grep -oE '^[0-9a-f]{64}' | head -n 1 || true)"
  fi
  if [ -z "$want" ]; then
    warn "$REF publishes no checksum for $asset — nothing verified this download."
    warn "  sha256 $got"
    warn "  Compare it against the release page before you trust this binary."
  elif [ "$got" != "$want" ]; then
    rm -f "$tmp/$asset"
    die "checksum mismatch for $asset: the release says $want, the download is $got. Nothing was installed."
  else
    ok "sha256 verified ($got)"
  fi
fi

# ---------------------------------------------------------------- install
tar -xzf "$tmp/$asset" -C "$tmp"
src="$(find "$tmp" -maxdepth 2 -type f -name neurosploit -perm -u+x | head -n 1)"
[ -n "$src" ] || die 'no neurosploit binary in the archive'
base="$(dirname "$src")"

mkdir -p "$DIR/bin" "$DIR/share/neurosploit"
install -m 0755 "$src" "$DIR/bin/neurosploit"
if [ -d "$base/agents_md" ]; then
  rm -rf "$DIR/share/neurosploit/agents_md"
  cp -R "$base/agents_md" "$DIR/share/neurosploit/agents_md"
  ok "$(find "$DIR/share/neurosploit/agents_md" -name '*.md' | wc -l | tr -d ' ') playbooks in $DIR/share/neurosploit/agents_md"
fi

ok "installed $DIR/bin/neurosploit"
"$DIR/bin/neurosploit" --version || die 'the binary does not run on this machine'

case ":$PATH:" in
  *":$DIR/bin:"*) ;;
  *)
    warn "$DIR/bin is not on your PATH. Add it:"
    printf '    export PATH="%s/bin:$PATH"\n' "$DIR"
    ;;
esac

# The CLI reads the library from NEUROSPLOIT_AGENTS_DIR, or from beside the binary. Say so rather than
# writing to a shell profile the operator did not ask us to touch.
if [ -d "$DIR/share/neurosploit/agents_md" ]; then
  printf '\n'
  info 'To use the playbook library from anywhere, add this too:'
  printf '    export NEUROSPLOIT_AGENTS_DIR="%s/share/neurosploit/agents_md"\n' "$DIR"
fi
