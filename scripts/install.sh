#!/bin/sh
# reeve's installer for macOS and Linux (Windows: install.ps1).
#
#   curl -fsSL https://github.com/EdwardShen125/reeve/releases/latest/download/install.sh | sh
#   REEVE_VERSION=v0.9.0 sh install.sh        # a version instead of the latest
#   sh install.sh --version v0.9.0 --dir ~/.reeve/bin
#
# It downloads the release manifest and its minisign signature, verifies them
# against the release key pinned below (with minisign when it is installed,
# else with a warning), downloads this platform's archive, checks its sha256
# against the manifest, and installs the one binary the archive holds into
# REEVE_INSTALL_DIR (default ~/.reeve/bin). Nothing is run from the network
# before it is checked. While the repository is private, GitHub answers 404
# to an anonymous download: the files then come through `gh` (gh auth login).
set -eu
# pipefail where the shell has it (bash 3.2, zsh, ksh; dash before 0.5.13 has none).
if (set -o pipefail 2>/dev/null); then set -o pipefail; fi

REEVE_REPO="EdwardShen125/reeve"
REEVE_RELEASE_BASE="https://github.com/$REEVE_REPO/releases/download"
# The release key's line (the second line of the .pub file): the key every
# release's manifest is signed under and every binary pins. REEVE_RELEASE_KEY
# replaces it for a key rotation, or for a test; nothing else should.
REEVE_RELEASE_KEY="${REEVE_RELEASE_KEY:-RWRGFipeO5jWuG3AsCaGSp1t21grrUJHKW+l1REz1lUcufcItYaI19ys}"

usage() {
	cat <<'EOF'
usage: install.sh [--version VERSION] [--dir DIR] [--help]

Installs reeve from its GitHub release into DIR (default ~/.reeve/bin): the
manifest and its minisign signature are verified against the release key
pinned in this script (with minisign when it is installed; otherwise the
archive's sha256 is checked against the manifest, with a warning), and the
binary the archive holds is put in place.

  --version VERSION   install VERSION (0.9.0 or v0.9.0); default: the latest
  --dir DIR           the install directory (default: ~/.reeve/bin)
  --help              this text

Environment: REEVE_VERSION and REEVE_INSTALL_DIR stand for the two options;
REEVE_MANIFEST_URL is the manifest's url when it is not the GitHub release's
(a LAN mirror of a dist, for instance); REEVE_RELEASE_KEY replaces the
pinned key (a key rotation, or a test). While the repository is private the
release answers 404 to curl, and the files are downloaded through `gh`
instead: `gh auth login` first.
EOF
}

die() {
	echo "install.sh: $*" >&2
	exit 1
}

VERSION="${REEVE_VERSION:-}"
INSTALL_DIR="${REEVE_INSTALL_DIR:-}"
MANIFEST_URL="${REEVE_MANIFEST_URL:-}"
while [ $# -gt 0 ]; do
	case "$1" in
	--version)
		[ $# -ge 2 ] || die "--version needs a version"
		VERSION="$2"
		shift 2
		;;
	--version=*)
		VERSION="${1#--version=}"
		shift
		;;
	--dir)
		[ $# -ge 2 ] || die "--dir needs a directory"
		INSTALL_DIR="$2"
		shift 2
		;;
	--dir=*)
		INSTALL_DIR="${1#--dir=}"
		shift
		;;
	--help | -h)
		usage
		exit 0
		;;
	*)
		die "unknown argument: $1 (try --help)"
		;;
	esac
done

# The version: the manifest's spelling has no v, the tag and the urls have one.
TAG=""
if [ -n "$VERSION" ]; then
	VERSION="${VERSION#v}"
	TAG="v$VERSION"
fi
if [ -z "$INSTALL_DIR" ]; then
	INSTALL_DIR="${HOME:-}/.reeve/bin"
fi
case "$INSTALL_DIR" in
"~/"*)
	INSTALL_DIR="${HOME:-}/${INSTALL_DIR#\~/}"
	;;
esac
[ -n "$MANIFEST_URL" ] || {
	if [ -n "$TAG" ]; then
		MANIFEST_URL="$REEVE_RELEASE_BASE/$TAG/manifest.json"
	else
		MANIFEST_URL="$REEVE_RELEASE_BASE/latest/download/manifest.json"
	fi
}

for tool in curl tar awk uname mktemp; do
	command -v "$tool" >/dev/null 2>&1 || die "$tool is required and not found"
done

OS=$(uname -s)
ARCH=$(uname -m)
case "$OS" in
Darwin) OS=darwin ;;
Linux) OS=linux ;;
*)
	die "unsupported OS $OS (on Windows use install.ps1)"
	;;
esac
case "$ARCH" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*)
	die "unsupported architecture $ARCH (amd64 and arm64 are built)"
	;;
esac

# Everything is downloaded into one directory that goes away with the script.
TMP=$(mktemp -d "${TMPDIR:-/tmp}/reeve-install.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' INT TERM

# gh_download NAME [TAG]: the file of the release (the latest without a tag)
# through gh, the way into a private repository's release. The login is
# checked once a run.
GH_CHECKED=""
gh_download() {
	if [ -z "$GH_CHECKED" ]; then
		if ! command -v gh >/dev/null 2>&1; then
			die "HTTP 404: the repository is private until 1.0, so the release needs a GitHub login, and gh is not installed; run \`gh auth login\` after installing it (https://cli.github.com), or build from source: go install github.com/EdwardShen125/reeve/cmd/reeve@latest"
		fi
		if ! gh auth status >/dev/null 2>&1 </dev/null; then
			die "HTTP 404: the repository is private until 1.0, and gh is not logged in; run \`gh auth login\` first"
		fi
		GH_CHECKED=1
	fi
	if [ -n "$TAG" ]; then
		gh release download "$TAG" --pattern "$1" --dir "$TMP" --clobber --repo "$REEVE_REPO" </dev/null ||
			die "gh could not download $1 from the $TAG release of $REEVE_REPO (gh's message is above)"
	else
		gh release download --pattern "$1" --dir "$TMP" --clobber --repo "$REEVE_REPO" </dev/null ||
			die "gh could not download $1 from the latest release of $REEVE_REPO (gh's message is above; is there a release?)"
	fi
	[ -s "$TMP/$1" ] || die "gh did not download $1 from the $REEVE_REPO release"
}

# fetch URL NAME: curl first; a 404 (the private repository) goes through gh.
fetch() {
	rm -f "$TMP/$2"
	CODE=$(curl -sS -L --retry 3 --retry-delay 2 -o "$TMP/$2" -w '%{http_code}' "$1" </dev/null) ||
		die "download failed: $1"
	case "$CODE" in
	2??)
		return 0
		;;
	404)
		rm -f "$TMP/$2"
		;;
	*)
		die "HTTP $CODE fetching $1"
		;;
	esac
	gh_download "$2"
}

fetch "$MANIFEST_URL" manifest.json
fetch "$MANIFEST_URL.minisig" manifest.json.minisig

# The manifest: the version, and this platform's asset with the archive's
# sha256. One field per line, the way reeve release-manifest writes it.
MVERSION=$(tr -d '\r' <"$TMP/manifest.json" | awk '/^ *"version":/ { sub(/^[^:]*: *"/, ""); sub(/".*$/, ""); print; exit }')
[ -n "$MVERSION" ] || die "the manifest at $MANIFEST_URL names no version"
if [ -n "$TAG" ] && [ "$MVERSION" != "$VERSION" ]; then
	die "the manifest is $MVERSION, you asked for $VERSION"
fi
ASSET=$(tr -d '\r' <"$TMP/manifest.json" | awk -v os="$OS" -v arch="$ARCH" '
	function val() { sub(/^[^:]*: */, ""); sub(/^"/, ""); sub(/",?$/, ""); return $0 }
	/"os":/ { o = val() }
	/"arch":/ { a = val() }
	/"name":/ { n = val() }
	/"url":/ { u = val() }
	/"sha256":/ { s = val() }
	/"size":/ { z = val(); if (o == os && a == arch) { print n; print u; print s; print z; exit } }')
[ -n "$ASSET" ] || die "the manifest lists no asset for $OS/$ARCH"
set -f
set -- $ASSET
set +f
NAME="${1:-}"
URL="${2:-}"
SHA="${3:-}"
[ -n "$SHA" ] || die "the manifest's $OS/$ARCH asset is incomplete"

# The signature: minisign when it is installed (a mismatch ends here), else
# the archive's hash alone, and the warning says so.
if command -v minisign >/dev/null 2>&1; then
	if ! minisign -Vm "$TMP/manifest.json" -P "$REEVE_RELEASE_KEY" </dev/null; then
		die "the manifest's signature does not verify under the pinned release key (minisign's output is above); refusing to install"
	fi
else
	echo "warning: manifest not signed-verified (minisign not found); archive hash checked" >&2
fi

fetch "$URL" "$NAME"
if command -v sha256sum >/dev/null 2>&1; then
	GOT=$(sha256sum "$TMP/$NAME" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
	GOT=$(shasum -a 256 "$TMP/$NAME" | awk '{print $1}')
else
	die "neither sha256sum nor shasum found: the archive's hash cannot be checked"
fi
[ "$GOT" = "$SHA" ] || die "sha256 mismatch for $NAME: the manifest says $SHA, the download hashed to $GOT"

mkdir "$TMP/x"
tar -xzf "$TMP/$NAME" -C "$TMP/x"
[ -f "$TMP/x/reeve" ] || die "$NAME holds no reeve binary (an archive holds the binary alone)"

# Into place under a temporary name, then renamed over: the rename is atomic
# and a daemon running from the old file keeps its own inode.
mkdir -p "$INSTALL_DIR"
chmod 755 "$TMP/x/reeve"
cp "$TMP/x/reeve" "$INSTALL_DIR/.reeve-installing.$$"
chmod 755 "$INSTALL_DIR/.reeve-installing.$$"
mv -f "$INSTALL_DIR/.reeve-installing.$$" "$INSTALL_DIR/reeve"

if ! OUT=$("$INSTALL_DIR/reeve" version </dev/null 2>&1); then
	die "installed to $INSTALL_DIR/reeve, but \`reeve version\` failed: $OUT"
fi
echo "reeve $MVERSION installed: $INSTALL_DIR/reeve"
echo "  reeve version: $OUT"
echo
echo "Next steps:"
case ":$PATH:" in
*":$INSTALL_DIR:"*) ;;
*)
	echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
	;;
esac
echo "  reeve doctor            # what is wrong here, each finding with its exact fix"
echo "  reeve service install   # the daemon as a user service"
echo "  reeve setup             # register reeve into the agent CLIs it finds"
