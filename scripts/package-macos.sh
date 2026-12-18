#!/usr/bin/env bash
# Packs the desktop app as a release carries it: Telrio.app with `desktop/telrio`'s version,
# signed (ad hoc, unless MACOS_SIGN_IDENTITY names a certificate), in a .tar.gz.
#
#   package-macos.sh <telrio binary> <out.tar.gz>
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <telrio binary> <out.tar.gz>" >&2
    exit 1
fi
binary=$1
archive=$2

root=$(cd "$(dirname "$0")/.." && pwd)
desktop=$root/desktop/telrio
version=$(sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$desktop/Cargo.toml")
if [[ -z $version ]]; then
    echo "package-macos.sh: could not read version from $desktop/Cargo.toml" >&2
    exit 1
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/telrio-package.XXXXXX")
trap 'rm -rf "$stage"' EXIT

app=$stage/Telrio.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
install -m 0755 "$binary" "$app/Contents/MacOS/telrio"
cp "$desktop/icons/icon.icns" "$app/Contents/Resources/icon.icns"
cp "$desktop/Info.plist" "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
codesign --force --sign "${MACOS_SIGN_IDENTITY:--}" --entitlements "$desktop/Telrio.entitlements" "$app"

mkdir -p "$(dirname "$archive")"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$stage" Telrio.app
