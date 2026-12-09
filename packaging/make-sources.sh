#!/bin/bash
# Put what packaging/lt-eid.spec needs into the rpmbuild SOURCES directory:
# a tarball of this tree (uncommitted changes included), the vendored Rust
# crates, the OpenSC patches, the Release (lt-eid-release) and, if missing,
# the OpenSC snapshot.
set -euo pipefail
cd "$(dirname "$0")/.."

. packaging/snapshot.sh
opensc_commit=$(sed -n 's/^%global opensc_commit //p' packaging/lt-eid.spec)
opensc_version=0.27.1^$(sed -n 's/^%global opensc_snapdate //p' packaging/lt-eid.spec)git$opensc_commit
out=${SOURCES:-$(rpm --eval %_sourcedir)}
name=lt-eid-$version
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"

git ls-files --cached --others --exclude-standard -z |
	tar --null -T - --transform "s,^,$name/," -czf "$out/$name.tar.gz"

cargo vendor --locked --quiet "$tmp/vendor" >/dev/null
tar -C "$tmp" -cJf "$out/$name-vendor.tar.xz" vendor

cp packaging/*.patch "$out/"

# 1 for the v$version tag; a snapshot after it sorts above that release, and
# one before it (v$version not tagged yet) below.
if [ -z "$snapshot" ]; then
	echo 1
else
	echo $((1 - prerelease)).$snapshot
fi > "$out/lt-eid-release"

opensc_tar="$out/opensc-$opensc_version.tar.gz"
if [ ! -e "$opensc_tar" ]; then
	git -C "${OPENSC_SRC:-$HOME/src/OpenSC}" archive --prefix=opensc-0.27.1/ \
		-o "$opensc_tar" "$opensc_commit"
fi

echo "Release: $(cat "$out/lt-eid-release")"
ls -l "$out/$name.tar.gz" "$out/$name-vendor.tar.xz" "$opensc_tar"
