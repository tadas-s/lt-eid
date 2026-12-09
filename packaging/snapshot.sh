# Sourced by make-sources.sh and make-deb.sh, in the top of the tree. Sets:
#   version     the version of Cargo.toml
#   snapshot    empty when HEAD is the v$version tag and nothing tracked is
#               changed; otherwise <commits since the last v* tag>.git<hash>,
#               with .dirty added for uncommitted changes
#   prerelease  1 when v$version isn't tagged yet (the commits leading up to
#               it), so such a snapshot sorts before the release; else 0
# Needs the tags: a shallow clone has none.

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)

if ! desc=$(git describe --tags --long --dirty --abbrev=7 --match 'v*'); then
	echo "$0: no v* tag found (a shallow clone?)" >&2
	exit 1
fi
# v0.1.2-3-g32e9a1e[-dirty]; old tags have a dash of their own (v0.1.0-16).
dirty=
if [[ $desc == *-dirty ]]; then
	dirty=.dirty
	desc=${desc%-dirty}
fi
hash=${desc##*-g}
desc=${desc%-g*}
count=${desc##*-}
tag=${desc%-*}

prerelease=0
[ "$tag" = "v$version" ] || prerelease=1
snapshot=
[ "$prerelease$count$dirty" = 00 ] || snapshot=$count.git$hash$dirty
