#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Builds the freeipa-ng server image from this source tree:
#
#   container/build-ng.sh [--tag TAG]... [--rpm-repo DIR | --rpms DIR]
#                         [--keep-cache] [--no-prune] [--builder IMAGE]
#                         [--memory SIZE]
#
#   --tag TAG        additional tag (default tags:
#                    localhost/freeipa-ng-server:<version>-<gitsha> and
#                    localhost/freeipa-ng-server:wave4)
#   --platform OS/ARCH  build a single linux/amd64 or linux/arm64 image
#   --only-tag      omit implicit version and wave4 tags, disable pruning
#   --rpm-repo DIR   also export the dnf repository of the RPMs in the
#                    image to a new DIR (for RPM upgrade tests)
#   --rpms DIR       install the RPMs of the dnf repository DIR (RPMs and
#                    repodata, for example from --rpm-repo or a build in
#                    the builder image) instead of building them; the
#                    image version is the ipa-server version found there
#   --keep-cache     keep the intermediate build images (layer cache)
#   --no-prune       keep older images of this script that no container
#                    uses (default: removed, they are superseded)
#   --builder IMAGE  base image of the webui and RPM stages
#   --memory SIZE    memory limit of the build containers (default 4g)
#
# The build context is an export of the tracked and new (not ignored)
# files of the working tree, without .git and without generated files;
# the version of a git snapshot is computed here (the build has no git).
# Only podman runs on the host.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
repository=localhost/freeipa-ng-server
tags=()
platform=
only_tag=false
rpm_repo=
rpms=
keep_cache=false
prune=true
builder=
memory=${NG_BUILD_MEMORY:-4g}
lock=${NG_BUILD_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/freeipa-ng-build-ng.lock}

usage() {
	sed -n '/^#   container\/build-ng.sh/,/^# Only podman/p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

while [ $# -gt 0 ] ; do
	case "$1" in
		--platform) platform=${2:?} ; shift 2 ;;
		--only-tag) only_tag=true ; shift ;;
		--tag) tags+=("${2:?}") ; shift 2 ;;
		--rpm-repo) rpm_repo=${2:?} ; shift 2 ;;
		--rpms) rpms=$(cd "${2:?}" && pwd) ; shift 2 ;;
		--keep-cache) keep_cache=true ; shift ;;
		--no-prune) prune=false ; shift ;;
		--builder) builder=${2:?} ; shift 2 ;;
		--memory) memory=${2:?} ; shift 2 ;;
		-h|--help) usage ;;
		*) echo "Unknown option $1" >&2 ; usage ;;
	esac
done

# -- version (VERSION.m4; a snapshot like "make dist" does it) ------------------
m4_value() {
	sed -n "s/^define($1, *\\([^)]*\\))/\\1/p" "$top/VERSION.m4" | head -n 1 | tr -d ' '
}
base_version="$(m4_value IPA_VERSION_MAJOR).$(m4_value IPA_VERSION_MINOR).$(m4_value IPA_VERSION_RELEASE)$(m4_value IPA_VERSION_PRE_RELEASE)"
git_sha=$(git -C "$top" rev-parse --short=7 HEAD)
dirty=
if [ -n "$(git -C "$top" status --porcelain --untracked-files=no)" ] ; then
	dirty=-dirty
fi
version_suffix=
version=$base_version
tag_version=$base_version
if [ "$(m4_value IPA_VERSION_IS_GIT_SNAPSHOT)" = yes ] ; then
	# NG_SNAPSHOT_STAMP keeps the version of a previous build, so that an
	# unchanged tree reuses the cached RPM layers (with --keep-cache)
	stamp=${NG_SNAPSHOT_STAMP:-$(date -u +%Y%m%d%H%M)}
	version_suffix=".dev$stamp+git$git_sha"
	version=$base_version$version_suffix
	tag_version=$base_version.dev$stamp
fi
# PEP 440 and greater than 4.13.4 (C-P0-7); the runtime stage checks it
# again with the packaging module of the image
if python3 -I -c 'import packaging.version' 2> /dev/null ; then
	if ! python3 -I -c 'import sys
from packaging.version import Version
sys.exit(0 if Version(sys.argv[1]) > Version("4.13.4") else 1)' "$version" ; then
		echo "Version $version is not a PEP 440 version greater than 4.13.4." >&2
		exit 1
	fi
fi
if [ -n "$rpms" ] ; then
	if [ -n "$rpm_repo" ] ; then
		echo "--rpms and --rpm-repo exclude each other." >&2
		exit 2
	fi
	server_rpm=
	for candidate in "$rpms"/ipa-server-[0-9]*.rpm ; do
		[ -e "$candidate" ] && server_rpm=$candidate && break
	done
	if [ -z "$server_rpm" ] || ! [ -d "$rpms/repodata" ] ; then
		echo "$rpms is no dnf repository with the ipa-server RPM." >&2
		exit 1
	fi
	version=$(rpm -qp --qf '%{VERSION}' "$server_rpm")
	version_suffix=
	tag_version=${version%%+*}
fi
case "$platform" in
	""|linux/amd64|linux/arm64) ;;
	*) echo "Unsupported platform: $platform" >&2 ; exit 2 ;;
esac
if $only_tag ; then
	[ "${#tags[@]}" -gt 0 ] || usage
	prune=false
else
	tags=("$repository:$tag_version-$git_sha$dirty" "$repository:wave4" "${tags[@]}")
fi
build_date=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# -- one build at a time (the layer cache is removed afterwards) ----------------
exec 9> "$lock"
if ! flock -w 7200 9 ; then
	echo "Another build-ng.sh holds $lock." >&2
	exit 1
fi

# -- build context ----------------------------------------------------------------
context=$(mktemp -d "${TMPDIR:-/tmp}/freeipa-ng-context.XXXXXX")
rpm_context=
cleanup() {
	rm -rf "$context"
	if [ -n "$rpm_context" ] ; then
		rm -rf "$rpm_context"
	fi
	if ! $keep_cache ; then
		remove_cache
	fi
}
remove_cache() {
	# intermediate images of this Containerfile: every stage starts with
	# LABEL io.freeipa-ng.stage, so its layer images carry the label
	local id
	podman images -a --filter label=io.freeipa-ng.stage --format '{{.ID}} {{.Repository}}' \
		| awk '$2 == "<none>" { print $1 }' | sort -u | while read -r id ; do
			podman rmi "$id" > /dev/null 2>&1 || :
		done
}
trap cleanup EXIT

python3 "$top/contrib/ng/public-tree.py" export --root "$top" --output "$context/source" >&2
mv "$context/source/container" "$context/container"
cp "$context/source/.containerignore" "$context/.containerignore"
echo "Build context: $(du -sh "$context" | cut -f1) in $context"

build_args=(
	--build-arg "NG_VERSION=$version"
	--build-arg "NG_VERSION_SUFFIX=$version_suffix"
	--build-arg "NG_GIT_SHA=$(git -C "$top" rev-parse HEAD)$dirty"
	--build-arg "NG_BUILD_DATE=$build_date"
)
if [ -n "$builder" ] ; then
	build_args+=(--build-arg "BUILDER=$builder")
fi
common=(--format docker --layers --memory "$memory" -f "$context/container/Containerfile" "${build_args[@]}")

if [ -n "$platform" ] ; then
	common+=(--platform "$platform")
fi

if [ -n "$rpm_repo" ] ; then
	if [ -e "$rpm_repo" ] || [ -L "$rpm_repo" ] || [ -e "$rpm_repo.new" ] || [ -L "$rpm_repo.new" ] ; then
		echo "Use a new path for --rpm-repo: $rpm_repo" >&2
		exit 2
	fi
	mkdir -p "$(dirname "$rpm_repo")"
	podman build "${common[@]}" --target rpms --output "type=local,dest=$rpm_repo.new" "$context"
	mv -T "$rpm_repo.new/repo" "$rpm_repo"
	rmdir "$rpm_repo.new"
	echo "RPM repository: $rpm_repo"
fi

if [ -n "$rpms" ] ; then
	# the stage "rpms" of the Containerfile is replaced by this directory
	# (a build context of that name wins over the stage); the RUN steps
	# bind-mount it, so it needs a label containers may read
	rpm_context=$(mktemp -d "${TMPDIR:-/tmp}/freeipa-ng-rpms.XXXXXX")
	mkdir "$rpm_context/repo"
	cp -R "$rpms"/*.rpm "$rpms/repodata" "$rpm_context/repo/"
	if command -v selinuxenabled > /dev/null && selinuxenabled ; then
		chcon -R -t container_file_t -l s0 "$rpm_context"
	fi
	common+=(--build-context "rpms=$rpm_context")
fi

tag_args=()
for tag in "${tags[@]}" ; do
	tag_args+=(-t "$tag")
done
podman build "${common[@]}" --target runtime "${tag_args[@]}" "$context"

if $prune ; then
	# superseded images of this script (repository $repository) that no
	# container uses; images derived from them under other names stay
	new_id=$(podman image inspect --format '{{.Id}}' "${tags[0]}")
	podman images --filter label=io.freeipa-ng.stage=runtime --no-trunc \
		--format '{{.ID}} {{.Repository}}:{{.Tag}}' \
		| while read -r id name ; do
			case "$name" in
				"$repository":*) ;;
				*) continue ;;
			esac
			[ "$id" = "$new_id" ] || [ "sha256:$id" = "$new_id" ] || [ "$id" = "sha256:$new_id" ] && continue
			if [ -n "$(podman ps -a -q --filter ancestor="$id")" ] ; then
				echo "Keeping $name: a container uses it."
				continue
			fi
			echo "Removing superseded image $name"
			podman rmi "$name" > /dev/null || :
		done
fi

echo "Built ${tags[*]} (freeipa-ng $version)"
