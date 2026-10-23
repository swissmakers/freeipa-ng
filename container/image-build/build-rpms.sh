#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# RPM stage of container/Containerfile:
#
#   build-rpms.sh SRC OUT
#
# builds the freeipa-ng RPMs from the source tree SRC (with the modern web
# UI already built in SRC/install/freeipa-webui/dist) and the
# freeipa-healthcheck RPMs from SRC/healthcheck, and makes OUT a dnf
# repository of them. Fails when a package requires Java, Tomcat or Dogtag
# PKI, or when the ipa-server version differs from NG_VERSION (if set).

set -euo pipefail

src=${1:?source tree}
out=${2:?output repository}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# BuildRequires that may be missing from the enabled repositories
# (python3-rjsmin is in the Rocky Linux devel repository only); pip
# provides a missing one in the build stage (the runtime image never
# needs them) and rpmbuild then runs with --nodeps.
OPTIONAL_BUILDREQUIRES='python3-rjsmin'
declare -A PIP_REPLACEMENT=([python3-rjsmin]='rjsmin==1.3.0')

mkdir -p "$out"
cd "$src"

# -- version ------------------------------------------------------------------
# A snapshot build gets its version suffix (".dev<date>+git<sha>") from
# build-ng.sh, because the build context has no git repository; this is
# what "make dist" does for snapshots (_dist-version-bakein).
if [ -n "${NG_VERSION_SUFFIX:-}" ] ; then
	sed -i \
		-e 's/^define(IPA_VERSION_IS_GIT_SNAPSHOT,.*)/define(IPA_VERSION_IS_GIT_SNAPSHOT, no)/' \
		-e "s/^define(IPA_VERSION_PRE_RELEASE,\\(.*\\))/define(IPA_VERSION_PRE_RELEASE,\\1${NG_VERSION_SUFFIX})/" \
		VERSION.m4
fi
if grep -q '^define(IPA_VERSION_IS_GIT_SNAPSHOT, *yes)' VERSION.m4 ; then
	echo "VERSION.m4 is a git snapshot and no NG_VERSION_SUFFIX was given (use container/build-ng.sh)." >&2
	exit 1
fi

# -- build dependencies -------------------------------------------------------
version_guess=$(sed -n 's/^define(IPA_VERSION_MAJOR, *\([0-9]*\))/\1/p' VERSION.m4).0.0
sed -e "s/@VERSION@/$version_guess/g" -e 's/@VENDOR_SUFFIX@//g' \
	freeipa.spec.in > "$work/freeipa-builddep.spec"
unavailable=()
for name in $OPTIONAL_BUILDREQUIRES ; do
	if [ -z "$(dnf -q repoquery --available "$name" 2> /dev/null)" ] ; then
		unavailable+=("$name")
		sed -i "/^BuildRequires:[[:space:]]*$name\\b/d" "$work/freeipa-builddep.spec"
	fi
done
dnf -y --setopt=install_weak_deps=False builddep "$work/freeipa-builddep.spec"
rpmbuild_nodeps=
for name in "${unavailable[@]}" ; do
	echo "$name is not available as an RPM, installing ${PIP_REPLACEMENT[$name]} with pip"
	# --prefix=/usr: the Python of EL10 ignores /usr/local while
	# RPM_BUILD_ROOT is set, that is inside rpmbuild
	pip3 install --no-cache-dir --prefix=/usr "${PIP_REPLACEMENT[$name]}"
	rpmbuild_nodeps=--nodeps
done
RPM_BUILD_ROOT=/nonexistent python3 -c 'import rjsmin'

# -- freeipa ------------------------------------------------------------------
test -s install/freeipa-webui/dist/index.html
./autogen.sh --disable-pylint --without-jslint --disable-rpmlint --without-ipatests
# --nodeps only when a BuildRequires above came from pip
make rpms RPMBUILD_OPTS="$rpmbuild_nodeps --without ipatests --without lint --without doc"
cp dist/rpms/*.rpm "$out/"

# -- freeipa-healthcheck (healthcheck/freeipa-healthcheck.spec) -----------------
# Source0 is "<name>-<version>.tar.gz" (the basename, after an optional
# "#/" of the URL) with the top directory "<name>-<version>".
spec=healthcheck/freeipa-healthcheck.spec
if ! [ -f "$spec" ] ; then
	echo "$spec is missing: the image needs the freeipa-ng ipa-healthcheck RPMs." >&2
	exit 1
fi
hc_name=$(rpmspec -q --srpm --qf '%{name}\n' "$spec")
hc_version=$(rpmspec -q --srpm --qf '%{version}\n' "$spec")
# (no "rpmspec | awk ... exit": the early exit would kill rpmspec with
# SIGPIPE, which pipefail turns into a failure)
hc_parsed=$(rpmspec -P "$spec")
hc_source=$(awk 'tolower($1) ~ /^source0?:$/ { print $2; exit }' <<< "$hc_parsed")
hc_source=${hc_source##*#/}
hc_source=${hc_source##*/}
if [ -z "$hc_source" ] ; then
	echo "$spec has no Source0." >&2
	exit 1
fi
mkdir -p "$work/hc/SOURCES" "$work/hc/staging/$hc_name-$hc_version"
cp -a healthcheck/. "$work/hc/staging/$hc_name-$hc_version/"
tar -C "$work/hc/staging" -czf "$work/hc/SOURCES/$hc_source" "$hc_name-$hc_version"
dnf -y --setopt=install_weak_deps=False builddep "$spec"
# --nocheck: the healthcheck unit tests need the IPA server modules, they
# run against the source tree (contrib/ng/run-tests.sh -c healthcheck/setup.cfg)
rpmbuild --define "_topdir $work/hc" --nocheck -ba "$spec"
cp "$work"/hc/RPMS/*/*.rpm "$out/"

# -- checks -------------------------------------------------------------------
if [ -n "${NG_VERSION:-}" ] ; then
	built=$(rpm -qp --qf '%{VERSION}\n' "$out"/ipa-server-[0-9]*.rpm | sort -u)
	if [ "$built" != "$NG_VERSION" ] ; then
		echo "ipa-server version $built, expected $NG_VERSION" >&2
		exit 1
	fi
fi
forbidden=$(for rpm in "$out"/*.rpm ; do
	rpm -qp --requires "$rpm" | sed "s|^|$(basename "$rpm"): |"
done | grep -Ei ': (pki-|python3-pki|python3-idm-pki|idm-pki|java|jss|idm-jss|tomcat|resteasy|ldapjdk|idm-ldapjdk|mvn\()' || :)
if [ -n "$forbidden" ] ; then
	echo "RPMs require Java or Dogtag PKI:" >&2
	echo "$forbidden" >&2
	exit 1
fi

createrepo_c "$out"
ls -l "$out"
