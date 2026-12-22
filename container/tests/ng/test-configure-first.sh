#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Tests of container/ipa-server-configure-first (first start and upgrade
# modes) with stub installers, systemctl and ipa-server-upgrade. Run by
# container/tests/ng/run-unit-tests.sh as root inside a throwaway
# container of the base image; never on a host.
#
#   test-configure-first.sh SRC     SRC: the container/ directory

# shellcheck source-path=SCRIPTDIR

set -u

src=${1:?container directory}
# shellcheck source=assert.sh
. "$src/tests/ng/assert.sh"

if [ "$(id -u)" != 0 ] || ! [ -f /run/.containerenv ] ; then
	echo "test-configure-first.sh runs as root in a throwaway container only" >&2
	exit 2
fi

out=/work/out
stubs=/work/stubs
mkdir -p "$out" "$stubs" /usr/libexec/ipa-ng/container
install -m 0755 "$src/ipa-server-configure-first" /work/configure-first
install -m 0644 "$src/ipa-ng-lib.sh" /usr/libexec/ipa-ng/container/lib.sh
install -m 0644 "$src/install-from-fd.py" /usr/libexec/ipa-ng/container/
printf '%s\n' /etc/ipa/ /var/log/ /var/lib/ipa/ /etc/machine-id > /etc/volume-data-list
echo 3.0 > /etc/volume-version
LOG=/var/log/ipa-server-configure-first.log

# installer stub: records its arguments; INSTALL_RC sets the exit code,
# INSTALL_CSR=1 simulates step 1 of an external CA installation
for command in ipa-server-install ipa-replica-install ; do
	cat > "/usr/sbin/$command" <<EOF
import os
from pathlib import Path
import sys

Path('/work/out/cmdline').write_bytes(Path('/proc/self/cmdline').read_bytes())
Path('/work/out/$command-args').write_bytes(
    b''.join(os.fsencode(arg) + b'\0' for arg in sys.argv[1:]))
Path('/work/out/$command-zone').write_text(os.getenv('IPA_NG_DOGTAG_TIMEZONE', ''))
target = Path('/root/ipa.csr' if os.getenv('INSTALL_CSR') == '1' else '/data/etc/ipa/ca.crt')
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text('csr' if target.suffix == '.csr' else 'cert')
sys.exit(int(os.getenv('INSTALL_RC', '0')))
EOF
	chmod +x "/usr/sbin/$command"
done
for command in systemctl ipa-server-upgrade ; do
	printf '#!/bin/bash\necho "%s $*" >> /work/out/calls\n' "$command" > "$stubs/$command"
	chmod +x "$stubs/$command"
done
# update-ca-trust stub: records how many hash links it still finds
# shellcheck disable=SC2016 # the stub expands it
printf '#!/bin/bash\necho "update-ca-trust $* $(find /etc/pki/tls/certs/ -maxdepth 1 -type l -name "*.0" | wc -l)" >> /work/out/calls\n' \
	> "$stubs/update-ca-trust"
chmod +x "$stubs/update-ca-trust"
# as in the image, /etc/pki/tls/certs is a symbolic link to the volume
# (this script runs in a throwaway container only, see the check above)
mv /etc/pki/tls/certs /etc/pki/tls/certs.image
ln -s /data/etc/pki/tls/certs /etc/pki/tls/certs
printf '#!/bin/bash\necho "scriptlet $*" >> /work/out/calls\n' > /usr/sbin/ipa-upgrade-rpm-scriptlets-1-389-ds-base
chmod +x /usr/sbin/ipa-upgrade-rpm-scriptlets-1-389-ds-base
export PATH="$stubs:$PATH"

reset() {
	rm -rf /data /data-template /run/ipa "${out:?}"/* /root/ipa.csr /etc/ipa
	mkdir -p /data /data-template /run/ipa
	ln -s /data/etc/ipa /etc/ipa
	echo ipa.example.test > /data/hostname
	echo build-2 > /data-template/build-id
	: > "$LOG"
}

run_cf() {  # [ENV=VALUE...] -- ARG...
	local -a envs=()
	while [ $# -gt 0 ] && [ "$1" != -- ] ; do
		envs+=("$1")
		shift
	done
	shift
	env -i PATH="$PATH" "${envs[@]}" /work/configure-first "$@" < /dev/null
}

args_of() {
	tr '\0' '|' < "$out/$1-args"
}

echo "== first start: server install"
reset
printf '%s\n' '-U' "'--realm=IPA.EXAMPLE.TEST'" > /data/ipa-server-install-options
printf '%s\0' --setup-dns '--admin-password=a b"c' > /run/ipa/ipa-server-install-options
chmod 600 /run/ipa/ipa-server-install-options
echo "--no-ntp '--domain=ipa.example.test'" > /run/ipa/ipa-server-install-options-env
echo no-update > /run/ipa/ipa-server-ip
rc=0
run_cf -- || rc=$?
assert_eq "the installation succeeds" 0 "$rc"
assert_eq "options: volume file, start options, IPA_SERVER_INSTALL_OPTS" \
	'-U|--realm=IPA.EXAMPLE.TEST|--setup-dns|--admin-password=a b"c|--no-ntp|--domain=ipa.example.test|' \
	"$(args_of ipa-server-install)"
assert_false "the option files of the start are removed" test -e /run/ipa/ipa-server-install-options -o -e /run/ipa/ipa-server-install-options-env
assert_true "the option file on the volume stays" test -f /data/ipa-server-install-options
assert_eq "the volume gets the image volume version" 3.0 "$(cat /data/volume-version)"
assert_true "the upgrade and self-ip units are enabled" grep -q 'systemctl enable ipa-server-upgrade.service' "$out/calls"
assert_true "configure-first is disabled" grep -q 'systemctl disable ipa-server-configure-first.service' "$out/calls"
assert_eq "the exit code is recorded" 0 "$(cat /run/ipa/exit_code)"
assert_true "the installer call is logged with masked passwords" grep -q -- '--admin-password=\*\*\*\*\*\*\*\*' "$LOG"
assert_false "the password is not logged" grep -q 'a b"c' "$LOG"
assert_false "the password stays off the process command line" grep -aq 'a b"c' "$out/cmdline"

echo "== first start: a server name outside the IPA DNS domain"
# host: the name does not resolve; dig: this DNS server is authoritative
# for the IPA domain only
printf '#!/bin/bash\nexit 1\n' > "$stubs/host"
# shellcheck disable=SC2016 # the stub expands it
printf '#!/bin/bash\ncase " $* " in\n*" ipa.example.test "*) echo ";; flags: qr aa; QUERY: 1, ANSWER: 1" ;;\n*) echo ";; flags: qr ra; QUERY: 1, ANSWER: 0" ;;\nesac\n' > "$stubs/dig"
chmod +x "$stubs/host" "$stubs/dig"
reset
echo ng1.other.test > /data/hostname
: > /run/ipa/ipa-server-install-options
echo 10.89.150.30 > /run/ipa/ipa-server-ip
mkdir -p /data/etc/ipa
echo 'domain = ipa.example.test' > /data/etc/ipa/default.conf
rc=0
run_cf -- || rc=$?
assert_eq "the installation succeeds" 0 "$rc"
assert_true "the address update is skipped" grep -q 'does not serve the zone of "ng1.other.test", skipping update-self-ip-address' "$LOG"
rm -f "$stubs/host" "$stubs/dig"

echo "== first start: replica"
reset
printf '%s\0' -U --principal admin > /run/ipa/ipa-replica-install-options
echo no-update > /run/ipa/ipa-server-ip
echo UTC > /run/ipa/dogtag-timezone
run_cf --
assert_eq "ipa-replica-install runs" '-U|--principal|admin|' "$(args_of ipa-replica-install)"
assert_eq "replica receives the stored certificate time zone" UTC "$(cat "$out/ipa-replica-install-zone")"
reset
: > /run/ipa/ipa-replica-install-options
echo '-U' > /data/ipa-server-install-options
rc=0
run_cf -- 2> /dev/null || rc=$?
assert_eq "two option files: 1" 1 "$rc"

echo "== first start: failures and the external CA"
reset
: > /run/ipa/ipa-server-install-options
rc=0
run_cf INSTALL_RC=4 -- || rc=$?
assert_eq "the installer exit code is passed on" 4 "$rc"
assert_eq "and recorded for the container exit code" 4 "$(cat /run/ipa/exit_code)"
reset
: > /run/ipa/ipa-server-install-options
echo "'unmatched" > /run/ipa/ipa-server-install-options-env
rc=0
run_cf -- || rc=$?
assert_eq "an unparsable option file: 1" 1 "$rc"
reset
: > /run/ipa/ipa-server-install-options
run_cf INSTALL_CSR=1 --
assert_eq "step 1 of the external CA stores the CSR on the volume" csr "$(cat /data/ipa.csr)"
assert_true "and powers off" grep -q 'systemctl poweroff' "$out/calls"
reset
mkdir -p /data/etc/ipa
echo cert > /data/etc/ipa/ca.crt
rc=0
run_cf -- || rc=$?
assert_eq "already configured: 11" 11 "$rc"
reset
echo short > /data/hostname
: > /run/ipa/ipa-server-install-options
rc=0
run_cf -- 2> /dev/null || rc=$?
assert_eq "no fully-qualified hostname: 1" 1 "$rc"

echo "== upgrade"
reset
echo 3.0 > /data/volume-version
echo build-2 > /data/build-id
run_cf -- upgrade
assert_true "the same image: services start, no upgrade" grep -q 'already configured, starting the services' "$LOG"
assert_false "ipa-server-upgrade does not run" grep -q ipa-server-upgrade "$out/calls" 2> /dev/null
reset
echo 3.0 > /data/volume-version
echo build-1 > /data/build-id
mkdir -p /data/var/lib/ipa/sysupgrade
printf '[ipa]\nplatform = rhel_container\n' > /data/var/lib/ipa/sysupgrade/sysupgrade.state
mkdir -p /var/lib/ipa
rm -rf /var/lib/ipa/sysupgrade
ln -s /data/var/lib/ipa/sysupgrade /var/lib/ipa/sysupgrade
echo Europe/Zurich > /run/ipa/dogtag-timezone
mkdir -p /data/etc/pki/tls/certs
ln -s /etc/pki/ca-trust/extracted/pem/directory-hash/x.pem /data/etc/pki/tls/certs/002c0b4f.0
echo keep > /data/etc/pki/tls/certs/bind_dot.crt
run_cf -- upgrade
assert_eq "scriptlets, ipa-server-upgrade with the Dogtag time zone, CA trust, daemon-reload, default" \
	"scriptlet 2|ipa-server-upgrade --dogtag-timezone=Europe/Zurich|update-ca-trust extract 0|systemctl daemon-reload|systemctl default|" \
	"$(tr '\n' '|' < "$out/calls")"
assert_true "other files of /etc/pki/tls/certs stay" test -f /data/etc/pki/tls/certs/bind_dot.crt
assert_eq "the build-id of the image is recorded" build-2 "$(cat /data/build-id)"
assert_true "the old build-id is kept" bash -c 'ls /data/build-id-upgraded-* > /dev/null'
assert_eq "the platform is normalized" "platform = rhel" "$(sed -n 2p /data/var/lib/ipa/sysupgrade/sysupgrade.state)"
reset
echo 3.0 > /data/volume-version
echo build-1 > /data/build-id
printf '#!/bin/bash\nexit 1\n' > "$stubs/update-ca-trust"
rc=0
run_cf -- upgrade || rc=$?
assert_eq "a failed update-ca-trust does not fail the upgrade" 0 "$rc"
assert_true "but warns" grep -q 'update-ca-trust extract failed' "$LOG"
reset
echo 3.0 > /data/volume-version
echo build-1 > /data/build-id
printf '#!/bin/bash\nexit 1\n' > "$stubs/ipa-server-upgrade"
rc=0
run_cf -- upgrade || rc=$?
assert_eq "a failed ipa-server-upgrade fails the unit" 1 "$rc"
assert_eq "and keeps the old build-id (retried on the next start)" build-1 "$(cat /data/build-id)"
reset
echo 2.0 > /data/volume-version
echo build-1 > /data/build-id
rc=0
run_cf -- upgrade 2> /dev/null || rc=$?
assert_eq "a volume of another version: 2" 2 "$rc"

t_summary test-configure-first.sh
