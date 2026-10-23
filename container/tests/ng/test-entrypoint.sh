#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Tests of the entrypoint contract of container/init-data (CLI, PASSWORD
# handling, option files, volume versions, exit codes). Run by
# container/tests/ng/run-unit-tests.sh as root inside a throwaway
# container of the base image: init-data cleans /run and /tmp and writes
# to /data, and /usr/sbin/init is replaced by a stub that records what
# systemd would have been started with. Never run it on a host.
#
#   test-entrypoint.sh SRC     SRC: the container/ directory

# shellcheck source-path=SCRIPTDIR

set -u

src=${1:?container directory}
# shellcheck source=assert.sh
. "$src/tests/ng/assert.sh"

if [ "$(id -u)" != 0 ] || ! [ -f /run/.containerenv ] ; then
	echo "test-entrypoint.sh runs as root in a throwaway container only" >&2
	exit 2
fi

out=/work/out
stubs=/work/stubs
mkdir -p "$out" "$stubs" /usr/libexec/ipa-ng/container /usr/local/bin

# -- image layout -------------------------------------------------------------
install -m 0755 "$src/init-data" /work/init-data
install -m 0644 "$src/ipa-ng-lib.sh" /usr/libexec/ipa-ng/container/lib.sh
install -m 0755 "$src/utils/populate-volume-from-template" /usr/local/bin/
install -m 0644 "$src/volume-migrate-dogtag-list" /etc/volume-migrate-dogtag-list
printf '%s\n' /etc/ipa/ /etc/machine-id /var/log/ipa-server-configure-first.log > /etc/volume-data-list
: > /etc/volume-data-autoupdate
echo 3.0 > /etc/volume-version

# systemd stub: records its arguments, environment and /run/ipa
cat > /usr/sbin/init <<'EOF'
#!/bin/bash
printf '%s\n' "$@" > /work/out/init-args
env -0 > /work/out/init-env
rm -rf /work/out/run-ipa
cp -a /run/ipa /work/out/run-ipa
exit 0
EOF
chmod +x /usr/sbin/init
cat > "$stubs/dbus-uuidgen" <<'EOF'
#!/bin/bash
file=${1#--ensure=}
printf '0123456789abcdef0123456789abcdef\n' > "$file"
EOF
chmod +x "$stubs/dbus-uuidgen"
export PATH="$stubs:$PATH"

for step in 1.1-2.0 2.0-3.0 ; do
	printf '#!/bin/bash\necho %s >> /work/out/volume-upgrades\n' "$step" > "/usr/sbin/ipa-volume-upgrade-$step"
	chmod +x "/usr/sbin/ipa-volume-upgrade-$step"
done

# reset_volume [configured]: an empty /data (or a configured one)
reset_volume() {
	rm -rf /data /data-template /tmp-template "${out:?}"/*
	mkdir -p /data /data-template/etc/ipa /data-template/var/log /tmp-template/var/tmp \
		/data-template/.configfiles /data-template/.configfiles-noreplace \
		/tmp-template/.configfiles /tmp-template/.configfiles-noreplace
	: > /data-template/etc/machine-id
	echo build-1 > /data-template/build-id
	rm -rf /etc/ipa /etc/machine-id
	ln -s /data/etc/ipa /etc/ipa
	ln -s /data/etc/machine-id /etc/machine-id
	rm -rf /etc/pki/pki-tomcat
	if [ "${1:-}" = configured ] ; then
		mkdir -p /data/etc/ipa
		echo cert > /data/etc/ipa/ca.crt
		echo 3.0 > /data/volume-version
		echo build-1 > /data/build-id
		echo ipa.example.test > /data/hostname
		echo 0123456789abcdef0123456789abcdef > /data/etc/machine-id
	fi
}

# run_init [ENV=VALUE...] -- ARG...: init-data with a clean environment
run_init() {
	local -a envs=()
	while [ $# -gt 0 ] && [ "$1" != -- ] ; do
		envs+=("$1")
		shift
	done
	shift
	env -i PATH="$PATH" HOSTNAME=ipa.example.test SHOW_LOG=0 "${envs[@]}" \
		/work/init-data "$@" > "$out/stdout" 2> "$out/stderr"
}

# init_options: the NUL-separated options init-data recorded, one per line
init_options() {
	tr '\0' '\n' < "$out/run-ipa/$1-options"
}

# shellcheck disable=SC2016 # a literal $ in the password
PW='Pa ss"wörd!$x'

echo "== first start of a server install"
reset_volume
# shellcheck disable=SC2016 # literal quotes in IPA_SERVER_INSTALL_OPTS
run_init PASSWORD="$PW" IPA_SERVER_INSTALL_OPTS="--no-ntp --domain 'ipa.example.test'" -- -U -r IPA.EXAMPLE.TEST --setup-dns
assert_eq "systemd is started" 0 $?
assert_eq "systemd starts the default target" "--show-status=false" "$(cat "$out/init-args")"
assert_eq "the options of the command line and PASSWORD, NUL-separated" \
	"-U|-r|IPA.EXAMPLE.TEST|--setup-dns|--admin-password=$PW|--ds-password=$PW|" \
	"$(init_options ipa-server-install | tr '\n' '|')"
assert_eq "the option file is private" 600 "$(stat -c %a "$out/run-ipa/ipa-server-install-options")"
assert_eq "IPA_SERVER_INSTALL_OPTS is kept as given" "--no-ntp --domain 'ipa.example.test'" "$(cat "$out/run-ipa/ipa-server-install-options-env")"
assert_false "PASSWORD is not in the environment of systemd" grep -qz '^PASSWORD=' "$out/init-env"
assert_false "IPA_SERVER_INSTALL_OPTS is not in the environment of systemd" grep -qz '^IPA_SERVER_INSTALL_OPTS=' "$out/init-env"
assert_false "the password is in no file on /data" grep -rqaF -- "$PW" /data
assert_eq "the hostname is stored" ipa.example.test "$(cat /data/hostname)"
assert_eq "a machine-id is generated" 0123456789abcdef0123456789abcdef "$(cat /data/etc/machine-id)"
assert_true "the invocation is logged" grep -q 'init-data -U -r IPA.EXAMPLE.TEST --setup-dns' /var/log/ipa-server-configure-first.log

echo "== a password on the command line"
reset_volume
run_init -- -U -a "$PW"
assert_true "is masked in the invocation log" grep -q 'init-data -U -a \*\*\*\*\*\*\*\*$' /var/log/ipa-server-configure-first.log
assert_false "and not written there" grep -qaF -- "$PW" /var/log/ipa-server-configure-first.log

echo "== the DS password given as an option"
reset_volume
run_init PASSWORD=secret -- -U -p dmsecret
assert_eq "no --ds-password from PASSWORD" "-U|-p|dmsecret|--admin-password=secret|" "$(init_options ipa-server-install | tr '\n' '|')"
reset_volume
printf '%s\n' '--ds-password=fromfile' > /data/ipa-server-install-options
run_init PASSWORD=secret -- -U
assert_eq "the option file on the volume counts" "-U|--admin-password=secret|" "$(init_options ipa-server-install | tr '\n' '|')"

echo "== replica installs"
reset_volume
run_init PASSWORD=secret -- ipa-replica-install -U --principal admin
assert_eq "with --principal: --admin-password" "-U|--principal|admin|--admin-password=secret|" "$(init_options ipa-replica-install | tr '\n' '|')"
reset_volume
run_init PASSWORD=otp -- ipa-replica-install -U
assert_eq "without --principal: the one-time --password" "-U|--password=otp|" "$(init_options ipa-replica-install | tr '\n' '|')"
reset_volume
printf '%s\n' '-U' '-P admin' > /data/ipa-replica-install-options
run_init PASSWORD=secret --
assert_true "the replica option file selects ipa-replica-install" test -f "$out/run-ipa/ipa-replica-install-options"
assert_eq "-P in the option file counts as principal" "--admin-password=secret|" "$(init_options ipa-replica-install | tr '\n' '|')"

echo "== PASSWORD_FILE"
reset_volume
mkdir -p /run/secrets
printf 'from-secret\n' > /run/secrets/ipa-password
run_init PASSWORD_FILE=/run/secrets/ipa-password -- -U
assert_eq "the password comes from the file" "-U|--admin-password=from-secret|--ds-password=from-secret|" "$(init_options ipa-server-install | tr '\n' '|')"
assert_true "/run/secrets survives the cleanup of /run" test -f /run/secrets/ipa-password
assert_false "PASSWORD_FILE is not in the environment of systemd" grep -qz '^PASSWORD_FILE=' "$out/init-env"
reset_volume
rc=0
run_init PASSWORD_FILE=/run/secrets/missing -- -U || rc=$?
assert_eq "an unreadable PASSWORD_FILE: 7" 7 "$rc"
rm -f /run/secrets/ipa-password

echo "== DEBUG"
reset_volume
run_init DEBUG=1 -- -U
assert_eq "--debug is added" "-U|--debug|" "$(init_options ipa-server-install | tr '\n' '|')"

echo "== exit codes"
reset_volume
rc=0
run_init -- ipa-unknown-command || rc=$?
assert_eq "unsupported command: 8" 8 "$rc"
reset_volume
rc=0
env -i PATH="$PATH" HOSTNAME=short SHOW_LOG=0 /work/init-data -U > /dev/null 2>&1 || rc=$?
assert_eq "no fully-qualified hostname: 15" 15 "$rc"
reset_volume
rc=0
run_init -- bash -c 'exit 42' || rc=$?
assert_eq "bash runs as the command" 42 "$rc"

echo "== an already configured server"
reset_volume configured
run_init PASSWORD="$PW" -- -U
assert_true "PASSWORD after the installation: a warning" grep -q 'already configured, PASSWORD' "$out/stderr"
assert_false "and no password option" grep -qaF -- "$PW" "$out/run-ipa/ipa-server-install-options"
assert_false "PASSWORD is not in the environment of systemd" grep -qz '^PASSWORD=' "$out/init-env"
assert_eq "the same image: no upgrade unit" "--show-status=false" "$(cat "$out/init-args")"

echo "== an image change"
reset_volume configured
echo build-0 > /data/build-id
run_init --
assert_eq "systemd boots into the upgrade" "--show-status=false|--unit=ipa-server-upgrade.service|" "$(tr '\n' '|' < "$out/init-args")"

echo "== volume versions"
reset_volume configured
echo 2.0 > /data/volume-version
run_init --
assert_eq "2.0 -> 3.0 runs the migration" "2.0-3.0" "$(cat "$out/volume-upgrades")"
assert_eq "the volume has version 3.0" 3.0 "$(cat /data/volume-version)"
reset_volume configured
echo 1.1 > /data/volume-version
run_init --
assert_eq "1.1 -> 3.0 chains two migrations" "1.1-2.0 2.0-3.0" "$(tr '\n' ' ' < "$out/volume-upgrades" | sed 's/ $//')"
reset_volume configured
echo 4.0 > /data/volume-version
echo build-0 > /data/build-id
rc=0
run_init -- || rc=$?
assert_eq "a volume of a newer image: 2" 2 "$rc"
assert_true "with the incompatible-image message" grep -q 'created using incompatible image' "$out/stderr"
assert_false "and systemd is not started" test -f "$out/init-args"
assert_eq "the volume is not refreshed" build-0 "$(cat /data/build-id)"
reset_volume configured
echo 2.0 > /data/volume-version
printf '#!/bin/bash\nexit 1\n' > /usr/sbin/ipa-volume-upgrade-2.0-3.0
rc=0
run_init -- || rc=$?
assert_eq "a failed migration: 13" 13 "$rc"
assert_eq "the volume keeps version 2.0" 2.0 "$(cat /data/volume-version)"
printf '#!/bin/bash\necho 2.0-3.0 >> /work/out/volume-upgrades\n' > /usr/sbin/ipa-volume-upgrade-2.0-3.0

echo "== Dogtag files of a 4.x volume"
reset_volume configured
mkdir -p /data/etc/pki/pki-tomcat/ca
run_init --
assert_eq "/etc/pki/pki-tomcat links to the volume" /data/etc/pki/pki-tomcat "$(readlink /etc/pki/pki-tomcat)"
assert_false "a path the volume does not have is not linked" test -L /var/lib/pki

echo "== environment for later units"
reset_volume configured
run_init IPA_SERVER_IP=192.0.2.10 IPA_NG_DOGTAG_TIMEZONE=Europe/Zurich --
assert_eq "IPA_SERVER_IP for update-self-ip-address" 192.0.2.10 "$(cat "$out/run-ipa/ipa-server-ip")"
assert_eq "IPA_NG_DOGTAG_TIMEZONE for ipa-server-upgrade" Europe/Zurich "$(cat "$out/run-ipa/dogtag-timezone")"
assert_false "IPA_NG_DOGTAG_TIMEZONE is not in the environment of systemd" grep -qz '^IPA_NG_DOGTAG_TIMEZONE=' "$out/init-env"

echo "== no-exit and exit-on-finished"
reset_volume
run_init -- no-exit -U
assert_true "no-exit: FailureAction=none drop-in" grep -q 'FailureAction=none' /run/systemd/system/ipa-server-configure-first.service.d/50-no-poweroff.conf
assert_eq "no-exit is not an installer option" "-U|" "$(init_options ipa-server-install | tr '\n' '|')"
reset_volume
run_init -- exit-on-finished ipa-server-install -U
assert_true "exit-on-finished: success poweroff drop-in" test -L /run/systemd/system/ipa-server-upgrade.service.d/50-success-poweroff.conf

echo "== --hostname and IPA_SERVER_HOSTNAME"
reset_volume
cp /etc/hosts /work/hosts.orig
printf '127.0.0.1 localhost\n192.0.2.20 short\n' > /etc/hosts
env -i PATH="$PATH" HOSTNAME=short SHOW_LOG=0 /work/init-data --hostname ipa3.example.test -U > /dev/null 2>&1
assert_eq "the FQDN of --hostname is stored" ipa3.example.test "$(cat /data/hostname)"
assert_true "/etc/hosts resolves the FQDN, rewritten in place" grep -q '192.0.2.20 ipa3.example.test ipa3.example.test. short' /etc/hosts
cat /work/hosts.orig > /etc/hosts

t_summary test-entrypoint.sh
