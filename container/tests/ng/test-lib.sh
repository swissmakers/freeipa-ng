#!/bin/bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Unit tests of container/ipa-ng-lib.sh, the build-time utilities, the
# 2.0 -> 3.0 volume migration, the build guard and the probe script.
# Run by container/tests/ng/run-unit-tests.sh as root inside a throwaway
# container of the base image (they create users and symbolic links);
# never on a host.
#
#   test-lib.sh SRC     SRC: the container/ directory

# shellcheck source-path=SCRIPTDIR
# shellcheck disable=SC2034 # variables read by the library (namerefs, PASSWORD_FILE)

set -u

src=${1:?container directory}
# shellcheck source=assert.sh
. "$src/tests/ng/assert.sh"
# shellcheck source=../../ipa-ng-lib.sh
. "$src/ipa-ng-lib.sh"

if [ "$(id -u)" != 0 ] || ! [ -f /run/.containerenv ] ; then
	echo "test-lib.sh runs as root in a throwaway container only" >&2
	exit 2
fi

work=$(mktemp -d)

echo "== ng_write_args / ng_append_args"
args=('a b' "it's" 'quo"te' $'line1\nline2' 'é ü' '' '--admin-password=Sécret 123!')
ng_write_args "$work/opts" "${args[@]}"
assert_eq "options file mode 0600" 600 "$(stat -c %a "$work/opts")"
loaded=()
ng_append_args loaded nul "$work/opts"
assert_eq "NUL round trip keeps every argument" "$(printf '%s|' "${args[@]}")" "$(printf '%s|' "${loaded[@]}")"
ng_write_args "$work/opts" --debug
loaded=()
ng_append_args loaded nul "$work/opts"
assert_eq "appending keeps the order" "--debug" "${loaded[-1]}"
loaded=(first)
ng_append_args loaded nul "$work/missing"
assert_eq "a missing file adds nothing" "first" "$(printf '%s|' "${loaded[@]}" | sed 's/|$//')"

printf '%s\n' '-U' '--realm=IPA.TEST' "'--ds-password=a b'" '"--hostname" ipa.example.test' > "$work/user-opts"
loaded=()
ng_append_args loaded xargs "$work/user-opts"
assert_eq "xargs quoting of the user option file" "-U|--realm=IPA.TEST|--ds-password=a b|--hostname|ipa.example.test|" "$(printf '%s|' "${loaded[@]}")"
: > "$work/empty-opts"
loaded=()
ng_append_args loaded xargs "$work/empty-opts"
assert_eq "an empty user option file adds nothing" 0 "${#loaded[@]}"
echo "'unmatched" > "$work/bad-opts"
assert_rc "an unmatched quote fails" 1 ng_append_args loaded xargs "$work/bad-opts"

echo "== ng_hostname_from_args"
assert_eq "--hostname X" "ipa.example.test" "$(ng_hostname_from_args -U --hostname ipa.example.test -r X)"
assert_eq "--hostname=X" "ipa2.example.test" "$(ng_hostname_from_args --hostname=ipa2.example.test)"
assert_eq "the last one wins" "b.example.test" "$(ng_hostname_from_args --hostname=a.example.test --hostname b.example.test)"
assert_eq "no --hostname" "" "$(ng_hostname_from_args -U -r IPA.TEST)"

echo "== ng_mask_args"
masked=$(ng_mask_args -U --admin-password=Secret1 --ds-password Secret2 -p Secret3 -aSecret4 \
	--principal admin --password-file /run/secrets/pw --dirsrv-pin 1234 --http-pin=5678 -w Secret5 --pkinit-cert-file=/x)
assert_false "no secret is left" grep -qE 'Secret[0-9]|1234|5678' <<< "$masked"
assert_true "other options are kept" grep -qF -- '-U --admin-password=******** --ds-password ******** -p ******** -a******** --principal admin --password-file /run/secrets/pw --dirsrv-pin ******** --http-pin=******** -w ******** --pkinit-cert-file=/x' <<< "$masked"

echo "== ng_args_have"
given=(-U --principal=admin -pSecret)
assert_true "OPTION=value" ng_args_have given --principal -P
assert_true "short option with the value attached" ng_args_have given --ds-password -p
assert_false "absent option" ng_args_have given --admin-password -a
given=()
assert_false "empty array" ng_args_have given -p

echo "== ng_load_password"
printf 'pw one\n' > "$work/pw1"
printf 'pw-two' > "$work/pw2"
: > "$work/pw-empty"
PASSWORD='' PASSWORD_FILE=$work/pw1
ng_load_password
assert_eq "first line of PASSWORD_FILE" "pw one" "$PASSWORD"
PASSWORD='' PASSWORD_FILE=$work/pw2
ng_load_password
assert_eq "a file without a final newline" "pw-two" "$PASSWORD"
PASSWORD=old PASSWORD_FILE=$work/pw1
warning=$(ng_load_password 2>&1 > /dev/null)
ng_load_password 2> /dev/null
assert_eq "PASSWORD_FILE wins over PASSWORD" "pw one" "$PASSWORD"
assert_true "and a warning is printed" grep -q 'both PASSWORD and PASSWORD_FILE' <<< "$warning"
PASSWORD='' PASSWORD_FILE=$work/pw-empty
assert_rc "an empty PASSWORD_FILE fails" 1 ng_load_password
PASSWORD='' PASSWORD_FILE=$work/nonexistent
assert_rc "a missing PASSWORD_FILE fails" 1 ng_load_password
PASSWORD='' PASSWORD_FILE=$work
assert_rc "a directory as PASSWORD_FILE fails" 1 ng_load_password
PASSWORD=kept PASSWORD_FILE=
ng_load_password
assert_eq "without PASSWORD_FILE PASSWORD stays" kept "$PASSWORD"
unset PASSWORD PASSWORD_FILE

echo "== ng_volume_upgrade"
scripts=$work/scripts
mkdir -p "$scripts" "$work/vol"
for step in 1.0-1.1 1.1-2.0 2.0-3.0 ; do
	printf '#!/bin/bash\necho %s >> %s/calls\n' "$step" "$work" > "$scripts/ipa-volume-upgrade-$step"
	chmod +x "$scripts/ipa-volume-upgrade-$step"
done
: > "$work/calls"
NG_DATA=$work/vol ng_volume_upgrade 1.0 3.0 "$scripts" > /dev/null
assert_eq "1.0 -> 3.0 runs the chain" "1.0-1.1 1.1-2.0 2.0-3.0" "$(tr '\n' ' ' < "$work/calls" | sed 's/ $//')"
assert_eq "volume-version 3.0" 3.0 "$(cat "$work/vol/volume-version")"
: > "$work/calls"
NG_DATA=$work/vol ng_volume_upgrade 2.0 3.0 "$scripts" > /dev/null
assert_eq "2.0 -> 3.0 runs one script" "2.0-3.0" "$(tr '\n' ' ' < "$work/calls" | sed 's/ $//')"
rc=0
NG_DATA=$work/vol ng_volume_upgrade 3.0 2.0 "$scripts" > /dev/null || rc=$?
assert_eq "no downgrade path: 2" 2 "$rc"
rc=0
NG_DATA=$work/vol ng_volume_upgrade 4.0 3.0 "$scripts" > /dev/null || rc=$?
assert_eq "a newer volume: 2" 2 "$rc"
printf '#!/bin/bash\nexit 1\n' > "$scripts/ipa-volume-upgrade-1.1-2.0"
echo 1.0 > "$work/vol/volume-version"
rc=0
NG_DATA=$work/vol ng_volume_upgrade 1.0 3.0 "$scripts" > /dev/null 2>&1 || rc=$?
assert_eq "a failing migration: 13" 13 "$rc"
assert_eq "the completed step is recorded" 1.1 "$(cat "$work/vol/volume-version")"
printf '#!/bin/bash\necho direct >> %s/calls\n' "$work" > "$scripts/ipa-volume-upgrade-1.0-3.0"
chmod +x "$scripts/ipa-volume-upgrade-1.0-3.0"
: > "$work/calls"
NG_DATA=$work/vol ng_volume_upgrade 1.0 3.0 "$scripts" > /dev/null
assert_eq "a direct script is preferred" direct "$(cat "$work/calls")"
assert_eq "equal versions do nothing" 0 "$(NG_DATA=$work/vol ng_volume_upgrade 3.0 3.0 "$scripts" > /dev/null; echo $?)"

echo "== ng_link_migration_paths"
root=$work/root
data=$work/data
mkdir -p "$root/etc/pki" "$root/var/lib" "$data/etc/pki/pki-tomcat/ca" "$data/var/lib/pki"
printf '%s\n' /etc/pki/pki-tomcat /etc/pki/pki.version /var/lib/pki/ '# comment' '' > "$work/migrate-list"
output=$(NG_DATA=$data ng_link_migration_paths "$work/migrate-list" "$root")
assert_eq "a volume path gets linked" "$data/etc/pki/pki-tomcat" "$(readlink "$root/etc/pki/pki-tomcat")"
assert_eq "a volume directory entry gets linked" "$data/var/lib/pki" "$(readlink "$root/var/lib/pki")"
assert_false "a path the volume does not have stays absent" test -e "$root/etc/pki/pki.version" -o -L "$root/etc/pki/pki.version"
assert_true "the links are reported" grep -q "Linked /etc/pki/pki-tomcat" <<< "$output"
output=$(NG_DATA=$data ng_link_migration_paths "$work/migrate-list" "$root")
assert_eq "existing links are left alone" "" "$output"
rm "$root/var/lib/pki"
mkdir "$root/var/lib/pki"
rc=0
NG_DATA=$data ng_link_migration_paths "$work/migrate-list" "$root" > /dev/null 2>&1 || rc=$?
assert_eq "a real path in the image: 13" 13 "$rc"

echo "== prepare-migration-links"
plroot=$work/pl
mkdir -p "$plroot"
printf '%s\n' "$plroot/etc/pki/pki-tomcat" "$plroot/root/.dogtag/" > "$work/pl-list"
"$src/utils/prepare-migration-links" "$work/pl-list" /data > /dev/null
assert_eq "a file entry becomes a link into the volume" "/data$plroot/etc/pki/pki-tomcat" "$(readlink "$plroot/etc/pki/pki-tomcat")"
assert_eq "a directory entry becomes a link without the slash" "/data$plroot/root/.dogtag" "$(readlink "$plroot/root/.dogtag")"
assert_rc "an existing path fails the build" 1 "$src/utils/prepare-migration-links" "$work/pl-list" /data

echo "== fix-logrotate-paths"
lr=$work/logrotate.d
mkdir -p "$lr" /data/var/log
rm -f /var/log/krb5kdc.log /var/log/wtmp
ln -s /data/var/log/krb5kdc.log /var/log/krb5kdc.log
ln -s /data/var/log/wtmp /var/log/wtmp
cat > "$lr/krb5kdc" <<'CONF'
/var/log/krb5kdc.log {
    missingok
    postrotate
        /bin/systemctl reload krb5kdc.service || true
    endscript
}
CONF
cat > "$lr/wtmp" <<'CONF'
# no packages own wtmp -- we'll rotate it here
/var/log/wtmp {
    missingok
    create 0664 root utmp
}
CONF
cat > "$lr/httpd" <<'CONF'
/var/log/httpd/*log {
    missingok
}
CONF
printf '%s\n' /var/log/krb5kdc.log /var/log/wtmp /var/log/httpd/ /var/log/kadmind.log /etc/ipa/ > "$work/vlist"
assert_rc "rewrites and then finds no symbolic link" 0 "$src/utils/fix-logrotate-paths" "$work/vlist" /data "$lr"
assert_eq "krb5kdc stanza on the volume" "/data/var/log/krb5kdc.log {" "$(head -n 1 "$lr/krb5kdc")"
assert_eq "wtmp stanza on the volume" "/data/var/log/wtmp {" "$(sed -n 2p "$lr/wtmp")"
assert_true "the postrotate script is unchanged" grep -q '/bin/systemctl reload krb5kdc.service' "$lr/krb5kdc"
assert_eq "a glob stanza is unchanged" "/var/log/httpd/*log {" "$(head -n 1 "$lr/httpd")"
ln -s /data/var/log/other.log /var/log/other.log
printf '/var/log/other.log {\n    missingok\n}\n' > "$lr/other"
assert_rc "a remaining symbolic link fails the build" 1 "$src/utils/fix-logrotate-paths" "$work/vlist" /data "$lr"
rm -f /var/log/krb5kdc.log /var/log/wtmp /var/log/other.log

echo "== ipa-volume-upgrade-2.0-3.0"
getent group ipaca > /dev/null || groupadd -g 290 ipaca
getent passwd ipaca > /dev/null || useradd -u 290 -g 290 -r -M -d /var/lib/ipa/ca -s /sbin/nologin ipaca
vol=$work/vol20
mkdir -p "$vol/etc/ipa" "$vol/var/lib/ipa" "$vol/var/log" "$vol/var/lib/pki/pki-tomcat/conf/ca"
touch "$vol/var/lib/pki/pki-tomcat/conf/ca/CS.cfg"
output=$(NG_DATA=$vol "$src/ipa-volume-upgrade-2.0-3.0")
rc=$?
assert_eq "migration succeeds" 0 "$rc"
assert_eq "/etc/ipa/ca root:ipaca 0750" "root:ipaca 750" "$(stat -c '%U:%G %a' "$vol/etc/ipa/ca")"
assert_eq "/var/lib/ipa/ca ipaca:ipaca 0750" "ipaca:ipaca 750" "$(stat -c '%U:%G %a' "$vol/var/lib/ipa/ca")"
assert_eq "/var/log/ipa-ca ipaca:ipaca 0750" "ipaca:ipaca 750" "$(stat -c '%U:%G %a' "$vol/var/log/ipa-ca")"
assert_true "the Dogtag CA is announced" grep -q 'ipa-server-upgrade converts it' <<< "$output"
chmod 0700 "$vol/var/log/ipa-ca"
NG_DATA=$vol "$src/ipa-volume-upgrade-2.0-3.0" > /dev/null
assert_eq "an existing directory keeps its mode" 700 "$(stat -c %a "$vol/var/log/ipa-ca")"
vol2=$work/vol20b
mkdir -p "$vol2/var/lib/ipa"
touch "$vol2/var/lib/ipa/ca"
assert_rc "a file in place of a directory fails" 1 env NG_DATA="$vol2" "$src/ipa-volume-upgrade-2.0-3.0"
usermod -u 291 ipaca
assert_rc "a wrong ipaca uid fails" 1 env NG_DATA="$vol" "$src/ipa-volume-upgrade-2.0-3.0"
usermod -u 290 ipaca

echo "== build-guard"
fakebin=$work/fakebin
mkdir -p "$fakebin" "$work/clean-root"
printf '#!/bin/bash\nprintf "bash\\nkrb5-pkinit\\npython3-pyasn1\\n"\n' > "$fakebin/rpm"
chmod +x "$fakebin/rpm"
assert_rc "clean package list and tree: 0" 0 env PATH="$fakebin:$PATH" "$src/build-guard" "$work/clean-root"
printf '#!/bin/bash\nprintf "bash\\njava-21-openjdk-headless\\nidm-pki-ca\\n"\n' > "$fakebin/rpm"
assert_rc "Java and PKI packages: 1" 1 env PATH="$fakebin:$PATH" "$src/build-guard" "$work/clean-root"
printf '#!/bin/bash\nexit 1\n' > "$fakebin/rpm"
assert_rc "an unreadable RPM database: 1" 1 env PATH="$fakebin:$PATH" "$src/build-guard" "$work/clean-root"
printf '#!/bin/bash\nprintf "bash\\n"\n' > "$fakebin/rpm"
mkdir -p "$work/jar-root/usr/share/java"
touch "$work/jar-root/usr/share/java/x.jar"
assert_rc "a .jar file: 1" 1 env PATH="$fakebin:$PATH" "$src/build-guard" "$work/jar-root"
mkdir -p "$work/jvm-root/usr/lib/jvm/server"
touch "$work/jvm-root/usr/lib/jvm/server/libjvm.so"
assert_rc "libjvm.so: 1" 1 env PATH="$fakebin:$PATH" "$src/build-guard" "$work/jvm-root"

echo "== healthcheck"
assert_rc "usage: 2" 2 "$src/ipa-ng-healthcheck" bogus
assert_rc "startup of an unconfigured server: 1" 1 "$src/ipa-ng-healthcheck" startup
assert_rc "deep of an unconfigured server: 1" 1 "$src/ipa-ng-healthcheck" deep

rm -rf "$work"
t_summary test-lib.sh
