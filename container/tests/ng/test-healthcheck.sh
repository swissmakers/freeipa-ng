#!/bin/bash
# Run only in a disposable container: this installs command stubs.
# shellcheck source-path=SCRIPTDIR
set -eu
src=${1:?container directory}
# shellcheck source=assert.sh
. "$src/tests/ng/assert.sh"
if [ "$(id -u)" != 0 ] || ! [ -f /run/.containerenv ]; then
    echo 'This test requires a disposable container' >&2
    exit 2
fi
mkdir -p /etc/ipa /data /data-template /work
: > /etc/ipa/ca.crt
printf '[global]\nrealm = REVIEW.TEST\nhost = ipa.review.test\ndomain = review.test\n' > /etc/ipa/default.conf
cat > /usr/bin/systemctl <<'EOF'
#!/bin/bash
case "$*" in
  is-system-running) echo running ;;
  *is-enabled*) exit 1 ;; # IPA intentionally disables named
  *ActiveState*) echo active ;;
esac
EOF
for command in ipactl ldapsearch kinit; do
    printf '#!/bin/bash\nexit 0\n' > "/usr/bin/$command"
    chmod +x "/usr/bin/$command"
done
cat > /usr/bin/curl <<'EOF'
#!/bin/bash
echo 401
EOF
cat > /usr/bin/dig <<'EOF'
#!/bin/bash
echo queried >> /work/dns-calls
if [ "${DNS_WORKS:-1}" = 1 ]; then echo '0 100 389 ipa.review.test.'; fi
EOF
chmod +x /usr/bin/systemctl /usr/bin/curl /usr/bin/dig
# Prefer our systemctl over a pre-existing /usr/sbin symlink.
if [ -e /usr/sbin/systemctl ]; then cp /usr/bin/systemctl /usr/sbin/systemctl; fi
printf 'dyndb "ipa" "/usr/lib64/bind/ldap.so" { };\n' > /etc/named.conf
rc=0
bash "$src/ipa-ng-healthcheck" ready || rc=$?
assert_eq 'active DNS with disabled systemd unit is probed' 0 "$rc"
assert_eq 'DNS probe ran' queried "$(cat /work/dns-calls)"
rc=0
DNS_WORKS=0 bash "$src/ipa-ng-healthcheck" ready 2>/work/error || rc=$?
assert_eq 'configured but broken or stopped DNS fails readiness' 1 "$rc"
rm /etc/named.conf /work/dns-calls
rc=0
DNS_WORKS=0 bash "$src/ipa-ng-healthcheck" ready || rc=$?
assert_eq 'no DNS role does not require DNS readiness' 0 "$rc"
assert_eq 'no DNS role is not probed' false "$(test -f /work/dns-calls && echo true || echo false)"
t_summary healthcheck
