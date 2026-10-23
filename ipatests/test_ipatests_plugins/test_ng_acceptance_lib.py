#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Tests of contrib/ng/acceptance/lib.sh with a fake podman (no container
is started: the fake records the podman command lines)."""

import os
import shutil
import subprocess
import textwrap

import pytest

pytestmark = [
    pytest.mark.tier0,
    pytest.mark.skipif(shutil.which('bash') is None
                       or shutil.which('flock') is None,
                       reason='needs bash and flock'),
]

TOP = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
LIB = os.path.join(TOP, 'contrib', 'ng', 'acceptance', 'lib.sh')

# podman as a shell function: records its arguments, answers from files
FAKE_PODMAN = textwrap.dedent(r'''
    podman() {
        printf '%s\n' "$*" >> "$NG_TEST_LOG"
        case "$1 $2" in
            "image exists") return 0 ;;
            "container exists")
                grep -qx "$3" "$NG_TEST_DIR/containers" 2>/dev/null
                return ;;
            "volume exists")
                grep -qx "$3" "$NG_TEST_DIR/volumes" 2>/dev/null
                return ;;
            "ps -q") cat "$NG_TEST_DIR/running" 2>/dev/null; return 0 ;;
            "run -d") echo "$*" > "$NG_TEST_DIR/last_run"; return 0 ;;
            "inspect -f")
                case "$3" in
                    *Status*) echo "${NG_TEST_STATE:-running}" ;;
                    *ExitCode*) echo "${NG_TEST_EXIT:-0}" ;;
                    *Running*) echo true ;;
                esac
                return 0 ;;
            "logs "*|"logs --tail") echo "${NG_TEST_LOGS:-}"; return 0 ;;
        esac
        if [ "$1" = exec ] || [ "$1 $2" = "exec -i" ]; then
            case "$*" in
                *is-system-running*) echo "${NG_TEST_SYSTEM:-running}" ;;
                *server-show*) return "${NG_TEST_SERVER_SHOW:-0}" ;;
                *host-show*) return 0 ;;
                *server-find*) echo "${NG_TEST_SERVERS:-}" ;;
            esac
            return 0
        fi
        return 0
    }
    ng_available_mb() { echo "${NG_TEST_MEMORY:-8000}"; }
''')


def run_lib(tmp_path, script, env=None):
    log = tmp_path / 'podman.log'
    if log.exists():
        log.unlink()
    full_env = dict(os.environ,
                    NG_TEST_LOG=str(log), NG_TEST_DIR=str(tmp_path),
                    NG_LOCK_FILE=str(tmp_path / 'lock'),
                    NG_POLL_INTERVAL='0', NG_LOCK_HELD='')
    full_env.update(env or {})
    program = '. %s\n%s\nset -u\n%s\n' % (LIB, FAKE_PODMAN, script)
    result = subprocess.run(['bash', '-c', program], env=full_env,
                            capture_output=True, text=True, timeout=120,
                            check=False)
    calls = log.read_text().splitlines() if log.exists() else []
    return result, calls


def test_library_refuses_to_run(tmp_path):
    result = subprocess.run(['bash', LIB], capture_output=True, text=True,
                            check=False)
    assert result.returncode == 2
    assert 'library' in result.stderr


def test_mask(tmp_path):
    result, _calls = run_lib(tmp_path, '''
        ng_mask -U -a 'Admin pw' -p DM --admin-password=x --pin p \
            --realm IPA.TEST''')
    assert result.stdout.strip() == (
        '-U -a *** -p *** --admin-password=*** --pin *** --realm IPA.TEST')


@pytest.mark.parametrize('address,ok', [
    ('10.89.150.30', True), ('10.89.150.49', True), ('10.89.150.10', False),
    ('10.89.150.50', False), ('10.89.151.30', False), ('10.89.150.x', False),
])
def test_address_range(tmp_path, address, ok):
    result, _calls = run_lib(tmp_path, '_ng_check_ip %s' % address)
    assert (result.returncode == 0) == ok


@pytest.mark.parametrize('name', ['dogtag1', 'webui1', 'Bad_Name', ''])
def test_protected_and_invalid_names(tmp_path, name):
    result, calls = run_lib(tmp_path, "ng_rm '%s'; ng_start_server '%s' "
                            "10.89.150.43 img; echo rc=$?" % (name, name))
    assert 'rc=1' in result.stdout
    assert not [c for c in calls if c.startswith(('rm ', 'run ',
                                                  'volume rm'))]


def test_rm(tmp_path):
    (tmp_path / 'containers').write_text('ngtest1\n')
    (tmp_path / 'volumes').write_text('ngtest1-data\n')
    _result, calls = run_lib(tmp_path, 'ng_rm ngtest1 ngtest2')
    assert 'rm -f -v -t 30 ngtest1' in calls
    assert 'volume rm -f ngtest1-data' in calls
    assert not [c for c in calls if 'ngtest2' in c and 'rm' in c]
    _result, calls = run_lib(tmp_path, 'ng_rm ngtest1',
                             env={'NG_KEEP': '1'})
    assert not [c for c in calls if c.startswith('rm ')]


def test_assert(tmp_path):
    result, _calls = run_lib(tmp_path, '''
        ng_assert "true thing" true; echo "rc=$?"
        ng_assert "false thing" bash -c "echo detail; exit 3"; echo "rc=$?"
    ''')
    lines = result.stdout.splitlines()
    assert lines[0] == '  PASS true thing'
    assert lines[1] == 'rc=0'
    assert lines[2] == '  FAIL false thing (exit 3)'
    assert lines[3].strip() == 'detail'
    assert lines[4] == 'rc=1'


def test_lock(tmp_path):
    result, _calls = run_lib(tmp_path, '''
        ng_lock; echo "held=$NG_LOCK_HELD"
        ng_lock; echo second
        # another process cannot take the lock now
        flock -n "$NG_LOCK_FILE" true || echo busy
    ''')
    assert 'held=' in result.stdout and 'held=\n' not in result.stdout
    assert 'second' in result.stdout
    assert 'busy' in result.stdout


def test_lock_timeout(tmp_path):
    lock = tmp_path / 'lock'
    holder = subprocess.Popen(['flock', str(lock), 'sleep', '30'])
    try:
        for _i in range(50):
            probe = subprocess.run(['flock', '-n', str(lock), 'true'],
                                   check=False)
            if probe.returncode != 0:
                break
        result, _calls = run_lib(tmp_path, 'ng_lock; echo after',
                                 env={'NG_LOCK_TIMEOUT': '1'})
    finally:
        holder.kill()
        holder.wait()
    assert result.returncode == 1
    assert 'FAIL lock' in result.stdout
    assert 'after' not in result.stdout.splitlines()


def test_require_memory(tmp_path):
    result, _calls = run_lib(tmp_path, '''
        ng_require_memory 2500; echo "rc=$?"
        NG_MEMORY_WAIT=0 ng_require_memory 9000; echo "rc=$?"
    ''', env={'NG_TEST_MEMORY': '3000'})
    assert result.stdout.split() == ['rc=0', 'rc=1']
    assert '3000 MB available, 9000 MB needed' in result.stderr


def test_start_server_options(tmp_path):
    result, _calls = run_lib(tmp_path, '''
        ng_start_server ngtest1 10.89.150.43 img ipa-server-install -U \
            --setup-dns -a 'Secret 1' -p DM; echo "rc=$?"''')
    assert 'rc=0' in result.stdout
    run = (tmp_path / 'last_run').read_text()
    for option in ('--name ngtest1', '--hostname ngtest1.ipa.test',
                   '--network ipang-test', '--ip 10.89.150.43',
                   '-v ngtest1-data:/data:Z', '--label ipang-test.lib=1',
                   '--label ipang-test.kind=server',
                   '--add-host ngtest1.ipa.test:10.89.150.43',
                   '--add-host dogtag1.ipa.test:10.89.150.10',
                   '--dns 10.89.150.43', '-e IPA_SERVER_IP=10.89.150.43',
                   'img ipa-server-install -U --setup-dns'):
        assert option in run, option
    # passwords are not logged
    assert 'Secret 1' not in result.stderr
    assert '-a ***' in result.stderr


def test_start_replica_uses_given_dns(tmp_path):
    result, _calls = run_lib(tmp_path, '''
        NG_PODMAN_OPTS="--dns 10.89.150.10" ng_start_server ngmix1 \
            10.89.150.45 img ipa-replica-install -U --setup-ca
        echo "rc=$?"''')
    assert 'rc=0' in result.stdout
    run = (tmp_path / 'last_run').read_text()
    assert '--dns 10.89.150.10' in run
    assert '--dns 10.89.150.45' not in run
    assert 'IPA_SERVER_IP' not in run


def test_start_server_limits(tmp_path):
    (tmp_path / 'running').write_text('id1\nid2\n')
    result, calls = run_lib(tmp_path, '''
        ng_start_server ngtest1 10.89.150.43 img -U; echo "rc=$?"''')
    assert 'rc=1' in result.stdout
    assert 'server containers run already' in result.stderr
    assert not [c for c in calls if c.startswith('run ')]
    (tmp_path / 'running').write_text('')
    (tmp_path / 'containers').write_text('ngtest1\n')
    result, _calls = run_lib(tmp_path, '''
        ng_start_server ngtest1 10.89.150.43 img -U; echo "rc=$?"''')
    assert 'rc=1' in result.stdout and 'exists' in result.stderr
    result, _calls = run_lib(tmp_path, '''
        NG_MEMORY_WAIT=0 ng_start_server ngtest2 10.89.150.44 img -U
        echo "rc=$?"''', env={'NG_TEST_MEMORY': '1000'})
    assert 'rc=1' in result.stdout


def test_start_server_waits(tmp_path):
    # external CA step 1: the container powers off after writing the CSR
    step1 = '''
        ng_start_server ngx1 10.89.150.36 img --external-ca; echo "rc=$?"'''
    result, _calls = run_lib(tmp_path, step1, env={
        'NG_TEST_STATE': 'exited',
        'NG_TEST_LOGS': 'FreeIPA CA CSR stored in file ipa.csr'})
    assert 'rc=0' in result.stdout
    # failed install
    install = '''
        ng_start_server ngx1 10.89.150.36 img -U; echo "rc=$?"'''
    result, _calls = run_lib(tmp_path, install, env={
        'NG_TEST_STATE': 'exited', 'NG_TEST_EXIT': '1',
        'NG_TEST_LOGS': 'FreeIPA server configuration failed.'})
    assert 'rc=1' in result.stdout
    assert 'exited with code 1' in result.stderr
    # degraded systemd
    result, _calls = run_lib(tmp_path, install,
                             env={'NG_TEST_SYSTEM': 'degraded'})
    assert 'rc=1' in result.stdout and 'degraded' in result.stderr


def test_join_dogtag1_cleanup(tmp_path):
    result, calls = run_lib(tmp_path, '''
        ng_join_dogtag1_cleanup ngmix1; echo "rc=$?"''')
    assert 'rc=0' in result.stdout
    joined = '\n'.join(calls)
    assert 'stop -t 120 ngmix1' in joined
    assert 'exec -i dogtag1 kinit admin' in joined
    assert 'exec dogtag1 ipa server-del ngmix1.ipa.test --force' in joined
    assert 'exec dogtag1 ipa host-del ngmix1.ipa.test --updatedns' in joined
    assert ('exec dogtag1 ipa-replica-manage clean-dangling-ruv '
            '-p DMSecret123! --force') in joined
    # the replica is still listed: failure
    cleanup = '''
        ng_join_dogtag1_cleanup ngmix1; echo "rc=$?"'''
    result, _calls = run_lib(tmp_path, cleanup, env={
        'NG_TEST_SERVERS': 'Server name: ngmix1.ipa.test'})
    assert 'rc=1' in result.stdout
    # never for dogtag1 itself
    result, calls = run_lib(tmp_path, '''
        ng_join_dogtag1_cleanup dogtag1; echo "rc=$?"''')
    assert 'rc=1' in result.stdout and not calls


def test_kinit_retries(tmp_path):
    result, calls = run_lib(tmp_path, '''
        podman() { printf '%s\\n' "$*" >> "$NG_TEST_LOG"; return 1; }
        ng_kinit ngtest1; echo "rc=$?"''')
    assert 'rc=1' in result.stdout
    assert len([c for c in calls if 'kinit admin' in c]) == 6
