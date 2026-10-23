# shellcheck shell=bash
#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
# Assertions of the container/tests/ng unit tests.

T_PASSED=0
T_FAILED=0

t_ok() {
	echo "  ok   $1"
	T_PASSED=$((T_PASSED + 1))
}

t_fail() {
	echo "  FAIL $1${2:+: $2}"
	T_FAILED=$((T_FAILED + 1))
}

# assert_eq DESC EXPECTED ACTUAL
assert_eq() {
	if [ "$2" == "$3" ] ; then
		t_ok "$1"
	else
		t_fail "$1" "expected [$2] got [$3]"
	fi
}

# assert_rc DESC EXPECTED-RC CMD...
assert_rc() {
	local desc=$1 expected=$2 rc=0
	shift 2
	"$@" > /dev/null 2>&1 || rc=$?
	assert_eq "$desc" "$expected" "$rc"
}

# assert_true DESC CMD...
assert_true() {
	local desc=$1
	shift
	if "$@" ; then
		t_ok "$desc"
	else
		t_fail "$desc"
	fi
}

# assert_false DESC CMD...
assert_false() {
	local desc=$1
	shift
	if "$@" ; then
		t_fail "$desc"
	else
		t_ok "$desc"
	fi
}

t_summary() {
	echo "$1: $T_PASSED passed, $T_FAILED failed"
	[ "$T_FAILED" -eq 0 ]
}
