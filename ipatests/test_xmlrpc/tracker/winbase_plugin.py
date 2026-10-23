#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared helpers of the freeipa-ng Windows integration trackers."""

from ipatests.util import assert_deepequal


def assert_subset(expected, actual):
    """Each expected key must be present in *actual* with an equal value.

    The Windows trackers compare the attributes they control and ignore
    the many inherited host attributes that depend on the server setup.
    """
    for key, value in expected.items():
        assert key in actual, 'missing %r in %r' % (key, sorted(actual))
        assert_deepequal(value, actual[key], 'attribute %s' % key)


def ci_values(values):
    return sorted(str(v).lower() for v in values or [])
