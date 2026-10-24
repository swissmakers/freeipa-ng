#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Shared helpers of the freeipa-ng Windows integration trackers.

The trackers check results as a live JSON-RPC client receives them (the
way ``ipa-run-tests test_xmlrpc`` runs them against a server), exactly like
the upstream trackers do:

* the client turns every list held by a dict into a tuple
  (``ipalib.ipajson._ipa_obj_hook``), so ``result['value']`` of a delete is
  ``('name',)`` and ``entry['cn']`` is ``('name',)``; compare with
  :func:`assert_deepequal` (lists and tuples are equal there) or with
  ``list(...)``, never with ``== [...]`` directly;
* attributes of INTEGER syntax come back as strings (``['600']``), as
  ipaldap returns them for every IPA object (upstream ``config_show``
  returns ``ipasearchtimelimit: ['2']`` too); only Bool parameters are
  converted (``[True]``);
* ``dn`` is a string on the wire; wrap it in :class:`DN` before storing it
  in a tracker.
"""

from ipatests.util import assert_deepequal


def assert_subset(expected, actual):
    """Each expected key must be present in *actual* with an equal value.

    The Windows trackers compare the attributes they control and ignore
    the many inherited host attributes that depend on the server setup.
    """
    for key, value in expected.items():
        assert key in actual, 'missing %r in %r' % (key, sorted(actual))
        assert_deepequal(value, actual[key], 'attribute %s' % key)


def attr_values(entries, attr):
    """The values of *attr* of each entry of a find result, as lists.

    ``attr_values(result, 'cn').count([name])`` works for tuples (JSON-RPC)
    and lists (in-tree) alike.
    """
    return [list(e.get(attr) or ()) for e in entries]


def ci_values(values):
    return sorted(str(v).lower() for v in values or [])
