#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Unit, golden and oracle tests of the native CA (``ipaserver.ca``).

Run inside the builder container only::

    contrib/ng/run-tests.sh ipatests/test_ipaserver/test_ca -q

Oracle comparisons need ``IPA_NG_ORACLE=1`` and
``RUN_TESTS_PODMAN_ARGS='--network ipang-test'``.
"""
