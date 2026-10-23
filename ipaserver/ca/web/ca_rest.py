#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Handlers of ``/ca/{v2,rest}/*`` and ``/pki/{v2,rest}/info``.

One function per row of ``doc/ng/ca-design.md`` 9.3 (rows 1-37); each
takes ``(runtime, request, params)`` and returns a Response.
Owner: W3-web.
"""

import logging

logger = logging.getLogger(__name__)


def handle_info(runtime, request, params):
    """Row 1."""
    raise NotImplementedError


def handle_account_login(runtime, request, params):
    """Row 2."""
    raise NotImplementedError


def handle_account_logout(runtime, request, params):
    """Row 3."""
    raise NotImplementedError


def handle_get_cert(runtime, request, params):
    """Rows 4 and 6."""
    raise NotImplementedError


def handle_search_certs(runtime, request, params):
    """Row 5."""
    raise NotImplementedError


def handle_revoke_cert(runtime, request, params):
    """Rows 7 and 8."""
    raise NotImplementedError


def handle_unrevoke_cert(runtime, request, params):
    """Row 9."""
    raise NotImplementedError


def handle_enrollment_template(runtime, request, params):
    """Row 10."""
    raise NotImplementedError


def handle_enroll(runtime, request, params):
    """Row 11."""
    raise NotImplementedError


def handle_get_request(runtime, request, params):
    """Row 12."""
    raise NotImplementedError


def handle_list_requests(runtime, request, params):
    """Row 13."""
    raise NotImplementedError


def handle_review_request(runtime, request, params):
    """Row 14."""
    raise NotImplementedError


def handle_request_action(runtime, request, params):
    """Rows 15 and 16."""
    raise NotImplementedError


def handle_list_profiles(runtime, request, params):
    """Row 17."""
    raise NotImplementedError


def handle_get_profile(runtime, request, params):
    """Row 18."""
    raise NotImplementedError


def handle_get_profile_raw(runtime, request, params):
    """Row 19."""
    raise NotImplementedError


def handle_create_profile_raw(runtime, request, params):
    """Row 20."""
    raise NotImplementedError


def handle_update_profile_raw(runtime, request, params):
    """Row 21."""
    raise NotImplementedError


def handle_profile_action(runtime, request, params):
    """Row 22."""
    raise NotImplementedError


def handle_delete_profile(runtime, request, params):
    """Row 23."""
    raise NotImplementedError


def handle_profile_unsupported_format(runtime, request, params):
    """Row 24."""
    raise NotImplementedError


def handle_list_authorities(runtime, request, params):
    """Row 25."""
    raise NotImplementedError


def handle_create_authority(runtime, request, params):
    """Row 26."""
    raise NotImplementedError


def handle_get_authority(runtime, request, params):
    """Row 27."""
    raise NotImplementedError


def handle_modify_authority(runtime, request, params):
    """Row 28."""
    raise NotImplementedError


def handle_delete_authority(runtime, request, params):
    """Row 29."""
    raise NotImplementedError


def handle_authority_cert(runtime, request, params):
    """Row 30."""
    raise NotImplementedError


def handle_authority_chain(runtime, request, params):
    """Row 31."""
    raise NotImplementedError


def handle_authority_enable(runtime, request, params):
    """Row 32 (enable/disable)."""
    raise NotImplementedError


def handle_authority_renew(runtime, request, params):
    """Row 33."""
    raise NotImplementedError


def handle_domain_info(runtime, request, params):
    """Row 34."""
    raise NotImplementedError


def handle_security_domain_hosts(runtime, request, params):
    """Row 35."""
    raise NotImplementedError


def handle_remove_security_domain_host(runtime, request, params):
    """Row 36."""
    raise NotImplementedError


def handle_clone_protocol(runtime, request, params):
    """Row 37 (501)."""
    raise NotImplementedError
