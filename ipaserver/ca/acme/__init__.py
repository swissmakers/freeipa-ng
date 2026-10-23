#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""ACME (RFC 8555) service compatible with Dogtag ``pki-acme``.

``doc/ng/ca-design.md`` 9.7, 10.6, 17.2-17.4. Owners: W1-acme
(protocol, validators), W2-acme (service).
"""

import logging

logger = logging.getLogger(__name__)
