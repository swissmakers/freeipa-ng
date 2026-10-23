#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""Dogtag-compatible certificate profile engine.

Parses Dogtag ``.cfg``/``certProfileConfig`` text, evaluates inputs,
defaults and constraints with Dogtag 11.9 semantics and fails closed for
unsupported classes (``doc/ng/ca-design.md`` section 15). Owner: W1-profile.

Modules:

* :mod:`.parser`: ``java.util.Properties`` compatible parse/serialize and
  the raw REST text (``profileId``/``classId``);
* :mod:`.model`: :class:`~.model.ProfileDefinition` (inputs, outputs,
  policy sets in Dogtag ``Hashtable`` order);
* :mod:`.pattern`: context bound ``$request.x$`` substitution (D-CA-7);
* :mod:`.generalnames`: Dogtag GeneralName strings;
* :mod:`.context`: :class:`~.context.EnrollmentContext`,
  :class:`~.context.AuthToken`, :class:`~.context.AuthorityInfo`;
* :mod:`.defaults`, :mod:`.constraints`, :mod:`.inputs`, :mod:`.outputs`:
  the plugins; :mod:`.registry`: class ids and unsupported classes;
* :mod:`.engine`: :class:`~.engine.ProfileEngine`.

Submodules are imported explicitly (no re-exports) so that importing the
package stays cheap.
"""

import logging

logger = logging.getLogger(__name__)
