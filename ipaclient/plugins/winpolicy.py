#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""
Client-side file handling for winpolicy-import-bundle (--in) and
winpolicy-export-bundle (--out).
"""

import os

from ipaclient.frontend import MethodOverride
from ipalib import errors
from ipalib import util
from ipalib.parameters import Str
from ipalib.plugable import Registry
from ipalib.text import _

register = Registry()

MAX_BUNDLE_SIZE = 1024 * 1024


@register(override=True, no_fail=True)
class winpolicy_import_bundle(MethodOverride):
    takes_options = (
        Str('in?',
            cli_name='in',
            doc=_('File containing the bundle (ZIP, Registry.pol, '
                  'GptTmpl.inf or audit.csv)'),
            cli_metavar='FILE',
            include='cli',
        ),
    )

    def get_options(self):
        for option in super(winpolicy_import_bundle, self).get_options():
            if option.name == 'bundle':
                # --in replaces the base64 bundle option on the command
                # line.  The option stays in the API (exclude='cli' would
                # remove it from the cli context, which the Python API and
                # ansible-freeipa use too); no_option only hides it from
                # the command line parser.
                option = option.clone(
                    required=False,
                    flags=set(option.flags) | {'no_option'})
            yield option

    def forward(self, *keys, **options):
        path = options.pop('in', None)
        if path is not None:
            if options.get('bundle') is not None:
                raise errors.MutuallyExclusiveError(
                    reason=_('--in and the bundle option cannot be used '
                             'together'))
            try:
                size = os.path.getsize(path)
                if size > MAX_BUNDLE_SIZE:
                    raise errors.ValidationError(
                        name='in', error=_('the bundle is larger than 1 MiB'))
                with open(path, 'rb') as f:
                    options['bundle'] = f.read(MAX_BUNDLE_SIZE + 1)
            except OSError as e:
                raise errors.ValidationError(name='in', error=str(e))
        if options.get('bundle') is None:
            raise errors.RequirementError(name='in')
        return super(winpolicy_import_bundle, self).forward(*keys, **options)


@register(override=True, no_fail=True)
class winpolicy_export_bundle(MethodOverride):
    takes_options = (
        Str('out?',
            cli_name='out',
            doc=_('File to write the bundle to'),
            cli_metavar='FILE',
            include='cli',
        ),
    )

    def forward(self, *keys, **options):
        path = options.pop('out', None)
        if path is not None:
            try:
                util.check_writable_file(path)
            except errors.FileError as e:
                raise errors.ValidationError(name='out', error=str(e))
        result = super(winpolicy_export_bundle, self).forward(*keys,
                                                              **options)
        if path is not None:
            data = result['result'].get('bundle')
            with open(path, 'wb') as f:
                f.write(data)
            result['result']['bundle'] = _('written to %s') % path
        return result
