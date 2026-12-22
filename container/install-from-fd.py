"""Run the installed IPA CLI with options from a private pipe."""

import os
import runpy
import sys

installer = sys.argv[1]
if installer not in ('/usr/sbin/ipa-server-install', '/usr/sbin/ipa-replica-install'):
    sys.exit('Unsupported IPA installer')

with os.fdopen(3, 'rb') as pipe:
    options = pipe.read()
if options and not options.endswith(b'\0'):
    sys.exit('Incomplete installer options')
sys.argv = [installer] + [os.fsdecode(arg) for arg in options.split(b'\0')[:-1]]
del options
runpy.run_path(installer, run_name='__main__')
