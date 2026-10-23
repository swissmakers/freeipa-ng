#
# Copyright (C) 2026  FreeIPA Contributors see COPYING for license
#
"""pytest configuration of the integration tests"""

# example_cli.py is an API usage example that bootstraps its own API when
# imported (it runs on an enrolled host); it is not a test module
collect_ignore = ['example_cli.py']
