"""Check the staged Podman inputs without building an image."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class BuildContextTests(unittest.TestCase):
    def test_separate_rpm_sources_and_container_helpers(self):
        root = Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as tmp:
            podman = Path(tmp) / 'podman'
            podman.write_text("""#!/bin/bash
set -eu
test "$1" = build
cd "${!#}"
test -x container/image-build/build-rpms.sh
test -f source/install/freeipa-webui/package-lock.json
test -f source/VERSION.m4
test ! -e source/container
test ! -e source/.git
test ! -e source/_internal
cmp .containerignore source/.containerignore
grep -Fxq 'COPY source/ /src/' container/Containerfile
if grep -q '^COPY --exclude' container/Containerfile; then exit 1; fi
""")
            podman.chmod(0o755)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ['PATH'],
                       NG_BUILD_LOCK=str(Path(tmp) / 'build.lock'))
            subprocess.run([root / 'container/build-ng.sh', '--only-tag',
                            '--tag', 'localhost/freeipa-ng:test', '--keep-cache'],
                           cwd=root, env=env, check=True)
