# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that the fwprep wrapper refuses a directory at its output path."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('build-fwprep.sh')


class BuildFwprepTest(unittest.TestCase):
    def test_rejects_output_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'scripts').mkdir()
            shutil.copyfile(SCRIPT, root / 'scripts/build-fwprep.sh')
            (root / 'bin').mkdir()
            go = root / 'bin/go'
            go.write_text('#!/bin/sh\nexit 0\n')
            go.chmod(0o755)
            (root / 'tools/fwprep').mkdir(parents=True)
            builder = root / 'tools/fwprep/with-apfs.sh'
            builder.write_text('''#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then
    shift
    printf 'binary fixture\\n' > "$1"
    exit
  fi
  shift
done
exit 1
''')
            builder.chmod(0o755)
            out = root / 'build/host/fwprep'
            out.mkdir(parents=True)
            result = subprocess.run(
                ['sh', 'scripts/build-fwprep.sh', 'host'], cwd=root,
                env=dict(os.environ, PATH=f'{root / "bin"}:{os.environ["PATH"]}'),
                capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn('output path is a directory: build/host/fwprep', result.stderr)
            self.assertEqual(list(out.iterdir()), [])
            self.assertEqual(list(out.parent.glob('.fwprep.*')), [])


if __name__ == '__main__':
    unittest.main()
