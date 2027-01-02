#!/usr/bin/env python3
"""Host unit test for uke ShengBattmgr ICL policy (ASan/UBSan)."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'kits/uke' if (ROOT / 'kits/uke').is_dir() else ROOT / 'package'
cc = shlex.split(os.environ.get('CC', 'cc'))
with tempfile.TemporaryDirectory() as directory:
    executable = Path(directory) / 'battmgr'
    cmd = cc + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
                '-fsanitize=address,undefined', str(PACKAGE / 'tests/battmgr_host.c'),
                str(PACKAGE / 'ShengBattmgr.c'), '-o', str(executable)]
    if os.environ.get('MACOSX_SDK_ROOT'):
        cmd += ['-isysroot', os.environ['MACOSX_SDK_ROOT']]
    subprocess.run(cmd, check=True)
    subprocess.run([str(executable)], check=True)
