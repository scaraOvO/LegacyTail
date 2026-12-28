#!/usr/bin/env python3
import os
from pathlib import Path
import subprocess
import tempfile

root=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="lt-proc-") as td:
    d=Path(td)
    mock=d/"mock.sh"
    mock.write_text("""#!/bin/sh
[ "$1" = up ] || exit 2
[ "${UNTRUSTED_ENV-}" = "" ] || exit 3
printf '%s\\n' 'Assigned node address: 100.64.1.2/32' 'MESH READY: utun0, 1/1 routes.'
while :; do sleep .1; done
""")
    mock.chmod(0o700)
    paths={ "LT_SOCKET":d/"unused.sock","LT_IDENTITY":d/"identity","LT_TEST_IDENTITY":d/"test-identity",
            "LT_AUTOSTART":d/"autostart","LT_INSECURE":d/"insecure","LT_LOCK":d/"lock","LT_EXEC":mock}
    exe=d/"test-service"
    subprocess.run(["cc","-Wall","-Wextra","-Werror","-std=c99","-I",str(root/"include"),
                    *[f'-D{k}="{v}"' for k,v in paths.items()],
                    str(root/"tests/test_service_process.c"),"-o",str(exe)],check=True)
    subprocess.run([str(exe)],env={**os.environ,"UNTRUSTED_ENV":"should not be inherited"},check=True,timeout=15)
