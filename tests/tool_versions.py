"""Версии утилит для проверок совместимости."""

import re
import shutil
import subprocess
from pathlib import Path


def _find_version(args, banner, candidates):
    for path in filter(None, candidates):
        try:
            result = subprocess.run([path, *args], capture_output=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if result.returncode == 0 and re.match(banner, result.stdout):
            return path
    return None


git = shutil.which("git")
git_sha256sum = str(Path(git).parent.parent / "usr" / "bin" / "sha256sum.exe") if git else None
OPENSSL = _find_version(["version"], rb"OpenSSL 3\.5\.2(?:\s|$)",
                        [shutil.which("openssl")])
SHA256SUM = _find_version(["--version"],
                          rb"sha256sum \(GNU coreutils\) 8\.32(?:\s|$)",
                          [shutil.which("sha256sum"), git_sha256sum])
