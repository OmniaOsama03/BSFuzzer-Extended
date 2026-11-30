"""Keep historical ``BSFuzz.*`` imports working in any checkout directory.

The source repository is named ``BSFuzzer-Extended``.  BSFuzzer's original
modules nevertheless use imports such as ``BSFuzz.libs.driver``.  Rather than
renaming directories or editing hundreds of imports, expose this repository's
root as the search path for the ``BSFuzz`` compatibility package.
"""

from pathlib import Path

__path__ = [str(Path(__file__).resolve().parent.parent)]
