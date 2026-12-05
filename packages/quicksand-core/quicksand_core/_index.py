"""Package index URLs used by ``pypi://`` image wheel resolution.

Single source of truth for the default PyPI and Quicksand PEP 503 simple
indexes.
"""

from __future__ import annotations

# PEP 503 simple index generated from the per-package GitHub Releases and
# served via the quicksand GitHub Pages site.
QUICKSAND_INDEX_URL = "https://microsoft.github.io/quicksand/simple/"

# Public PyPI — used as a fallback for transitive dependencies that aren't
# quicksand packages (pydantic, anyio, …).
PYPI_INDEX_URL = "https://pypi.org/simple/"
