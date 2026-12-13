"""
sift_adapters — External forensic tools for Agentic-DFIR.

Importing this package registers its typed adapters with dfir_mcp.
The sift_ prefix is part of the public API. Each adapter requires its
own executable at call time. Install only the programs you need.

Adapter list:
  - volatility3       12 plugins (Win/Linux/macOS pslist/pstree/psscan/etc.)
  - mftecmd           Eric Zimmerman MFT parser + timestomp detection
  - evtxecmd          Eric Zimmerman EVTX parser + EID filter
  - pecmd             Eric Zimmerman Prefetch parser + run history
  - recmd             Eric Zimmerman Registry parser (ASEPs batch)
  - amcacheparser     Eric Zimmerman Amcache parser (with file SHA-1)
  - yara              YARA single-file + recursive directory scan
  - plaso             log2timeline + psort super-timeline

The adapters share the evidence path checks and subprocess helpers.
Keep the evidence mounted read-only and store derived results separately.
A missing executable raises SiftToolNotFoundError.
"""
from __future__ import annotations

# Importing each adapter module triggers @tool decorator registration
# in the parent dfir_mcp registry. Order doesn't matter; all live in the
# same _REGISTRY dict.
from . import volatility3      # noqa: F401 — side-effect: registers @tool adapters
from . import mftecmd          # noqa: F401
from . import evtxecmd         # noqa: F401
from . import pecmd            # noqa: F401
from . import recmd            # noqa: F401
from . import amcacheparser    # noqa: F401
from . import yara             # noqa: F401
from . import plaso            # noqa: F401

from ._common import (
    SiftToolFailedError,
    SiftToolNotFoundError,
)


__all__ = [
    "SiftToolFailedError",
    "SiftToolNotFoundError",
]
