"""env-to-infisical: migrate .env secrets to a vault, verify, archive, then delete.

The package is intentionally dependency free (Python standard library only) so
the core workflow can be used in restricted environments and shipped under
either an open-source or commercial license without third-party obligations.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
