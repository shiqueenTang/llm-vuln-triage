import sqlite3

import pytest


def _can_load_extensions() -> bool:
    con = sqlite3.connect(":memory:")
    return hasattr(con, "enable_load_extension")


needs_sqlite_ext = pytest.mark.skipif(
    not _can_load_extensions(), reason="this Python's sqlite3 cannot load extensions (sqlite-vec)"
)
