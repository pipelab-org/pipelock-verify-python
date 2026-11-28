# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Helpers copied from the Pipelock Python verifier at 89ba9038a."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import BinaryIO


def _open_regular_input(path: str | Path) -> BinaryIO:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("input must be a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _parse_evidence_filename(name: str) -> tuple[str, int] | None:
    """Match evidencename.Parse, including its legacy sequence-zero fallback."""
    if not name.startswith("evidence-") or not name.endswith(".jsonl"):
        return None
    stem = name[len("evidence-") : -len(".jsonl")]
    found_session, separator, start_text = stem.rpartition("-")
    if not separator:
        return None
    if start_text and all("0" <= char <= "9" for char in start_text):
        # A uint64 needs at most 20 digits once leading zeros are removed.
        trimmed = start_text.lstrip("0") or "0"
        if len(trimmed) <= 20:
            start = int(trimmed)
            if start <= (1 << 64) - 1:
                return found_session, start
    return found_session, 0
