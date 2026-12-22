"""Data layout helpers (protocol §12.1) and atomic JSON I/O.

Layout::

    data/
      raw/
        calibration/
        parity/
        blocks/block-001/
          block.json
          run-01-<case_id>/
            run.json
            snapshot/
            inter/   fortio.json, generator.jsonl, tool-events.jsonl, metrics.json
            intra/
        sweep/block-001/run-01-<case_id>-r<rate>/
      processed/
      metadata/experiment-manifest.json

``data/raw`` is append-only: helpers here write new files atomically and
never rewrite existing ones unless the caller explicitly passes
``overwrite=True``.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .matrix import REPO_ROOT


def data_root(repo_root: Path | str | None = None, data_dir: str = "data") -> Path:
    root = Path(repo_root) if repo_root is not None else REPO_ROOT
    path = Path(data_dir)
    return path if path.is_absolute() else root / path


def raw_dir(root: Path) -> Path:
    return root / "raw"


def processed_dir(root: Path) -> Path:
    return root / "processed"


def metadata_dir(root: Path) -> Path:
    return root / "metadata"


def block_dir(root: Path, block_index: int, *, sweep: bool = False) -> Path:
    family = "sweep" if sweep else "blocks"
    return raw_dir(root) / family / f"block-{block_index:03d}"


def run_dir(block_path: Path, run_index: int, case_id: str, rate: int | None = None) -> Path:
    suffix = f"-r{rate}" if rate is not None else ""
    return block_path / f"run-{run_index:02d}-{case_id}{suffix}"


def window_dir(run_path: Path, window_id: str) -> Path:
    if window_id not in ("inter", "intra"):
        raise ValueError(f"window_id must be 'inter' or 'intra', got {window_id!r}")
    return run_path / window_id


def _utc_stamp() -> str:
    """UTC stamp used in session directory names (``YYYYMMDDTHHMMSSZ``, lowercase)."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ").lower()


def _mint_session_dir(parent: Path, prefix: str) -> Path:
    """Create ``parent/prefix`` or the first free ``prefix-NN`` collision suffix."""
    parent.mkdir(parents=True, exist_ok=True)
    for index in range(1, 1000):
        name = prefix if index == 1 else f"{prefix}-{index:02d}"
        candidate = parent / name
        try:
            candidate.mkdir(exist_ok=False)
        except FileExistsError:
            continue
        return candidate
    raise FileExistsError(f"cannot allocate a unique session directory under {parent}")


def calibration_session_dir(root: Path, topology: str, *, stamp: str | None = None) -> Path:
    """Create ``raw/calibration/cal-<topology>-<stamp>/`` (collision suffix ``-02``)."""
    if topology not in ("inter", "intra"):
        raise ValueError(f"topology must be 'inter' or 'intra', got {topology!r}")
    stamp_text = stamp if stamp is not None else _utc_stamp()
    return _mint_session_dir(raw_dir(root) / "calibration", f"cal-{topology}-{stamp_text}")


def parity_session_dir(root: Path, case_id: str, *, stamp: str | None = None) -> Path:
    """Create ``raw/parity/parity-<case>-<stamp>/`` (collision suffix ``-02``)."""
    if not case_id:
        raise ValueError("case_id must not be empty")
    stamp_text = stamp if stamp is not None else _utc_stamp()
    return _mint_session_dir(raw_dir(root) / "parity", f"parity-{case_id}-{stamp_text}")


def write_jsonl(path: Path, records: Iterable[Any], *, overwrite: bool = False) -> Path:
    """Write JSONL ``records`` as UTF-8 with LF endings.

    String records are written verbatim (one trailing newline); mappings are
    serialized as compact JSON. Like :func:`write_json`, an existing file is
    refused unless ``overwrite=True`` so raw evidence stays append-only.
    """
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            if isinstance(record, str):
                handle.write(record.rstrip("\n") + "\n")
            else:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return path


def write_json(path: Path, payload: Any, *, overwrite: bool = False, indent: int = 2) -> Path:
    """Atomically write ``payload`` as UTF-8 JSON.

    Refuses to overwrite an existing file unless ``overwrite=True`` so that
    raw evidence stays append-only by default.
    """
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=indent, ensure_ascii=False, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
    return path


def read_json(path: Path) -> Any:
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def ensure_run_layout(run_path: Path, window_order: str) -> None:
    """Create the empty directory skeleton for one run."""
    run_path = Path(run_path)
    (run_path / "snapshot").mkdir(parents=True, exist_ok=True)
    windows = ["inter", "intra"] if window_order in ("inter-first", "intra-first") else ["inter"]
    for window_id in windows:
        (run_path / window_id).mkdir(parents=True, exist_ok=True)
