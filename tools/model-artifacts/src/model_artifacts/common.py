"""Helpers every toolkit command shares: errors, output folders, JSON files, the built files."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import signal
import subprocess
from pathlib import Path
from typing import Any

QUANTS = ("F16", "Q8_0")  # the built GGUF files, in the order every command handles them
_ALLOWED = re.compile(r"[A-Za-z0-9._+-]+")
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
_RESERVED |= {f"{port}{i}" for port in ("COM", "LPT") for i in range(10)}


class ArtifactError(RuntimeError):
    """An input is missing or inconsistent; every command's own error class derives from it."""


def component_problem(component: str) -> str | None:
    """Return the reason a path component is unsafe across platforms, or None."""
    if component == "":
        return "has an empty path component (a leading, repeated or trailing '/')"
    if component in (".", ".."):
        return "has a '.' or '..' component"
    if component.split(".", 1)[0].upper() in _RESERVED:
        return "has a component Windows reserves as a device name"
    if not _ALLOWED.fullmatch(component):
        return "has a character outside A-Z a-z 0-9 . _ + -"
    if component.endswith("."):
        return "has a component ending in a dot, which Windows strips"
    return None


# ---- output folders ----


def _git(*args: str, capture: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(["git", *args], capture_output=capture, text=True, check=False)
    except FileNotFoundError:
        raise ArtifactError("git is needed to check that the output folder is ignored") from None


def _inside_work_tree(path: Path) -> bool:
    r = _git("-C", str(path), "rev-parse", "--is-inside-work-tree", capture=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def check_out_dir(out: Path) -> None:
    """Refuse an output folder that git would track: model files never enter git."""
    anchor = out
    while not anchor.exists():
        anchor = anchor.parent
    if not _inside_work_tree(anchor):
        return
    probe = out / "build-manifest.json"
    r = _git("-C", str(anchor), "check-ignore", "-q", str(probe))
    if r.returncode != 0:
        raise ArtifactError(f"output folder {out} is inside a git work tree and not ignored by git")


def find_one(root: Path, name: str) -> Path:
    """The single file called ``name`` under ``root``."""
    hits = sorted(p for p in root.rglob(name) if p.is_file())
    if len(hits) != 1:
        raise ArtifactError(f"expected one {name} under {root}, found {len(hits)}")
    return hits[0]


def cache_path(path: Path) -> Path:
    """The one normalization of ``--cache`` for every command: ``~`` expanded, then absolute."""
    try:
        return Path(path).expanduser().absolute()
    except (RuntimeError, OSError) as exc:  # e.g. ~nosuchuser
        raise ArtifactError(f"cannot expand {path}: {exc}") from exc


def cache_arg(parser: argparse.ArgumentParser, value: Path) -> Path:
    """``cache_path`` for ``parse_args``: a value that cannot be expanded is a usage error."""
    try:
        return cache_path(value)
    except ArtifactError as exc:
        parser.error(f"--cache: {exc}")


# ---- JSON ----


def read_json(path: Path) -> Any:
    path = Path(path)
    if not path.is_file():
        raise ArtifactError(f"no {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ArtifactError(f"{path} is not valid JSON: {exc}") from exc


def finite_or_null(data: Any) -> Any:
    """``data`` with every NaN or infinite float replaced by None (JSON null)."""
    if isinstance(data, float):
        return data if math.isfinite(data) else None
    if isinstance(data, dict):
        return {k: finite_or_null(v) for k, v in data.items()}
    if isinstance(data, list | tuple):
        return [finite_or_null(v) for v in data]
    return data


def write_json_atomic(path: Path, data: Any, indent: int = 2) -> None:
    """Write through ``<name>.part`` and rename, so a reader never sees half a file.

    NaN and infinity are not JSON (a non-Python reader refuses them), so they are written as
    null; readers treat a null measurement as not finite.
    """
    path = Path(path)
    tmp = path.with_name(path.name + ".part")
    text = json.dumps(finite_or_null(data), indent=indent, allow_nan=False)
    tmp.write_text(text + "\n", encoding="utf-8")
    os.replace(tmp, path)


# ---- the built files ----


def model_entries(manifest: dict[str, Any], source: str = "build-manifest.json") -> list[dict]:
    """The manifest's model files: exactly one per quantization in ``QUANTS``, in that order.

    Refuses a manifest that lists none, misses one, repeats one or adds an unknown one, so no
    check can pass by covering fewer files than were built.
    """
    models = [f for f in manifest.get("files", []) if f.get("kind") == "model"]
    quants = [f["quant"] for f in models]
    expected = ", ".join(QUANTS)
    repeated = sorted({q for q in quants if quants.count(q) > 1})
    if repeated:
        raise ArtifactError(f"{source} lists {', '.join(repeated)} more than once")
    unknown = sorted(set(quants) - set(QUANTS))
    if unknown:
        raise ArtifactError(
            f"{source} lists {', '.join(unknown)}; the toolkit handles exactly {expected}"
        )
    missing = [q for q in QUANTS if q not in quants]
    if missing:
        raise ArtifactError(
            f"{source} is missing {', '.join(missing)}; the toolkit handles exactly {expected}"
        )
    by_quant = {f["quant"]: f for f in models}
    return [by_quant[q] for q in QUANTS]


# ---- signals ----


def _terminate(signum: int, frame: Any) -> None:
    raise SystemExit(128 + signum)


def exit_on_terminate() -> None:
    """Turn SIGTERM (and SIGBREAK on Windows) into SystemExit, so ``finally`` blocks run.

    Python's default SIGTERM handling exits without running ``finally`` or ``atexit``, which
    would leave lock files behind after ``timeout``, a cancelled job or a plain ``kill``. Only
    SIGKILL (``kill -9``) or a power loss can still leave them.
    """
    for name in ("SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, _terminate)
