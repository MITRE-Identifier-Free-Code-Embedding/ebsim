"""Make the parity corpus from open-source C compiled on this machine.

``corpus`` downloads the projects pinned in ``corpus/sources.toml``, compiles each into one
shared library with clang -O2, decompiles every function with Ghidra headless
(``corpus/ExportDecompiled.java``, the same decompiler settings EBSim uses) and selects:

- the corpus: ``SHORT_COUNT`` functions of at most 2048 tokens plus, from each of
  ``LONG_BINS``, a fixed number of longer ones (none above 32767 tokens, the most
  ``llama-server -c 32768`` accepts);
- 50 fixed queries: the C source of 40 short and 10 long corpus functions, cut from the
  original file with clang's AST, so each query has its decompiled match in the corpus.

Token counts use the checkpoint's own tokenizer (with the end-of-text token it appends).
Selection is seeded and sorted by id, so the same inputs always give the same corpus.
Everything goes to ``OUT/corpus/`` (ignored by git): ``corpus.jsonl``, ``queries.jsonl`` and
``corpus-info.json`` (projects, licenses, tool versions, counts, SHA-256 of both files).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np

from model_artifacts.build import (
    DEFAULT_CACHE,
    PROJECT_DIR,
    Runner,
    extract,
    fetch,
    run_folders_removed,
    sha256_file,
)
from model_artifacts.common import ArtifactError, cache_arg, check_out_dir, exit_on_terminate
from model_artifacts.parity import SERVER_PROMPT_LIMIT, model_input

SOURCES = PROJECT_DIR / "corpus" / "sources.toml"
GHIDRA_SCRIPT = "ExportDecompiled.java"
CC = "clang"
CFLAGS = ("-O2",)

LONG_TOKENS = 2048
MIN_TOKENS = 16  # skip stubs too small to say anything
SHORT_COUNT = 270
# (above, at most, how many): long functions spread up to the full context.
LONG_BINS: tuple[tuple[int, int, int], ...] = (
    (2048, 4096, 15),
    (4096, 8192, 15),
    (8192, 16384, 10),
    (16384, 32767, 6),
)
# llama-server with -c 32768 refuses a prompt of 32768 tokens, so no input may reach it.
MAX_INPUT_TOKENS = SERVER_PROMPT_LIMIT
QUERIES_SHORT = 40
QUERIES_LONG = 10
SEED = 0

_SHA256 = re.compile(r"[0-9a-f]{64}")
_PROJECT_KEYS = (
    "name",
    "version",
    "url",
    "sha256",
    "license",
    "license_file",
    "root",
    "units",
    "cflags",
)


class CorpusError(ArtifactError):
    """The corpus cannot be made as specified."""


# ---- sources ----


@dataclass(frozen=True)
class Project:
    name: str
    version: str
    url: str
    sha256: str
    license: str
    license_file: str
    root: str
    units: tuple[str, ...]
    cflags: tuple[str, ...]


def load_sources(path: Path) -> list[Project]:
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise CorpusError(f"{path} is not valid TOML: {exc}") from exc
    projects: list[Project] = []
    for i, table in enumerate(data.get("project", [])):
        missing = [k for k in _PROJECT_KEYS if not table.get(k) and k != "cflags"]
        if missing or "cflags" not in table:
            raise CorpusError(f"project {i} is missing {', '.join(missing or ['cflags'])}")
        if not _SHA256.fullmatch(str(table["sha256"])):
            raise CorpusError(f"project {table['name']} sha256 must be 64 lowercase hex characters")
        if any(p.name == table["name"] for p in projects):
            raise CorpusError(f"duplicate project {table['name']}")
        projects.append(
            Project(
                **{k: table[k] for k in _PROJECT_KEYS if k not in ("units", "cflags")},
                units=tuple(table["units"]),
                cflags=tuple(table["cflags"]),
            )
        )
    if not projects:
        raise CorpusError(f"{path} lists no projects")
    return projects


# ---- symbols and source ----


def symbol_units(nm_by_unit: dict[str, str]) -> dict[str, str]:
    """Function symbol -> the unit defining it, from ``nm`` output per object file.

    A name defined in more than one unit (two static helpers) is dropped: its source is ambiguous.
    """
    seen: dict[str, set[str]] = {}
    for unit, text in nm_by_unit.items():
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] in ("T", "t"):
                seen.setdefault(parts[2], set()).add(unit)
    return {name: next(iter(units)) for name, units in seen.items() if len(units) == 1}


def parse_ast_stream(text: str) -> list[dict[str, Any]]:
    """The JSON objects clang prints, one after another, for ``-ast-dump-filter``."""
    decoder = json.JSONDecoder()
    objs, i = [], 0
    while True:
        i = text.find("{", i)
        if i < 0:
            return objs
        obj, i = decoder.raw_decode(text, i)
        objs.append(obj)


def _file_loc(loc: dict[str, Any]) -> dict[str, Any]:
    return loc.get("expansionLoc", loc)


def definition_span(objs: Iterable[dict[str, Any]], name: str) -> tuple[int, int] | None:
    """Byte range of ``name``'s definition in the main file, or None.

    Prototypes (no body) and definitions in included headers are skipped; locations inside
    macros (``ZEXPORT``, ``SQLITE_PRIVATE``) use where the macro was expanded.
    """
    for obj in objs:
        if obj.get("kind") != "FunctionDecl" or obj.get("name") != name:
            continue
        if not any(c.get("kind") == "CompoundStmt" for c in obj.get("inner", [])):
            continue
        begin = _file_loc(obj["range"]["begin"])
        end = _file_loc(obj["range"]["end"])
        if "includedFrom" in begin or "includedFrom" in end:
            continue
        return begin["offset"], end["offset"] + end["tokLen"]
    return None


# ---- selection ----


@dataclass(frozen=True)
class Candidate:
    id: str
    project: str
    name: str
    tokens: int
    text: str


@dataclass(frozen=True)
class Query:
    id: str
    target: str
    target_tokens: int
    project: str
    name: str
    tokens: int
    text: str


def select_functions(
    items: Sequence[Candidate],
    *,
    short_count: int,
    min_tokens: int,
    long_bins: Sequence[tuple[int, int, int]],
    max_tokens: int,
    seed: int,
) -> list[Candidate]:
    """A seeded, stratified sample: ``short_count`` up to 2048 tokens, then each long bin."""
    unique: dict[str, Candidate] = {}
    for c in sorted(items, key=lambda c: c.id):
        if c.tokens <= max_tokens:
            unique.setdefault(c.text, c)
    ordered = sorted(unique.values(), key=lambda c: c.id)
    strata = [(min_tokens - 1, LONG_TOKENS, short_count), *long_bins]
    rng = np.random.default_rng(seed)
    chosen: list[Candidate] = []
    for lo, hi, k in strata:
        pool = [c for c in ordered if lo < c.tokens <= hi]
        if len(pool) < k:
            raise CorpusError(f"tokens ({lo}, {hi}] has {len(pool)} candidates, needs {k}")
        chosen.extend(pool[i] for i in sorted(rng.choice(len(pool), size=k, replace=False)))
    return sorted(chosen, key=lambda c: c.id)


def choose_queries(
    chosen: Sequence[Candidate],
    source: Callable[[Candidate], tuple[str, int] | None],
    *,
    n_short: int,
    n_long: int,
    max_tokens: int,
    seed: int,
) -> list[Query]:
    """Queries are the C source of corpus functions: ``n_short`` short and ``n_long`` long ones.

    Candidates are tried in a seeded order; those without a source (inlined, ambiguous,
    renamed) or whose source is over the context are skipped.
    """
    rng = np.random.default_rng(seed)
    queries: list[Query] = []
    for kind, n, keep in (
        ("short", n_short, lambda c: c.tokens <= LONG_TOKENS),
        ("long", n_long, lambda c: c.tokens > LONG_TOKENS),
    ):
        pool = sorted((c for c in chosen if keep(c)), key=lambda c: c.id)
        got = 0
        for i in rng.permutation(len(pool)):
            if got == n:
                break
            c = pool[int(i)]
            found = source(c)
            if found is None or found[1] > max_tokens:
                continue
            text, tokens = found
            queries.append(
                Query(
                    id=f"q{len(queries):02d}",
                    target=c.id,
                    target_tokens=c.tokens,
                    project=c.project,
                    name=c.name,
                    tokens=tokens,
                    text=text,
                )
            )
            got += 1
        if got < n:
            raise CorpusError(f"only {got} of {n} {kind} queries have a usable source")
    return queries


# ---- pipeline ----


def _shared_flags() -> tuple[list[str], list[str]]:
    """Flags for compiling objects and for linking them into one shared library."""
    if sys.platform == "darwin":
        return [], ["-dynamiclib"]
    return ["-fPIC"], ["-shared"]


def compile_project(
    runner: Runner, p: Project, root: Path, work: Path
) -> tuple[Path, dict[str, str]]:
    """Compile every unit to an object, link one shared library, and read each object's symbols."""
    obj_dir = work / "obj" / p.name
    obj_dir.mkdir(parents=True)
    objects, nm_by_unit = [], {}
    compile_flags, link_flags = _shared_flags()
    for unit in p.units:
        obj = obj_dir / (Path(unit).stem + ".o")
        runner.run([CC, *CFLAGS, *compile_flags, *p.cflags, "-c", str(root / unit), "-o", str(obj)])
        objects.append(obj)
        nm_by_unit[unit] = runner.run(["nm", str(obj)], capture=True)
    lib = work / "bin" / f"lib{p.name}.{'dylib' if sys.platform == 'darwin' else 'so'}"
    lib.parent.mkdir(parents=True, exist_ok=True)
    runner.run([CC, *CFLAGS, *link_flags, "-o", str(lib), *map(str, objects)])
    return lib, nm_by_unit


def ghidra_version(ghidra: Path) -> str:
    props = (ghidra / "Ghidra" / "application.properties").read_text(encoding="utf-8")
    m = re.search(r"^application\.version=(.+)$", props, re.MULTILINE)
    return m.group(1).strip() if m else "unknown"


def decompile(runner: Runner, ghidra: Path, libs: list[Path], work: Path) -> Path:
    """Analyze every library in one throwaway Ghidra project and export its functions."""
    out = work / "functions.jsonl"
    out.unlink(missing_ok=True)
    project = work / "ghidra"
    project.mkdir()
    runner.run(
        [
            str(ghidra / "support" / "analyzeHeadless"),
            str(project),
            "corpus",
            "-import",
            *map(str, libs),
            "-overwrite",
            "-deleteProject",
            "-scriptPath",
            str(PROJECT_DIR / "corpus"),
            "-postScript",
            GHIDRA_SCRIPT,
            str(out),
        ]
    )
    if not out.is_file():
        raise CorpusError("Ghidra wrote no functions; see the analyzeHeadless output")
    return out


def function_source(runner: Runner, p: Project, root: Path, unit: str, name: str) -> str | None:
    """The definition of C function ``name`` cut from ``unit``, via clang's AST."""
    path = root / unit
    ast = runner.run(
        [
            CC,
            "-fsyntax-only",
            *p.cflags,
            "-Xclang",
            "-ast-dump=json",
            "-Xclang",
            f"-ast-dump-filter={name}",
            str(path),
        ],
        capture=True,
    )
    span = definition_span(parse_ast_stream(ast), name)
    if span is None:
        return None
    return cut_source(path.read_bytes(), span, name, unit)


def cut_source(data: bytes, span: tuple[int, int], name: str, unit: str) -> str | None:
    """The definition's text, or None (with a warning) when it is not UTF-8.

    A query is the exact source text, so undecodable bytes are not replaced: the function is
    skipped and the next candidate is tried.
    """
    try:
        return data[span[0] : span[1]].decode("utf-8")
    except UnicodeDecodeError as exc:
        print(
            f"warning: {unit}: definition of {name} is not UTF-8 ({exc.reason}); skipped",
            file=sys.stderr,
            flush=True,
        )
        return None


class TokenCounter:
    """Counts the tokens the reference embeds: model input plus end-of-text, untruncated."""

    def __init__(self, checkpoint: Path) -> None:
        from tokenizers import Tokenizer

        self._tok = Tokenizer.from_file(str(checkpoint / "tokenizer.json"))
        self._tok.no_truncation()
        self._tok.no_padding()

    def __call__(self, text: str) -> int:
        return len(self._tok.encode(model_input(text)).ids)


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def make_corpus(
    *,
    checkpoint: Path,
    ghidra: Path,
    out: Path,
    cache: Path,
    sources: Path,
    seed: int = SEED,
) -> dict[str, Any]:
    projects = load_sources(sources)
    corpus_dir = out / "corpus"
    work = corpus_dir / "work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    runner = Runner()
    count = TokenCounter(checkpoint)

    roots, libs, units_by_project = {}, [], {}
    for p in projects:
        archive_name = p.url.rsplit("/", 1)[-1]
        archive = fetch(runner, p.url, cache / "corpus" / archive_name, p.sha256)
        src = extract(archive, work / "src" / p.name, p.sha256)
        roots[p.name] = src / p.root
        if not (src / p.license_file).is_file():
            raise CorpusError(f"{p.name}: license file {p.license_file} is not in the archive")
        lib, nm_by_unit = compile_project(runner, p, roots[p.name], work)
        libs.append(lib)
        units_by_project[lib.name] = (p, symbol_units(nm_by_unit))

    raw = decompile(runner, ghidra, libs, work)
    candidates, over_context = [], 0
    for line in raw.read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        p, _ = units_by_project[r["program"]]
        tokens = count(r["c"])
        over_context += tokens > MAX_INPUT_TOKENS
        candidates.append(
            Candidate(
                id=f"{r['program']}:{r['entry']}",
                project=p.name,
                name=r["name"],
                tokens=tokens,
                text=r["c"],
            )
        )
    chosen = select_functions(
        candidates,
        short_count=SHORT_COUNT,
        min_tokens=MIN_TOKENS,
        long_bins=LONG_BINS,
        max_tokens=MAX_INPUT_TOKENS,
        seed=seed,
    )

    by_lib = {p.name: lib for lib, (p, _) in units_by_project.items()}

    def source(c: Candidate) -> tuple[str, int] | None:
        p, units = units_by_project[by_lib[c.project]]
        unit = units.get(c.name)
        if unit is None or not c.name.startswith("_"):
            return None
        text = function_source(runner, p, roots[p.name], unit, c.name[1:])
        return None if text is None else (text, count(text))

    queries = choose_queries(
        chosen,
        source,
        n_short=QUERIES_SHORT,
        n_long=QUERIES_LONG,
        max_tokens=MAX_INPUT_TOKENS,
        seed=seed,
    )

    corpus_path, queries_path = corpus_dir / "corpus.jsonl", corpus_dir / "queries.jsonl"
    _write_jsonl(corpus_path, (asdict(c) for c in chosen))
    _write_jsonl(queries_path, (asdict(q) for q in queries))
    cc_version = runner.run([CC, "--version"], capture=True).splitlines()[0]
    info = {
        "projects": [
            {k: v for k, v in asdict(p).items() if k not in ("units", "cflags", "root")}
            for p in projects
        ],
        "compiler": {"cc": cc_version, "cflags": [*CFLAGS], "platform": sys.platform},
        "ghidra": ghidra_version(ghidra),
        "selection": {
            "seed": seed,
            "min_tokens": MIN_TOKENS,
            "short_count": SHORT_COUNT,
            "long_bins": [list(b) for b in LONG_BINS],
            "max_tokens": MAX_INPUT_TOKENS,
            "queries_short": QUERIES_SHORT,
            "queries_long": QUERIES_LONG,
        },
        "counts": {
            "decompiled": len(candidates),
            "decompiled_over_context": over_context,
            "functions": len(chosen),
            "functions_over_2048_tokens": sum(c.tokens > LONG_TOKENS for c in chosen),
            "queries": len(queries),
            "max_tokens": max(c.tokens for c in chosen),
        },
        "files": {
            "corpus.jsonl": sha256_file(corpus_path),
            "queries.jsonl": sha256_file(queries_path),
        },
    }
    (corpus_dir / "corpus-info.json").write_text(json.dumps(info, indent=2) + "\n", "utf-8")
    shutil.rmtree(work)
    return info


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="ma-corpus", description="Make the parity corpus.")
    p.add_argument("--checkpoint", type=Path, required=True, help="for its tokenizer.json")
    p.add_argument(
        "--ghidra",
        type=Path,
        default=os.environ.get("GHIDRA_INSTALL_DIR"),
        help="Ghidra install folder (default: $GHIDRA_INSTALL_DIR)",
    )
    p.add_argument("--out", type=Path, default=PROJECT_DIR / "out")
    p.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    p.add_argument("--sources", type=Path, default=SOURCES)
    p.add_argument("--seed", type=int, default=SEED)
    ns = p.parse_args(argv)
    ns.cache = cache_arg(p, ns.cache)
    return ns


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        if ns.ghidra is None:
            raise CorpusError("pass --ghidra or set GHIDRA_INSTALL_DIR")
        out = ns.out.expanduser().resolve()
        check_out_dir(out)
        with run_folders_removed():
            info = make_corpus(
                checkpoint=ns.checkpoint.expanduser().resolve(),
                ghidra=Path(ns.ghidra).expanduser().resolve(),
                out=out,
                cache=ns.cache,
                sources=ns.sources,
                seed=ns.seed,
            )
    except (ArtifactError, subprocess.CalledProcessError) as exc:
        print(f"corpus: error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info["counts"], indent=2))
    return 0


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
