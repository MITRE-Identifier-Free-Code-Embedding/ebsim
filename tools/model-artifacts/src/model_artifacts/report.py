"""Render ``report.html``: one self-contained page with every result behind the manifest.

Reads ``manifest.json`` (validated), ``build-manifest.json``, ``parity.json``,
``fingerprint.json`` and ``benchmark.json`` and writes a static page (inline CSS, no scripts,
no external assets): build facts, the parity table, the fingerprint on CPU and on the
benchmark's hybrid CUDA backend, the benchmark MRR table in both directions with the default
decision, the 2048-token sanity check, the backend deviation, the 32767-token input cap and the
manifest's files. Every value from the inputs is HTML-escaped.
"""

from __future__ import annotations

import argparse
import html
import math
import re
import sys
import traceback
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from model_artifacts.build import PROJECT_DIR
from model_artifacts.common import ArtifactError, check_out_dir, exit_on_terminate, read_json
from model_artifacts.default_rule import EPS, TOLERANCE
from model_artifacts.finalize import (
    check_fingerprint,
    check_parity,
    chosen_default,
    model_files,
)
from model_artifacts.fingerprint_ref import THRESHOLD
from model_artifacts.manifest import Manifest, ManifestError, load_manifest

REPORT_NAME = "report.html"
NOT_RECORDED = "not recorded"  # the one wording for any value an input does not hold
EARLIER_THRESHOLD = 0.999  # the approved design's fingerprint threshold, before the lead's change
ENGINE_LABELS = {
    "reference": "Reference (sentence-transformers fp32, 32768 tokens)",
    "F16": "F16 GGUF (llama-server)",
    "Q8_0": "Q8_0 GGUF (llama-server)",
    "reference-2048": "Reference at the paper's 2048 tokens (sanity check)",
}
DIRECTIONS = (("decomp_to_src", "Decomp-to-Src"), ("src_to_decomp", "Src-to-Decomp"))


class ReportError(ArtifactError):
    """An input the report needs is missing or unreadable."""


# ---- formatting ----


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def num(value: Any, places: int, sign: bool = False) -> str:
    if not isinstance(value, int | float) or isinstance(value, bool):
        return NOT_RECORDED
    return f"{value:+.{places}f}" if sign else f"{value:.{places}f}"


def obj(value: Any) -> dict[str, Any]:
    """``value`` when it is a JSON object, else an empty one (a null from a hand-made input)."""
    return value if isinstance(value, dict) else {}


def seq(value: Any) -> list[Any]:
    """``value`` when it is a JSON array, else an empty one."""
    return value if isinstance(value, list) else []


def got(data: dict[str, Any], key: str) -> str:
    """``data[key]`` escaped, or the not-recorded wording when it is missing or null."""
    value = obj(data).get(key)
    return NOT_RECORDED if value is None else esc(value)


def code_got(data: dict[str, Any], key: str) -> str:
    """Like ``got``, as code when the value is present."""
    value = obj(data).get(key)
    return NOT_RECORDED if value is None else code(value)


def is_finite(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def cosine_text(value: Any, lowest: bool = False) -> str:
    """A cosine to 7 places; a null or non-finite one is shown as such (it counts as lowest)."""
    if is_finite(value):
        return num(value, 7)
    return "non-finite (lowest)" if lowest else "non-finite"


def lowest_probe(fps: dict[str, dict[str, Any]]) -> str | None:
    """The file with the lowest probe minimum; a null or non-finite minimum is the lowest."""
    fps = obj(fps)

    def value(q: str) -> float:
        v = obj(fps[q]).get("min_cosine")
        return v if is_finite(v) else -math.inf

    return min(fps, key=value, default=None)


def size(n: Any) -> str:
    if not isinstance(n, int) or isinstance(n, bool):
        return NOT_RECORDED
    return f"{n:,} B ({n / 2**20:,.1f} MiB)"


def table(head: Sequence[str], rows: Iterable[Sequence[Any]], cls: str = "") -> str:
    """A table whose cells are already HTML (callers escape input values)."""
    th = "".join(f"<th>{h}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    attr = f' class="{cls}"' if cls else ""
    return f"<table{attr}><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def verdict(ok: Any) -> str:
    if ok is None:
        return NOT_RECORDED
    return '<span class="ok">pass</span>' if ok else '<span class="bad">fail</span>'


def code(value: Any) -> str:
    return f"<code>{esc(value)}</code>"


def model_label(name: Any) -> str:
    """A readable name for another model given as a Hugging Face cache path or a name."""
    if not isinstance(name, str):
        return NOT_RECORDED
    m = re.search(r"models--([^/]+)--([^/]+)", name)
    return f"{m.group(1)}/{m.group(2)}" if m else Path(name).name or name


# ---- sections ----


def build_section(manifest: dict[str, Any], build: dict[str, Any]) -> str:
    build = obj(build)
    lc = obj(build.get("llama_cpp"))
    ckpt = obj(build.get("checkpoint"))
    model = manifest["model"]
    facts = [
        ("Checkpoint", esc(ckpt.get("name") or model["id"])),
        ("Checkpoint model.safetensors SHA-256", code_got(ckpt, "model_safetensors_sha256")),
        (
            "llama.cpp release",
            f"{code(manifest['llama_cpp_tag'])} (commit {code_got(lc, 'commit')})",
        ),
        ("gguf package", code(manifest["gguf_version"])),
        (
            "Embedding settings",
            f"{esc(model['pooling'])}-token pooling,"
            f" {'L2-normalized' if model['normalize'] is True else 'not normalized'},"
            f" context {esc(model['context_length'])}, dimension {esc(model['dimension'])}",
        ),
    ]
    env = obj(build.get("converter_env"))
    if env:
        text = ", ".join(f"{k} {NOT_RECORDED if v is None else v}" for k, v in env.items())
        facts.append(("Converter environment", esc(text)))
    files = [obj(f) for f in seq(build.get("files"))]
    rows = [
        (code_got(f, "name"), got(f, "quant"), size(f.get("size")), code_got(f, "sha256"))
        for f in files
        if f.get("kind") == "model"
    ]
    return (
        "<h2>Build</h2>"
        + "<dl>"
        + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts)
        + "</dl>"
        + table(("File", "Quant", "Size", "SHA-256"), rows)
    )


def _threshold_text(t: Any) -> str:
    t = obj(t)
    if t.get("min_cosine") is None:
        return NOT_RECORDED
    text = f"min cosine at least {t['min_cosine']}"
    if t.get("min_top1_kept") is not None:
        text += f", top-1 kept on at least {t['min_top1_kept']} queries"
    return esc(text)


def parity_section(parity: dict[str, Any]) -> str:
    parity = obj(parity)
    corpus = obj(parity.get("corpus"))
    rows = []
    for f in map(obj, seq(parity.get("files"))):
        c = obj(f.get("cosine"))
        long = obj(c.get("long"))
        rows.append(
            (
                got(f, "quant"),
                num(c.get("mean"), 7),
                f"{num(c.get('min'), 7)} ({got(c, 'min_id')})",
                f"{num(long.get('mean'), 7)} / {num(long.get('min'), 7)}",
                f"{got(f, 'top1_kept')} of {got(f, 'queries')}",
                num(f.get("top10_agreement"), 3),
                _threshold_text(f.get("thresholds")),
                verdict(f.get("passed")),
            )
        )
    projects = [str(x) for x in seq(corpus.get("projects")) if x is not None]
    intro = (
        f"<p>Each GGUF file served by the pinned <code>llama-server</code> against the fp32"
        f" sentence-transformers reference on {got(corpus, 'functions')} decompiled"
        f" functions and {got(corpus, 'queries')} source queries from"
        f" {esc(', '.join(projects) or NOT_RECORDED)}"
        f" ({got(corpus, 'inputs_over_2048_tokens')} inputs over 2048 tokens, longest"
        f" {got(corpus, 'max_tokens')} tokens). Inputs are trimmed, as every client must"
        f" send them.</p>"
    )
    return (
        "<h2>Parity</h2>"
        + intro
        + table(
            (
                "File",
                "Mean cosine",
                "Min cosine (input)",
                "Inputs over 2048 tokens: mean / min",
                "Top-1 kept",
                "Top-10 agreement",
                "Threshold",
                "Result",
            ),
            rows,
        )
        + f"<p>Overall: {verdict(parity.get('passed'))}.</p>"
    )


def fingerprint_section(fp: dict[str, Any], benchmark: dict[str, Any]) -> str:
    fp, benchmark = obj(fp), obj(benchmark)
    section = obj(fp.get("fingerprint"))
    threshold = section.get("threshold")
    shown_threshold = NOT_RECORDED if threshold is None else esc(threshold)
    probes = len(seq(section.get("probes")))
    cuda_fp = obj(benchmark.get("fingerprint_cuda"))
    splits_by_quant = obj(benchmark.get("backend_split"))
    lowest_quant = lowest_probe(cuda_fp)
    backends = sorted(
        {b for split in splits_by_quant.values() if isinstance(b := obj(split).get("backend"), str)}
    )
    backend = "; ".join(backends) or "benchmark backend"
    reason = (
        f" because the correct {esc(lowest_quant)} file reached only"
        f" {cosine_text(obj(cuda_fp[lowest_quant]).get('min_cosine'))} on the benchmark backend"
        if lowest_quant
        else ""
    )
    intro = (
        f"<p>A server is this model when every one of the {probes} probes reaches cosine"
        f" {shown_threshold} or more against the stored float32 reference vectors. The approved"
        f" design set {EARLIER_THRESHOLD}; the lead lowered it to {THRESHOLD}{reason}. The"
        " fingerprint identifies the vector space, not the file: the SHA-256 in the manifest is"
        " the file check.</p>"
    )
    asset = obj(obj(fp.get("llama_server")).get("asset"))
    cpu_heading = (
        f"{got(asset, 'os')}/{got(asset, 'arch')} llama-server, {got(asset, 'variant')} build"
        if asset
        else "Fingerprint run"
    )

    def mismatches(f: dict[str, Any]) -> str:
        value = f.get("token_count_mismatches")
        return esc(len(value)) if isinstance(value, list) else NOT_RECORDED

    cpu = table(
        (
            "File",
            "Min probe cosine",
            "Probe",
            "Token count mismatches",
            f"Match at {shown_threshold}",
        ),
        [
            (
                got(f, "quant"),
                cosine_text(f.get("min_cosine"), lowest=True),
                got(f, "min_probe"),
                mismatches(f),
                verdict(f.get("passed")),
            )
            for f in map(obj, seq(fp.get("files")))
        ],
    )
    cuda_rows = []
    for quant, f in cuda_fp.items():
        f, split = obj(f), obj(splits_by_quant.get(quant))
        low = f.get("min_cosine")
        match = (
            verdict(is_finite(low) and low >= threshold) if is_finite(threshold) else NOT_RECORDED
        )
        cuda_rows.append(
            (
                esc(quant),
                cosine_text(low, lowest=True),
                got(f, "min_probe"),
                f"{got(split, 'gpu_layers')} of {got(split, 'total_layers')}",
                match,
            )
        )
    cuda = (
        table(
            (
                "File",
                "Min probe cosine",
                "Probe",
                "Layers on the GPU",
                f"Match at {shown_threshold}",
            ),
            cuda_rows,
        )
        if cuda_rows
        else f"<p>CUDA fingerprint: {NOT_RECORDED}.</p>"
    )
    other_rows = []
    for o in map(obj, seq(fp.get("other_models"))):
        detail = o.get("rejected") or f"min probe cosine {cosine_text(o.get('min_cosine'))}"
        if o.get("matched") is None:
            result = NOT_RECORDED
        elif o["matched"]:
            result = '<span class="bad">matched</span>'
        else:
            result = '<span class="ok">rejected</span>'
        other_rows.append(
            (code(model_label(o.get("model"))), got(o, "dimension"), esc(detail), result)
        )
    others = (
        "<h3>Other models (must not match)</h3>"
        + table(("Model", "Dimension", "Result", "Verdict"), other_rows)
        if other_rows
        else ""
    )
    return (
        "<h2>Fingerprint</h2>"
        + intro
        + f"<h3>{cpu_heading}</h3>"
        + cpu
        + f"<h3>Benchmark VM: {esc(backend)}</h3>"
        + cuda
        + others
    )


def benchmark_section(benchmark: dict[str, Any], manifest: dict[str, Any]) -> str:
    benchmark = obj(benchmark)
    scores = obj(benchmark.get("scores"))
    rows = []
    for engine, label in ENGINE_LABELS.items():
        if engine not in scores:
            continue
        cells = [esc(label)]
        for d, _ in DIRECTIONS:
            s = obj(obj(scores[engine]).get(d))
            cells += [num(s.get(k), 4) for k in ("mrr", "recall_at_1", "recall_at_10")]
        rows.append(cells)
    head = ["Engine"] + [f"{name} {m}" for _, name in DIRECTIONS for m in ("MRR", "R@1", "R@10")]
    d = obj(benchmark.get("decision"))
    s2d = obj(benchmark.get("src_to_decomp_comparison"))
    decision = (
        "<dl>"
        f"<dt>Rule</dt><dd>{got(benchmark, 'rule')}</dd>"
        f"<dt>Decomp-to-Src MRR</dt><dd>F16 {num(d.get('mrr_f16'), 5)},"
        f" Q8_0 {num(d.get('mrr_q8'), 5)},"
        f" F16 minus Q8_0 {num(d.get('delta'), 5, sign=True)}</dd>"
        f"<dt>Paired bootstrap 95% CI of F16 minus Q8_0</dt>"
        f"<dd>[{num(d.get('ci_low'), 5, sign=True)}, {num(d.get('ci_high'), 5, sign=True)}]</dd>"
        f"<dt>Decision</dt><dd><strong>{code(manifest['default_model_file'])}</strong>"
        f" ({got(d, 'reason')})</dd>"
    )
    if s2d:
        decision += (
            "<dt>Src-to-Decomp (information only)</dt>"
            f"<dd>F16 minus Q8_0 {num(s2d.get('delta'), 5, sign=True)}, CI"
            f" [{num(s2d.get('ci_low'), 5, sign=True)}, {num(s2d.get('ci_high'), 5, sign=True)}]:"
            f" {got(s2d, 'reason')}</dd>"
        )
    decision += "</dl>"
    return (
        "<h2>Benchmark</h2>"
        f"<p>The paper's retrieval evaluation on the full IFCE test split"
        f" ({got(benchmark, 'test_rows')} queries per direction, the same query ids"
        " for every engine), inputs trimmed, 32768-token context.</p>"
        + table(head, rows, cls="num")
        + decision
    )


def sanity_section(benchmark: dict[str, Any]) -> str:
    s = obj(obj(benchmark).get("sanity_2048"))
    return (
        "<h2>Sanity check at 2048 tokens</h2>"
        f"<p>The reference at the paper's 2048-token setting scores Decomp-to-Src MRR"
        f" {num(s.get('mrr'), 4)}; the paper published {num(s.get('published_mrr'), 4)}"
        f" (difference {num(s.get('difference'), 4, sign=True)}). The gap is unexplained. Likely"
        " causes, none confirmed: the trimmed inputs, fp32 inference instead of the checkpoint's"
        " bf16, and newer library versions. It cannot change the default: F16 and Q8_0 share the"
        " metric and the inputs.</p>"
    )


def backend_section(benchmark: dict[str, Any]) -> str:
    benchmark = obj(benchmark)
    rows = []
    for quant, split in obj(benchmark.get("backend_split")).items():
        split = obj(split)
        rows.append(
            (
                esc(quant),
                f"{got(split, 'gpu_layers')} of {got(split, 'total_layers')}",
                got(split, "cpu_layers"),
            )
        )
    d = obj(benchmark.get("decision"))
    splits = [obj(x) for x in obj(benchmark.get("backend_split")).values() if obj(x)]
    free = [x["gpu_free_mib_at_start"] for x in splits if is_finite(x.get("gpu_free_mib_at_start"))]
    need = [x["fit_projected_mib"] for x in splits if is_finite(x.get("fit_projected_mib"))]
    memory = (
        f", with {esc(min(free))} to {esc(max(free))} MiB free at start, less than the"
        f" {esc(min(need))} to {esc(max(need))} MiB llama.cpp projected for full offload"
        if free and need
        else ""
    )
    flags = sorted(
        {" ".join(str(f) for f in seq(x.get("extra_flags")) if f is not None) for x in splits}
        - {""}
    )
    extra = f" plus <code>{esc(' / '.join(flags))}</code>" if flags else ""
    flag_text = "The flags were identical" if len(flags) <= 1 else "The extra flags differed"
    layers = [x.get("gpu_layers") for x in splits]
    same = all(_same(layers[0], v) for v in layers[1:]) if layers else False
    split_text = "the layer split was the same" if same else "the layer split was not"
    run = obj(benchmark.get("run"))
    gpus = {
        q: obj(obj(run.get(q)).get("gpu")).get("index") for q in obj(benchmark.get("backend_split"))
    }
    if None in gpus.values() or not gpus:
        gpu_text = ""
    elif len(set(gpus.values())) > 1:
        gpu_text = (
            " They ran on different GPUs ("
            + ", ".join(f"{esc(q)} on GPU {esc(i)}" for q, i in gpus.items())
            + ")."
        )
    else:
        gpu_text = " They ran on the same GPU."
    delta = d.get("delta")  # F16 minus Q8_0: positive means F16 ranked better
    if not is_finite(delta):
        margin = f": {NOT_RECORDED}"
    elif delta <= 0:
        margin = " is not a drop: Q8_0 ranked better or the same"
    elif delta <= TOLERANCE + EPS:  # the rule's own slack (default_rule.EPS)
        margin = f" is within the {TOLERANCE} tolerance ({TOLERANCE / delta:.0f} times smaller)"
    else:
        margin = f" exceeds the {TOLERANCE} tolerance"
    return (
        "<h2>Benchmark backend</h2>"
        f"<p>Deviation from the plan: the benchmark VM's GPUs were shared{memory}."
        " With the lead's approval both files ran on the pinned CUDA build with the"
        f" production flags{extra}, and {fit_text(benchmark)}. {flag_text}; {split_text}."
        f"{gpu_text}</p>"
        + table(("File", "Layers on the GPU", "Layers on the CPU"), rows)
        + f"<p>The comparison is still paired on queries, and the F16 minus Q8_0 difference"
        f" ({num(d.get('delta'), 5, sign=True)}){margin}.</p>"
    )


def _number(value: Any) -> int | float | None:
    """An int for any integral number (28 and 28.0 alike), a float for other finite numbers,
    None otherwise. Never converts a huge int to float, so it cannot overflow."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return int(value) if value.is_integer() else value
    return None


def _same(a: Any, b: Any) -> bool:
    """Equal values: numbers by value (finite non-integral floats with math.isclose),
    anything else by its repr."""
    x, y = _number(a), _number(b)
    if x is None or y is None:
        return x is None and y is None and repr(a) == repr(b)
    if isinstance(x, int) and isinstance(y, int):
        return x == y
    return math.isclose(x, y)


def fit_text(benchmark: dict[str, Any]) -> str:
    """How llama.cpp's automatic fit placed each file's layers, from the recorded split."""
    splits = {q: obj(x) for q, x in obj(obj(benchmark).get("backend_split")).items() if obj(x)}
    known = {
        q: (_number(x.get("gpu_layers")), _number(x.get("total_layers"))) for q, x in splits.items()
    }
    known = {q: (g, t) for q, (g, t) in known.items() if isinstance(g, int) and isinstance(t, int)}
    if not known or len(known) != len(splits):
        return "the layer split was not recorded for every file"
    partial = {q: v for q, v in known.items() if v[0] < v[1]}
    if not partial:
        return "every layer of both files ran on the GPU"
    if len(partial) == len(known):
        each = ", ".join(f"{esc(q)} {g} of {t}" for q, (g, t) in known.items())
        return (
            f"llama.cpp's automatic fit kept only some layers on the GPU ({each}) and ran the rest"
            " on the CPU"
        )
    parts = [
        f"{esc(q)} kept {g} of {t} on the GPU and ran the rest on the CPU"
        if g < t
        else f"{esc(q)} ran every layer on the GPU"
        for q, (g, t) in known.items()
    ]
    return "; ".join(parts)


def cap_section(benchmark: dict[str, Any]) -> str:
    rows = []
    counts: dict[str, Any] = {}
    run = obj(obj(benchmark).get("run"))
    for quant in ("F16", "Q8_0"):
        server = obj(obj(run.get(quant)).get("server"))
        counts[quant] = server.get("token_count_mismatches") if server else None
        if server:
            ids = server.get("token_count_mismatch_ids")  # None: this run did not record them
            if not isinstance(ids, list):
                which = NOT_RECORDED
            elif not ids:
                which = "none"
            else:
                which = ", ".join(
                    f"{got(x, 'function_id')} ({got(x, 'input')})" for x in map(obj, seq(ids))
                )
            rows.append(
                (
                    esc(quant),
                    got(server, "prompt_limit"),
                    got(server, "sent_as_token_ids"),
                    got(server, "token_count_mismatches"),
                    which,
                )
            )
    if any(c is None for c in counts.values()):  # both files must be recorded to say more
        missing = ", ".join(q for q, c in counts.items() if c is None)
        mismatch_text = (
            "<p>Inputs the server tokenized differently from the reference:"
            f" {NOT_RECORDED} for {esc(missing)}.</p>"
        )
    elif all(c == 0 for c in counts.values()):
        mismatch_text = (
            "<p>The server's token count matched the reference tokenizer's on every input.</p>"
        )
    else:
        mismatch_text = (
            "<p>On some inputs the server's token count differed from the reference tokenizer's."
            " The table gives the count per file and, when the run recorded them, the test rows"
            " (function id and input side, no text).</p>"
        )
    return (
        "<h2>Input cap: 32767 tokens</h2>"
        "<p><code>llama-server</code> started with <code>-c 32768</code> refuses any prompt of"
        " 32768 tokens or more with HTTP 400 (<code>exceed_context_size_error</code>), and it"
        " ignores <code>truncate_prompt_tokens</code>. The reference truncates such inputs to"
        " 32768 tokens instead. The benchmark therefore sends an input over 32767 tokens as"
        " token ids truncated the reference's way (end-of-text token kept) to 32767: one token"
        " fewer than the reference for those inputs. Every EBSim client of"
        " <code>llama-server</code> must cap its inputs at 32767 tokens the same way, or long"
        " functions get an error instead of an embedding.</p>"
        + mismatch_text
        + table(
            (
                "File",
                "Prompt limit (tokens)",
                "Inputs sent as truncated token ids",
                "Token count differs from the reference (inputs)",
                "Rows",
            ),
            rows,
        )
    )


def _build_label(f: dict[str, Any], owners: dict[str, str]) -> str:
    """The quant of a model file, the platform of a server or part (and how they belong)."""
    if f["kind"] == "model":
        return esc(f["quant"])
    label = esc(f"{f['os']}/{f['arch']} {f['variant']}")
    if f["kind"] == "server-part":
        return f"{label}, part of {code(owners.get(f['name']))}"
    parts = len(f.get("parts") or [])
    return f"{label}, {parts} part{'' if parts == 1 else 's'}" if parts else label


def manifest_section(manifest: dict[str, Any]) -> str:
    owners = {
        p: f["name"]
        for f in manifest["files"]
        if f["kind"] == "server"
        for p in f.get("parts") or []
    }
    rows = [
        (
            code(f["name"]),
            esc(f["kind"]),
            _build_label(f, owners),
            size(f["size"]),
            code(f["sha256"]),
        )
        for f in manifest["files"]
    ]
    fp = manifest["fingerprint"]
    return (
        "<h2>Manifest</h2>"
        f"<p>Default model file: {code(manifest['default_model_file'])}. Fingerprint:"
        f" {len(fp['probes'])} probes, float32 vectors of dimension"
        f" {esc(manifest['model']['dimension'])}, threshold {esc(fp['threshold'])}. Files are"
        " listed by name; clients resolve them against a base URL or a local folder. A client"
        " unpacks a server archive and its parts into one folder.</p>"
        + table(("File", "Kind", "Quant or build", "Size", "SHA-256"), rows)
    )


CSS = """
:root { --bg: #ffffff; --fg: #1d2329; --muted: #5b6670; --line: #d8dee4; --head: #f3f5f7;
  --ok: #1a7f37; --bad: #b42318; --accent: #0b5cad; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #14181c; --fg: #e3e7eb; --muted: #9aa5b0; --line: #2e363e; --head: #1c2228;
    --ok: #4ac26b; --bad: #f47067; --accent: #6cb6ff; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 16px 64px; }
h1 { font-size: 1.7rem; margin: 0 0 4px; }
h2 { font-size: 1.25rem; margin: 40px 0 8px; padding-bottom: 4px;
  border-bottom: 1px solid var(--line); }
h3 { font-size: 1rem; margin: 20px 0 6px; color: var(--muted); }
p { max-width: 80ch; }
.lede { color: var(--muted); margin-top: 0; }
.summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 12px; margin: 20px 0; }
.summary div { border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; }
.summary b { display: block; font-size: 1.15rem; }
.summary span { color: var(--muted); font-size: 0.85rem; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 12px; font-size: 0.9rem;
  display: block; overflow-x: auto; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--line);
  vertical-align: top; }
th { background: var(--head); font-weight: 600; }
table.num td:not(:first-child) { font-variant-numeric: tabular-nums; }
code { font: 0.85em ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  word-break: break-all; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; }
dt { color: var(--muted); }
dd { margin: 0; }
.ok { color: var(--ok); font-weight: 600; }
.bad { color: var(--bad); font-weight: 600; }
"""


def render(
    manifest: dict[str, Any],
    build: dict[str, Any],
    parity: dict[str, Any],
    fingerprint: dict[str, Any],
    benchmark: dict[str, Any],
) -> str:
    """The whole page as one string."""
    d = obj(obj(benchmark).get("decision"))
    cuda_fp = obj(obj(benchmark).get("fingerprint_cuda"))
    lowest_quant = lowest_probe(cuda_fp)
    cuda_min = obj(cuda_fp[lowest_quant]).get("min_cosine") if lowest_quant else None
    summary = [
        (code(manifest["default_model_file"]), "default model file"),
        (
            f"{num(d.get('mrr_f16'), 4)} / {num(d.get('mrr_q8'), 4)}",
            "Decomp-to-Src MRR, F16 / Q8_0",
        ),
        (verdict(obj(parity).get("passed")), "parity, both files"),
        (
            got(obj(fingerprint).get("fingerprint"), "threshold"),
            "fingerprint threshold (lowest same-model probe"
            f" {cosine_text(cuda_min, lowest=True) if lowest_quant else NOT_RECORDED})",
        ),
    ]
    tiles = "".join(f"<div><b>{v}</b><span>{k}</span></div>" for v, k in summary)
    body = (
        f"<h1>Model artifacts: {esc(manifest['model']['id'])}</h1>"
        f'<p class="lede">GGUF files built with llama.cpp {esc(manifest["llama_cpp_tag"])},'
        " checked against the reference model, benchmarked to pick the default download, and"
        " described by <code>manifest.json</code>.</p>"
        f'<div class="summary">{tiles}</div>'
        + build_section(manifest, build)
        + parity_section(parity)
        + fingerprint_section(fingerprint, benchmark)
        + benchmark_section(benchmark, manifest)
        + sanity_section(benchmark)
        + backend_section(benchmark)
        + cap_section(benchmark)
        + manifest_section(manifest)
    )
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>Model artifacts report</title>"
        f"<style>{CSS}</style></head><body><main>{body}</main></body></html>\n"
    )


# ---- command ----


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="ma-report", description="Render report.html.")
    p.add_argument(
        "--build-out",
        type=Path,
        default=PROJECT_DIR / "out",
        help="folder with manifest.json and the run outputs (default: %(default)s)",
    )
    p.add_argument("--out", type=Path, default=None, help="where report.html goes")
    for name in ("manifest", "parity", "fingerprint", "benchmark"):
        p.add_argument(f"--{name}", type=Path, default=None, help=f"default: BUILD_OUT/{name}.json")
    ns = p.parse_args(argv)
    ns.out = ns.out or ns.build_out
    for name in ("manifest", "parity", "fingerprint", "benchmark"):
        if getattr(ns, name) is None:
            setattr(ns, name, ns.build_out / f"{name}.json")
    return ns


def check_inputs(
    manifest: Manifest,
    build: dict[str, Any],
    parity: dict[str, Any],
    fingerprint: dict[str, Any],
    benchmark: dict[str, Any],
) -> None:
    """Every input must describe the manifest's files, so the page never mixes runs."""
    models = [f for f in manifest.files if f.kind == "model"]
    built = {(f.name, f.size, f.sha256) for f in model_files(build)}
    if built != {(f.name, f.size, f.sha256) for f in models}:
        raise ReportError("build-manifest.json describes other model files than manifest.json")
    check_parity(parity, models)
    if check_fingerprint(fingerprint, models) != manifest.fingerprint:
        raise ReportError("fingerprint.json holds another fingerprint than manifest.json")
    default = chosen_default(benchmark, models)
    if default != manifest.default_model_file:
        raise ReportError(
            f"benchmark.json chose {default}, manifest.json's default is"
            f" {manifest.default_model_file}"
        )


def run(ns: argparse.Namespace) -> Path:
    out = ns.out.expanduser().resolve()
    check_out_dir(out)
    manifest_path = ns.manifest.expanduser()
    if not manifest_path.is_file():
        raise ReportError(f"no {manifest_path}; run ma-finalize first")
    manifest = load_manifest(manifest_path)  # the report describes only a valid manifest
    inputs = {
        "manifest": read_json(manifest_path),
        "build": read_json(ns.build_out.expanduser() / "build-manifest.json"),
        "parity": read_json(ns.parity.expanduser()),
        "fingerprint": read_json(ns.fingerprint.expanduser()),
        "benchmark": read_json(ns.benchmark.expanduser()),
    }
    check_inputs(
        manifest, inputs["build"], inputs["parity"], inputs["fingerprint"], inputs["benchmark"]
    )
    page = render(**inputs)
    out.mkdir(parents=True, exist_ok=True)
    path = out / REPORT_NAME
    tmp = out / (REPORT_NAME + ".part")
    tmp.write_text(page, encoding="utf-8")
    tmp.replace(path)
    return path


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv)
    try:
        path = run(ns)
    except (ArtifactError, ManifestError, OSError) as exc:
        print(f"report: error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        traceback.print_exc()
        print(f"report: error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {path}")
    return 0


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
