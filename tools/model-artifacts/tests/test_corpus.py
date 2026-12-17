"""Tests for the parity corpus: sources, symbol mapping, source slicing and selection."""

from pathlib import Path

import pytest

from model_artifacts.build import PROJECT_DIR
from model_artifacts.corpus import (
    LONG_BINS,
    SHORT_COUNT,
    Candidate,
    CorpusError,
    TokenCounter,
    choose_queries,
    definition_span,
    load_sources,
    parse_ast_stream,
    select_functions,
    symbol_units,
)

SOURCES = PROJECT_DIR / "corpus" / "sources.toml"


# ---- sources ----


def test_committed_sources_name_their_licenses_and_pin_every_archive():
    projects = load_sources(SOURCES)

    assert len(projects) >= 3
    for p in projects:
        assert p.license and p.license_file
        assert len(p.sha256) == 64
        assert p.url.startswith("https://")
        assert p.units


def test_committed_selection_meets_the_corpus_requirements():
    assert SHORT_COUNT + sum(n for _, _, n in LONG_BINS) >= 300
    assert sum(n for _, _, n in LONG_BINS) >= 30
    assert all(lo >= 2048 for lo, _, _ in LONG_BINS)
    assert max(hi for _, hi, _ in LONG_BINS) <= 32768


def write_sources(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "sources.toml"
    p.write_text(body, encoding="utf-8")
    return p


GOOD_PROJECT = """
[[project]]
name = "z"
version = "1"
url = "https://example.org/z.tar.gz"
sha256 = "{sha}"
license = "Zlib"
license_file = "z/LICENSE"
root = "z"
units = ["a.c"]
cflags = []
"""


def test_load_sources_rejects_a_bad_checksum(tmp_path):
    p = write_sources(tmp_path, GOOD_PROJECT.format(sha="ABC"))

    with pytest.raises(CorpusError, match="sha256"):
        load_sources(p)


def test_load_sources_rejects_a_missing_license(tmp_path):
    body = GOOD_PROJECT.format(sha="a" * 64).replace('license = "Zlib"\n', "")
    p = write_sources(tmp_path, body)

    with pytest.raises(CorpusError, match="license"):
        load_sources(p)


def test_load_sources_rejects_duplicate_project_names(tmp_path):
    one = GOOD_PROJECT.format(sha="a" * 64)
    p = write_sources(tmp_path, one + one)

    with pytest.raises(CorpusError, match="duplicate"):
        load_sources(p)


# ---- symbols ----


NM_A = """
0000000000000000 T _compress
0000000000000040 t _helper
                 U _malloc
0000000000000080 S _table
"""
NM_B = """
0000000000000000 T _uncompress
0000000000000020 t _helper
"""


def test_symbol_units_maps_defined_functions_and_drops_ambiguous_names():
    units = symbol_units({"a.c": NM_A, "b.c": NM_B})

    assert units == {"_compress": "a.c", "_uncompress": "b.c"}


# ---- source slicing ----


def loc(offset: int, tok: int = 1, included: bool = False) -> dict:
    d: dict = {"offset": offset, "tokLen": tok}
    if included:
        d["includedFrom"] = {"file": "x.c"}
    return d


def decl(name: str, begin: dict, end: dict, body: bool = True) -> dict:
    inner = [{"kind": "ParmVarDecl"}]
    if body:
        inner.append({"kind": "CompoundStmt"})
    return {
        "kind": "FunctionDecl",
        "name": name,
        "range": {"begin": begin, "end": end},
        "inner": inner,
    }


def test_parse_ast_stream_reads_concatenated_objects():
    text = '{"kind": "A"}\n{"kind": "B", "x": {"y": 1}}\n'

    assert [o["kind"] for o in parse_ast_stream(text)] == ["A", "B"]


def test_definition_span_takes_the_definition_not_the_prototype():
    objs = [
        decl("f", loc(0), loc(10, 1, included=True), body=False),
        decl("f", loc(100), loc(150, 1)),
    ]

    assert definition_span(objs, "f") == (100, 151)


def test_definition_span_uses_the_macro_expansion_location():
    begin = {"spellingLoc": loc(5, included=True), "expansionLoc": loc(40, 6)}
    objs = [decl("f", begin, loc(90, 1))]

    assert definition_span(objs, "f") == (40, 91)


def test_definition_span_skips_definitions_in_headers_and_other_names():
    objs = [
        decl("f", loc(0, included=True), loc(10, included=True)),
        decl("fx", loc(20), loc(30)),
    ]

    assert definition_span(objs, "f") is None


# ---- selection ----


def cand(i: int, tokens: int, text: str | None = None) -> Candidate:
    return Candidate(
        id=f"lib:{i:06d}",
        project="p",
        name=f"_f{i}",
        tokens=tokens,
        text=text if text is not None else f"int f{i}(void);",
    )


def pool() -> list[Candidate]:
    items = []
    i = 0
    for tokens, count in ((10, 50), (500, 300), (3000, 40), (6000, 40), (12000, 20), (20000, 10)):
        for _ in range(count):
            items.append(cand(i, tokens))
            i += 1
    return items


SMALL_BINS = ((2048, 4096, 15), (4096, 8192, 15), (8192, 16384, 10), (16384, 32768, 6))


def test_select_functions_fills_every_stratum():
    chosen = select_functions(
        pool(), short_count=270, min_tokens=16, long_bins=SMALL_BINS, max_tokens=32768, seed=0
    )

    assert len(chosen) == 316
    assert sum(c.tokens > 2048 for c in chosen) == 46
    assert all(c.tokens >= 16 for c in chosen)
    assert sum(4096 < c.tokens <= 8192 for c in chosen) == 15
    assert len({c.id for c in chosen}) == 316


def test_select_functions_is_deterministic_and_order_independent():
    a = select_functions(
        pool(), short_count=270, min_tokens=16, long_bins=SMALL_BINS, max_tokens=32768, seed=0
    )
    b = select_functions(
        list(reversed(pool())),
        short_count=270,
        min_tokens=16,
        long_bins=SMALL_BINS,
        max_tokens=32768,
        seed=0,
    )

    assert [c.id for c in a] == [c.id for c in b]


def test_select_functions_drops_duplicate_texts_and_inputs_over_the_context():
    items = [cand(i, 500, text="same") for i in range(5)] + [cand(9, 40000)]

    chosen = select_functions(
        items, short_count=1, min_tokens=16, long_bins=(), max_tokens=32768, seed=0
    )
    assert [c.id for c in chosen] == ["lib:000000"]

    with pytest.raises(CorpusError, match="needs 2"):
        select_functions(
            items, short_count=2, min_tokens=16, long_bins=(), max_tokens=32768, seed=0
        )


def test_select_functions_fails_when_a_long_bin_is_short():
    with pytest.raises(CorpusError, match="16384"):
        select_functions(
            pool(),
            short_count=10,
            min_tokens=16,
            long_bins=((16384, 32768, 11),),
            max_tokens=32768,
            seed=0,
        )


# ---- queries ----


def test_choose_queries_takes_short_and_long_targets_and_skips_missing_sources():
    chosen = [cand(i, 500) for i in range(60)] + [cand(100 + i, 5000) for i in range(15)]
    missing = {"_f3", "_f101"}

    def source(c: Candidate) -> tuple[str, int] | None:
        return None if c.name in missing else (f"src {c.name}", 7)

    queries = choose_queries(chosen, source, n_short=40, n_long=10, max_tokens=32768, seed=0)

    assert len(queries) == 50
    targets = {q.target for q in queries}
    assert len(targets) == 50
    long_targets = [q for q in queries if q.target_tokens > 2048]
    assert len(long_targets) == 10
    assert not any(q.name in missing for q in queries)
    assert queries[0].text.startswith("src ")
    assert queries[0].id == "q00"


def test_choose_queries_skips_sources_over_the_context():
    chosen = [cand(i, 500) for i in range(3)]

    def source(c: Candidate) -> tuple[str, int]:
        return ("x", 40000 if c.name == "_f0" else 9)

    queries = choose_queries(chosen, source, n_short=2, n_long=0, max_tokens=32768, seed=0)

    assert "_f0" not in {q.name for q in queries}


def test_choose_queries_fails_without_enough_sources():
    chosen = [cand(i, 500) for i in range(3)]

    with pytest.raises(CorpusError, match="queries"):
        choose_queries(chosen, lambda c: None, n_short=2, n_long=0, max_tokens=32768, seed=0)


def test_token_counter_counts_the_model_input(tmp_path):
    seen = []

    class FakeTokenizer:
        def encode(self, text):
            seen.append(text)
            return type("E", (), {"ids": text.split()})()

    count = TokenCounter.__new__(TokenCounter)
    count._tok = FakeTokenizer()

    assert count("\nint f ( void ) ;\n\n") == 6
    assert seen == ["int f ( void ) ;"]


def test_no_corpus_input_can_fill_the_server_context():
    from model_artifacts import corpus
    from model_artifacts.parity import SERVER_PROMPT_LIMIT

    assert max(high for _, high, _ in corpus.LONG_BINS) <= SERVER_PROMPT_LIMIT
    assert corpus.MAX_INPUT_TOKENS == SERVER_PROMPT_LIMIT


def test_cut_source_decodes_the_definition_span():
    from model_artifacts.corpus import cut_source

    data = b"/* x */\nint f(void) { return 1; }\n"

    assert cut_source(data, (8, 33), "f", "a.c") == "int f(void) { return 1; }"


def test_cut_source_skips_a_non_utf8_definition_with_a_warning(capsys):
    from model_artifacts.corpus import cut_source

    data = "int f(void) { /* caf\xe9 */ return 1; }".encode("latin-1")

    assert cut_source(data, (0, len(data)), "f", "a.c") is None
    err = capsys.readouterr().err
    assert "a.c" in err and "f" in err and "UTF-8" in err
