import json
from dataclasses import replace

import pytest
from artifact_fixtures import (
    QUANTS,
    SERVER_PARTS,
    SERVERS,
    benchmark_report,
    build_manifest,
    fingerprint_report,
    gguf_name,
    parity_report,
    write_checkpoint_archive,
    write_json,
    write_pins,
    write_run_outputs,
)

from model_artifacts import finalize
from model_artifacts.build import PROJECT_DIR, load_pins
from model_artifacts.finalize import FinalizeError
from model_artifacts.manifest import CheckpointArchive, load_manifest

PINS = PROJECT_DIR / "pins.toml"


def inputs(tmp_path, default="Q8_0"):
    ggufs = write_run_outputs(tmp_path, default)
    return {
        "build_manifest": build_manifest(ggufs),
        "pins": load_pins(PINS),
        "parity": parity_report(ggufs),
        "fingerprint": fingerprint_report(ggufs),
        "benchmark": benchmark_report(ggufs, default),
    }, ggufs


# ---- server entries ----


def test_server_entries_list_every_pinned_asset_by_name_size_and_sha256():
    pins = load_pins(PINS)

    entries = [e for e in finalize.server_entries(pins) if e.kind == "server"]

    assert len(entries) == len(pins.servers) == 8
    for entry, pin in zip(entries, pins.servers, strict=True):
        assert (entry.name, entry.size, entry.sha256) == (pin.asset, pin.size, pin.sha256)
        assert (entry.os, entry.arch, entry.variant) == (pin.os, pin.arch, pin.variant)
        assert entry.kind == "server"
        assert entry.quant is None
        assert entry.parts == [p.asset for p in pin.parts]
    assert {(e.os, e.arch) for e in entries} == {
        ("macos", "arm64"),
        ("macos", "x64"),
        ("linux", "x64"),
        ("linux", "arm64"),
        ("windows", "x64"),
        ("windows", "arm64"),
    }


def test_finalize_lists_parts_after_their_server(tmp_path):
    pins = load_pins(write_pins(tmp_path)["pins"])

    entries = finalize.server_entries(pins)

    [(server, parts)] = SERVER_PARTS.items()
    at = [e.name for e in entries].index(server)
    cuda = entries[at]
    following = entries[at + 1 : at + 1 + len(parts)]
    assert cuda.parts == list(parts)
    assert [e.name for e in following] == list(parts)
    pin = next(p for s in pins.servers for p in s.parts if p.asset == parts[0])
    for part in following:
        assert part.kind == "server-part"
        assert part.quant is None and part.parts == []
        assert (part.os, part.arch, part.variant) == (cuda.os, cuda.arch, cuda.variant)
        assert part.format == "tar.gz"
    assert (following[0].size, following[0].sha256) == (pin.size, pin.sha256)
    assert all(e.parts == [] for e in entries if e.kind == "server" and e is not cuda)


def test_finalize_keeps_the_pinned_part_order(tmp_path):
    [server] = SERVER_PARTS
    order = ("z-runtime.tar.gz", "a-runtime.tar.gz")  # not sorted: order is meaningful
    pins = load_pins(write_pins(tmp_path, parts={server: order})["pins"])

    entries = finalize.server_entries(pins)

    names = [e.name for e in entries]
    at = names.index(server)
    assert entries[at].parts == list(order)
    assert names[at + 1 : at + 3] == list(order)


@pytest.mark.parametrize(("name", "fmt"), [("a-x64.tar.gz", "tar.gz"), ("a-x64.zip", "zip")])
def test_archive_format_from_the_asset_name(name, fmt):
    assert finalize.archive_format(name) == fmt


def test_archive_format_refuses_an_unknown_archive():
    with pytest.raises(FinalizeError, match="7z"):
        finalize.archive_format("a.7z")


# ---- the manifest ----


def test_final_manifest_lists_both_models_every_server_and_the_chosen_default(tmp_path):
    args, ggufs = inputs(tmp_path)

    m = finalize.final_manifest(**args)

    models = [f for f in m.files if f.kind == "model"]
    assert [(f.name, f.quant, f.size, f.sha256, f.format) for f in models] == [
        (ggufs[q]["name"], q, ggufs[q]["size"], ggufs[q]["sha256"], "gguf") for q in QUANTS
    ]
    assert len([f for f in m.files if f.kind == "server"]) == 8
    assert len([f for f in m.files if f.kind == "server-part"]) == 2
    assert m.schema_version == 2
    assert m.default_model_file == gguf_name("Q8_0")
    assert m.llama_cpp_tag == "b12651"
    assert m.gguf_version == "0.19.0"
    assert m.fingerprint.threshold == 0.995
    assert m.fingerprint.probes == args["fingerprint"]["fingerprint"]["probes"]
    assert m.fingerprint.vectors == args["fingerprint"]["fingerprint"]["vectors"]
    assert m.model.dimension == 4


def test_final_manifest_takes_f16_when_the_benchmark_chose_it(tmp_path):
    args, _ = inputs(tmp_path, default="F16")

    assert finalize.final_manifest(**args).default_model_file == gguf_name("F16")


def test_refuses_a_benchmark_default_that_is_not_a_built_file(tmp_path):
    args, _ = inputs(tmp_path)
    args["benchmark"]["decision"]["default"] = "Q4_K"

    with pytest.raises(FinalizeError, match="Q4_K"):
        finalize.final_manifest(**args)


def test_refuses_a_benchmark_run_on_other_bytes(tmp_path):
    args, _ = inputs(tmp_path)
    args["benchmark"]["run"]["Q8_0"]["server"]["gguf"]["sha256"] = "9" * 64

    with pytest.raises(FinalizeError, match=r"benchmark.*Q8_0"):
        finalize.final_manifest(**args)


def test_refuses_parity_measured_on_other_bytes(tmp_path):
    args, _ = inputs(tmp_path)
    args["parity"]["files"][0]["sha256"] = "9" * 64

    with pytest.raises(FinalizeError, match=r"parity.*F16"):
        finalize.final_manifest(**args)


def test_refuses_a_failed_parity_check(tmp_path):
    args, _ = inputs(tmp_path)
    args["parity"]["passed"] = False

    with pytest.raises(FinalizeError, match="parity"):
        finalize.final_manifest(**args)


def test_refuses_a_failed_fingerprint(tmp_path):
    args, _ = inputs(tmp_path)
    args["fingerprint"]["passed"] = False

    with pytest.raises(FinalizeError, match="fingerprint"):
        finalize.final_manifest(**args)


def test_refuses_a_fingerprint_made_at_another_threshold(tmp_path):
    args, ggufs = inputs(tmp_path)
    args["fingerprint"] = fingerprint_report(ggufs, threshold=0.999)

    with pytest.raises(FinalizeError, match=r"0\.995"):
        finalize.final_manifest(**args)


def test_refuses_a_fingerprint_checked_on_other_bytes(tmp_path):
    args, _ = inputs(tmp_path)
    args["fingerprint"]["files"][1]["sha256"] = "9" * 64

    with pytest.raises(FinalizeError, match=r"fingerprint.*Q8_0"):
        finalize.final_manifest(**args)


def test_refuses_fingerprint_probes_other_than_the_committed_ones(tmp_path):
    args, _ = inputs(tmp_path)
    args["fingerprint"]["fingerprint"]["probes"][0] = "int changed(void) { return 0; }"

    with pytest.raises(FinalizeError, match="probes"):
        finalize.final_manifest(**args)


def test_refuses_a_build_from_another_llama_cpp_tag(tmp_path):
    args, _ = inputs(tmp_path)
    args["build_manifest"]["llama_cpp_tag"] = "b1"

    with pytest.raises(FinalizeError, match="b1"):
        finalize.final_manifest(**args)


# ---- bytes ----


def test_check_bytes_passes_on_the_built_files(tmp_path):
    args, _ = inputs(tmp_path)

    finalize.check_bytes(tmp_path, finalize.final_manifest(**args).files)


def test_check_bytes_refuses_changed_gguf_bytes(tmp_path):
    args, _ = inputs(tmp_path)
    m = finalize.final_manifest(**args)
    path = tmp_path / gguf_name("Q8_0")
    path.write_bytes(path.read_bytes()[::-1])  # same size, other bytes

    with pytest.raises(FinalizeError, match="SHA-256"):
        finalize.check_bytes(tmp_path, m.files)


# ---- command ----


@pytest.fixture
def legacy_pins(tmp_path):
    return write_pins(tmp_path)["pins"]


def test_main_writes_a_manifest_that_load_manifest_reads_back(tmp_path, capsys, legacy_pins):
    write_run_outputs(tmp_path)
    out = tmp_path / "final"

    code = finalize.main(
        ["--build-out", str(tmp_path), "--out", str(out), "--pins", str(legacy_pins)]
    )

    assert code == 0
    loaded = load_manifest(out / "manifest.json")
    assert loaded.default_model_file == gguf_name("Q8_0")
    assert len(loaded.files) == 2 + len(SERVERS) + sum(map(len, SERVER_PARTS.values()))
    assert loaded.schema_version == 2
    data = json.loads((out / "manifest.json").read_text("utf-8"))
    assert "partial" not in data
    assert "manifest.json" in capsys.readouterr().out


def test_main_reads_inputs_from_their_own_paths(tmp_path, legacy_pins):
    write_run_outputs(tmp_path)
    fp = tmp_path / "elsewhere" / "fingerprint.json"
    fp.parent.mkdir()
    (tmp_path / "fingerprint.json").rename(fp)

    code = finalize.main(
        ["--build-out", str(tmp_path), "--pins", str(legacy_pins), "--fingerprint", str(fp)]
    )

    assert code == 0
    assert (tmp_path / "manifest.json").is_file()


def test_main_writes_nothing_when_a_check_fails(tmp_path, capsys, legacy_pins):
    ggufs = write_run_outputs(tmp_path)
    write_json(tmp_path / "fingerprint.json", fingerprint_report(ggufs, threshold=0.999))

    code = finalize.main(["--build-out", str(tmp_path), "--pins", str(legacy_pins)])

    assert code == 2
    assert not (tmp_path / "manifest.json").exists()
    assert "0.995" in capsys.readouterr().err


def test_main_refuses_changed_bytes_and_removes_an_earlier_manifest(tmp_path, legacy_pins):
    write_run_outputs(tmp_path)
    (tmp_path / "manifest.json").write_text("{}", "utf-8")  # from an earlier run
    (tmp_path / gguf_name("F16")).write_bytes(b"other")

    code = finalize.main(["--build-out", str(tmp_path), "--pins", str(legacy_pins)])

    assert code == 2
    assert not (tmp_path / "manifest.json").exists()


def test_finalize_refuses_another_checkpoint_weights_identity(tmp_path, legacy_pins):
    args, _ = inputs(tmp_path)
    write_checkpoint_archive(tmp_path, legacy_pins)
    args["pins"] = load_pins(legacy_pins)
    args["build_manifest"]["checkpoint"]["model_safetensors_sha256"] = "0" * 64

    with pytest.raises(FinalizeError, match="checkpoint"):
        finalize.final_manifest(**args, with_checkpoint=True)


def test_finalize_refuses_wrong_checkpoint_archive_bytes(tmp_path, capsys, legacy_pins):
    write_run_outputs(tmp_path)
    archive, _ = write_checkpoint_archive(tmp_path, legacy_pins)
    archive.write_bytes(archive.read_bytes()[::-1])

    assert (
        finalize.main(
            ["--build-out", str(tmp_path), "--pins", str(legacy_pins), "--with-checkpoint"]
        )
        == 2
    )
    assert not (tmp_path / "manifest.json").exists()
    assert archive.name in capsys.readouterr().err


def test_finalize_preserves_gguf_evidence_when_checkpoint_is_added(tmp_path, legacy_pins):
    write_run_outputs(tmp_path)
    argv = ["--build-out", str(tmp_path), "--pins", str(legacy_pins)]
    path = tmp_path / "manifest.json"
    assert finalize.main(argv) == 0
    original = load_manifest(path)
    v2_bytes = path.read_bytes()

    archive, digest = write_checkpoint_archive(tmp_path, legacy_pins)
    assert finalize.main([*argv, "--with-checkpoint"]) == 0

    m = load_manifest(path)
    assert m.hf_checkpoint == CheckpointArchive(
        archive.name, "tar.gz", archive.stat().st_size, digest
    )
    assert replace(m, hf_checkpoint=None) == original

    archive.unlink()
    assert finalize.main(argv) == 0
    assert path.read_bytes() == v2_bytes


# ---- the decision is recomputed, not trusted ----


def test_refuses_a_stored_decision_the_reciprocal_ranks_do_not_support(tmp_path):
    args, _ = inputs(tmp_path)  # the ranks say Q8_0
    args["benchmark"]["decision"]["default"] = "F16"

    with pytest.raises(FinalizeError, match="recomputed"):
        finalize.final_manifest(**args)


def test_refuses_a_benchmark_without_reciprocal_ranks(tmp_path):
    args, _ = inputs(tmp_path)
    del args["benchmark"]["engines"]["Q8_0"]

    with pytest.raises(FinalizeError, match="reciprocal ranks"):
        finalize.final_manifest(**args)
