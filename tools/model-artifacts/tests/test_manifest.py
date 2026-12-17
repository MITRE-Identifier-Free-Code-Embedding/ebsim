import json
from dataclasses import replace

import pytest

from model_artifacts.manifest import (
    SCHEMA_VERSION,
    CheckpointArchive,
    FileEntry,
    Fingerprint,
    Manifest,
    ManifestError,
    ModelInfo,
    load_manifest,
    validate,
    write_manifest,
)

DIM = 4
SHA_A = "a" * 64
SHA_B = "0123456789abcdef" * 4
SHA_C = "f" * 64


def make_manifest() -> Manifest:
    return Manifest(
        schema_version=SCHEMA_VERSION,
        model=ModelInfo(
            id="BUSTA-IFCE-Qwen3-0.6B",
            dimension=DIM,
            pooling="last",
            normalize=True,
            context_length=32768,
        ),
        llama_cpp_tag="b1234",
        gguf_version="0.17.1",
        files=[
            FileEntry(
                name="m-F16.gguf",
                kind="model",
                format="gguf",
                quant="F16",
                size=1200,
                sha256=SHA_A,
            ),
            FileEntry(
                name="m-Q8_0.gguf",
                kind="model",
                format="gguf",
                quant="Q8_0",
                size=600,
                sha256=SHA_B,
            ),
            FileEntry(
                name="llama-server-macos-arm64.zip",
                kind="server",
                format="zip",
                quant=None,
                size=42,
                sha256=SHA_C,
                os="macos",
                arch="arm64",
                variant="cpu",
            ),
        ],
        fingerprint=Fingerprint(
            probes=["int add(int a, int b) { return a + b; }", "void f(void) {}"],
            vectors=[[0.5, 0.5, 0.5, 0.5], [1.0, 0.0, 0.0, -0.0]],
            threshold=0.999,
        ),
        default_model_file="m-Q8_0.gguf",
    )


def write_raw(tmp_path, data) -> str:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data))
    return path


def manifest_dict(tmp_path) -> dict:
    path = tmp_path / "good.json"
    write_manifest(make_manifest(), path)
    return json.loads(path.read_text())


CHECKPOINT_NAME = "BUSTA-IFCE-Qwen3-0.6B-safetensors.tar.gz"


def test_checkpoint_manifest_round_trips_and_is_omitted_when_absent(tmp_path):
    original = make_manifest()
    path = tmp_path / "manifest.json"
    write_manifest(original, path)
    assert "hf_checkpoint" not in json.loads(path.read_text())

    entry = CheckpointArchive(CHECKPOINT_NAME, "tar.gz", 123, SHA_A)
    updated = replace(original, hf_checkpoint=entry)
    write_manifest(updated, path)
    assert load_manifest(path) == updated
    assert replace(load_manifest(path), hf_checkpoint=None) == original


@pytest.mark.parametrize(
    "overrides",
    [
        None,
        {"name": "m-F16.gguf"},
        {"name": "manifest.json"},
        {"name": "llama.cpp-b1234-LICENSE"},
        {"name": "../model.tar.gz"},
        {"size": 0},
        {"size": True},
        {"format": "zip"},
        {"weights_sha256": SHA_A},
        {"sha256": SHA_A.upper()},
    ],
)
def test_checkpoint_manifest_refuses_invalid_metadata(tmp_path, overrides):
    data = manifest_dict(tmp_path)
    entry = {"name": CHECKPOINT_NAME, "format": "tar.gz", "size": 123, "sha256": SHA_A}
    data["hf_checkpoint"] = None if overrides is None else {**entry, **overrides}
    with pytest.raises(ManifestError, match="hf_checkpoint"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"schema_version": 1}, "schema_version 2"),
        ({"default_model_file": CHECKPOINT_NAME}, "default_model_file"),
    ],
)
def test_checkpoint_manifest_preserves_schema_and_default_constraints(tmp_path, change, error):
    data = manifest_dict(tmp_path)
    data["hf_checkpoint"] = {
        "name": CHECKPOINT_NAME,
        "format": "tar.gz",
        "size": 123,
        "sha256": SHA_A,
    }
    data.update(change)
    with pytest.raises(ManifestError, match=error):
        load_manifest(write_raw(tmp_path, data))


def test_round_trip_preserves_every_field(tmp_path):
    original = make_manifest()
    path = tmp_path / "manifest.json"

    write_manifest(original, path)

    assert load_manifest(path) == original


def test_written_file_is_plain_json_with_named_keys(tmp_path):
    data = manifest_dict(tmp_path)

    assert data["schema_version"] == 2
    assert data["model"]["dimension"] == DIM
    assert data["files"][2]["os"] == "macos"
    assert data["files"][0]["os"] is None
    assert data["default_model_file"] == "m-Q8_0.gguf"


def test_loads_server_entry_without_os_arch_keys_for_model_files(tmp_path):
    data = manifest_dict(tmp_path)
    del data["files"][0]["os"]
    del data["files"][0]["arch"]

    loaded = load_manifest(write_raw(tmp_path, data))

    assert loaded.files[0].os is None
    assert loaded.files[0].arch is None


def test_model_file_without_variant_key_loads_as_none(tmp_path):
    data = manifest_dict(tmp_path)
    del data["files"][0]["variant"]

    assert load_manifest(write_raw(tmp_path, data)).files[0].variant is None


@pytest.mark.parametrize("size", [0, -1])
def test_rejects_non_positive_size(tmp_path, size):
    data = manifest_dict(tmp_path)
    data["files"][1]["size"] = size

    with pytest.raises(ManifestError, match="size"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(
    "sha",
    [
        "a" * 63,
        "a" * 65,
        "a" * 64 + "\n",
        "g" * 64,
        "A" * 64,
        "",
    ],
)
def test_rejects_sha256_that_is_not_64_lowercase_hex(tmp_path, sha):
    data = manifest_dict(tmp_path)
    data["files"][0]["sha256"] = sha

    with pytest.raises(ManifestError, match="sha256"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(
    "name",
    [
        "../x",
        "a/b",
        "a\\b",
        "/x",
        "C:x",
        "x y",
        "x%2F",
        "x\n",
        "caf\u00e9.zip",
        ".",
        "..",
        "x.",
        "con.zip",
        "NUL",
        "cOm0.tar.gz",
        "LPT9.zip",
    ],
)
def test_rejects_unsafe_file_names(tmp_path, name):
    data = manifest_dict(tmp_path)
    data["files"][2]["name"] = name

    with pytest.raises(ManifestError, match="file entry name"):
        load_manifest(write_raw(tmp_path, data))


def test_accepts_allowlisted_file_name_characters(tmp_path):
    data = manifest_dict(tmp_path)
    name = "Server_1.2+cpu-x64.zip"
    data["files"][2]["name"] = name

    assert load_manifest(write_raw(tmp_path, data)).files[2].name == name


def test_rejects_default_that_names_no_listed_file(tmp_path):
    data = manifest_dict(tmp_path)
    data["default_model_file"] = "missing.gguf"

    with pytest.raises(ManifestError, match="default_model_file"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_default_that_names_a_server_file(tmp_path):
    data = manifest_dict(tmp_path)
    data["default_model_file"] = "llama-server-macos-arm64.zip"

    with pytest.raises(ManifestError, match="default_model_file"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_duplicate_file_names_so_the_default_is_unambiguous(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"][0]["name"] = "m-Q8_0.gguf"

    with pytest.raises(ManifestError, match="duplicate"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_missing_default(tmp_path):
    data = manifest_dict(tmp_path)
    del data["default_model_file"]

    with pytest.raises(ManifestError, match="default_model_file"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_vector_count_different_from_probe_count(tmp_path):
    data = manifest_dict(tmp_path)
    data["fingerprint"]["vectors"].append([0.0, 0.0, 0.0, 1.0])

    with pytest.raises(ManifestError, match="vectors"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_vector_whose_length_is_not_the_dimension(tmp_path):
    data = manifest_dict(tmp_path)
    data["fingerprint"]["vectors"][1] = [1.0, 0.0, 0.0]

    with pytest.raises(ManifestError, match="dimension"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_unknown_file_kind(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"][0]["kind"] = "weights"

    with pytest.raises(ManifestError, match="kind"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_model_file_without_quant(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"][0]["quant"] = None

    with pytest.raises(ManifestError, match="quant"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_server_file_without_os_and_arch(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"][2]["arch"] = None

    with pytest.raises(ManifestError, match="arch"):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_server_file_without_variant(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"][2]["variant"] = None

    with pytest.raises(ManifestError, match="variant"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("attr", ["os", "arch", "variant"])
def test_rejects_a_model_file_with_a_server_field(tmp_path, attr):
    data = manifest_dict(tmp_path)
    data["files"][0][attr] = "cpu"

    with pytest.raises(ManifestError, match=attr):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_two_servers_for_one_platform_and_variant(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"].append({**data["files"][2], "name": "other-server.zip"})

    with pytest.raises(ManifestError, match="macos/arm64"):
        load_manifest(write_raw(tmp_path, data))


def test_accepts_cpu_and_cuda_servers_for_one_platform(tmp_path):
    data = manifest_dict(tmp_path)
    data["files"].append({**data["files"][2], "name": "cuda-server.zip", "variant": "cuda-12.8"})

    loaded = load_manifest(write_raw(tmp_path, data))

    assert [f.variant for f in loaded.files if f.kind == "server"] == ["cpu", "cuda-12.8"]


def test_rejects_missing_required_key(tmp_path):
    data = manifest_dict(tmp_path)
    del data["files"][0]["sha256"]

    with pytest.raises(ManifestError, match="sha256"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("version", [0, 3])
def test_rejects_unsupported_schema_version(tmp_path, version):
    data = manifest_dict(tmp_path)
    data["schema_version"] = version

    with pytest.raises(ManifestError, match="schema_version"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("version", [True, 1.0, 2.0, "2", None])
def test_rejects_a_schema_version_that_is_not_an_integer(tmp_path, version):
    data = manifest_dict(tmp_path)
    data["schema_version"] = version  # True == 1 and 2.0 == 2 in Python; Java refuses both

    with pytest.raises(ManifestError, match="schema_version"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(
    ("section", "key"),
    [("model", "dimension"), ("model", "context_length"), ("file", "size")],
)
def test_rejects_a_boolean_where_an_integer_belongs(tmp_path, section, key):
    data = manifest_dict(tmp_path)
    (data["files"][0] if section == "file" else data[section])[key] = True

    with pytest.raises(ManifestError, match=key):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_file_that_is_not_json(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text("{not json")

    with pytest.raises(ManifestError, match="JSON"):
        load_manifest(path)


def test_write_refuses_an_invalid_manifest(tmp_path):
    bad = replace(make_manifest(), default_model_file="missing.gguf")
    path = tmp_path / "manifest.json"

    with pytest.raises(ManifestError, match="default_model_file"):
        write_manifest(bad, path)

    assert not path.exists()


def test_manifest_error_is_a_value_error():
    assert issubclass(ManifestError, ValueError)


@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        ("model", "dimension", "1024"),
        ("model", "context_length", None),
        ("fingerprint", "threshold", "0.999"),
    ],
)
def test_rejects_wrongly_typed_numbers_as_manifest_error(tmp_path, section, key, value):
    data = manifest_dict(tmp_path)
    data[section][key] = value

    with pytest.raises(ManifestError, match=key):
        load_manifest(write_raw(tmp_path, data))


# ---- values and types (the manifest is the trust anchor #12 and #17 read) ----


@pytest.mark.parametrize("bad", [None, "0.5", True, float("nan"), float("inf")])
def test_rejects_a_fingerprint_value_that_is_not_a_finite_number(tmp_path, bad):
    data = manifest_dict(tmp_path)
    data["fingerprint"]["vectors"][1][2] = bad
    path = tmp_path / "m.json"
    path.write_text(json.dumps(data))  # json writes NaN/Infinity, which Python reads back

    with pytest.raises(ManifestError, match="finite"):
        load_manifest(path)


@pytest.mark.parametrize(
    ("where", "key", "value"),
    [
        ("model", "id", 7),
        ("model", "id", ""),
        ("model", "pooling", None),
        ("model", "normalize", "true"),
        (None, "llama_cpp_tag", 12651),
        (None, "gguf_version", None),
        (None, "default_model_file", ["m-Q8_0.gguf"]),
    ],
)
def test_rejects_wrongly_typed_fields(tmp_path, where, key, value):
    data = manifest_dict(tmp_path)
    (data[where] if where else data)[key] = value

    with pytest.raises(ManifestError, match=key):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(
    ("key", "value"),
    [("name", 5), ("kind", None), ("format", ""), ("quant", 8), ("os", 1), ("variant", 2)],
)
def test_rejects_wrongly_typed_file_fields(tmp_path, key, value):
    data = manifest_dict(tmp_path)
    data["files"][2][key] = value

    with pytest.raises(ManifestError, match=key):
        load_manifest(write_raw(tmp_path, data))


def test_rejects_a_probe_that_is_not_a_string(tmp_path):
    data = manifest_dict(tmp_path)
    data["fingerprint"]["probes"][0] = 3

    with pytest.raises(ManifestError, match="probe"):
        load_manifest(write_raw(tmp_path, data))


def test_write_refuses_non_finite_values(tmp_path):
    bad = make_manifest()
    bad.fingerprint.vectors[0][0] = float("nan")

    with pytest.raises(ManifestError, match="finite"):
        write_manifest(bad, tmp_path / "m.json")
    assert not (tmp_path / "m.json").exists()


def test_written_json_never_contains_nan_tokens(tmp_path):
    path = tmp_path / "m.json"
    write_manifest(make_manifest(), path)

    text = path.read_text()
    assert "NaN" not in text and "Infinity" not in text


def test_rejects_a_huge_integer_in_a_vector_as_manifest_error(tmp_path):
    data = manifest_dict(tmp_path)
    data["fingerprint"]["vectors"][0][0] = 10**400

    with pytest.raises(ManifestError, match="finite"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("key", ["probes", "vectors"])
def test_rejects_a_fingerprint_field_that_is_not_a_list(tmp_path, key):
    data = manifest_dict(tmp_path)
    data["fingerprint"][key] = "ab"  # list() would split it into characters

    with pytest.raises(ManifestError, match=key):
        load_manifest(write_raw(tmp_path, data))


# ---- schema 2: a server build made of several archives (parts) ----

PART = "cudart-linux-x64.tar.gz"


def with_part(tmp_path, **part_fields) -> dict:
    """The good manifest with a CUDA server (index 3) whose runtime is one part (index 4)."""
    data = manifest_dict(tmp_path)
    cuda = {**data["files"][2], "name": "cuda-server.tar.gz", "variant": "cuda-12.8"}
    cuda["parts"] = [PART]
    part = {
        "name": PART,
        "kind": "server-part",
        "format": "tar.gz",
        "quant": None,
        "size": 99,
        "sha256": SHA_B,
        "os": "macos",
        "arch": "arm64",
        "variant": "cuda-12.8",
        **part_fields,
    }
    data["files"] += [cuda, part]
    return data


def test_written_manifest_is_schema_2(tmp_path):
    data = manifest_dict(tmp_path)

    assert SCHEMA_VERSION == 2
    assert data["schema_version"] == 2
    # The key appears only on a server that has parts; this one has none.
    assert all("parts" not in f for f in data["files"])


def test_parts_key_is_written_only_on_a_server_with_parts(tmp_path):
    loaded = load_manifest(write_raw(tmp_path, with_part(tmp_path)))
    path = tmp_path / "again.json"

    write_manifest(loaded, path)

    files = json.loads(path.read_text())["files"]
    assert [f.get("parts") for f in files] == [None, None, None, [PART], None]
    assert ["parts" in f for f in files] == [False, False, False, True, False]


def test_schema1_manifest_still_loads_with_empty_parts(tmp_path):
    data = manifest_dict(tmp_path)
    data["schema_version"] = 1

    loaded = load_manifest(write_raw(tmp_path, data))

    assert loaded.schema_version == 1
    assert all(f.parts == [] for f in loaded.files)


@pytest.mark.parametrize(("index", "parts"), [(2, []), (2, None), (0, None), (0, [])])
def test_schema1_entries_carry_no_parts_key_at_all(tmp_path, index, parts):
    data = manifest_dict(tmp_path)
    data["schema_version"] = 1
    data["files"][index]["parts"] = parts  # even empty or null

    with pytest.raises(ManifestError, match="parts"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("change", ["part kind", "parts list"])
def test_schema1_manifest_has_no_parts(tmp_path, change):
    data = with_part(tmp_path)
    data["schema_version"] = 1
    if change == "parts list":
        data["files"] = data["files"][:4]  # the server still names a part

    with pytest.raises(ManifestError, match="schema_version 1"):
        load_manifest(write_raw(tmp_path, data))


def test_write_refuses_a_schema_1_manifest(tmp_path):
    with pytest.raises(ManifestError, match="schema_version"):
        write_manifest(replace(make_manifest(), schema_version=1), tmp_path / "m.json")


def test_a_server_with_a_part_round_trips(tmp_path):
    loaded = load_manifest(write_raw(tmp_path, with_part(tmp_path)))
    path = tmp_path / "again.json"

    write_manifest(loaded, path)

    assert loaded.files[3].parts == [PART]
    assert loaded.files[4].kind == "server-part"
    assert load_manifest(path) == loaded


def test_schema2_server_without_parts_key_has_none(tmp_path):
    loaded = load_manifest(write_raw(tmp_path, manifest_dict(tmp_path)))

    assert loaded.files[2].parts == []


@pytest.mark.parametrize(("index", "parts"), [(0, None), (0, []), (4, None), (4, [])])
def test_only_a_server_carries_a_parts_key_even_empty_or_null(tmp_path, index, parts):
    data = with_part(tmp_path)
    data["files"][index]["parts"] = parts

    with pytest.raises(ManifestError, match="parts"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("parts", ["cudart.zip", [3], [""], None, []])
def test_server_parts_must_be_a_list_of_names(tmp_path, parts):
    data = manifest_dict(tmp_path)
    data["files"][2]["parts"] = parts

    with pytest.raises(ManifestError, match="parts"):
        load_manifest(write_raw(tmp_path, data))


def test_only_a_server_lists_parts(tmp_path):
    data = with_part(tmp_path)
    data["files"][0]["parts"] = [PART]

    with pytest.raises(ManifestError, match="parts"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("missing", ["unlisted", "a model file"])
def test_server_part_must_be_listed(tmp_path, missing):
    data = with_part(tmp_path)
    if missing == "unlisted":
        data["files"][3]["parts"] = [PART, "cudart-other.tar.gz"]
    else:
        data["files"][3]["parts"] = [PART, "m-F16.gguf"]

    with pytest.raises(ManifestError, match="server-part"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(("attr", "value"), [("os", "linux"), ("arch", "x64"), ("variant", "cpu")])
def test_part_must_share_its_server_platform(tmp_path, attr, value):
    data = with_part(tmp_path, **{attr: value})

    with pytest.raises(ManifestError, match=attr):
        load_manifest(write_raw(tmp_path, data))


def test_unreferenced_server_part_is_refused(tmp_path):
    data = with_part(tmp_path)
    del data["files"][3]["parts"]

    with pytest.raises(ManifestError, match="no server lists"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize("how", ["two servers", "twice by one server"])
def test_part_listed_by_two_servers_is_refused(tmp_path, how):
    data = with_part(tmp_path)
    if how == "two servers":
        data["files"][2]["parts"] = [PART]  # the CUDA server lists it as well
    else:
        data["files"][3]["parts"] = [PART, PART]

    with pytest.raises(ManifestError, match=r"listed twice|more than one server"):
        load_manifest(write_raw(tmp_path, data))


@pytest.mark.parametrize(("attr", "value"), [("quant", "Q8_0"), ("os", None), ("variant", None)])
def test_server_part_needs_a_platform_and_no_quant(tmp_path, attr, value):
    data = with_part(tmp_path, **{attr: value})

    with pytest.raises(ManifestError, match=attr):
        load_manifest(write_raw(tmp_path, data))


def test_parts_are_exempt_from_one_server_per_platform(tmp_path):
    data = with_part(tmp_path)
    second = {**data["files"][4], "name": "cudart-two.tar.gz"}
    data["files"].append(second)
    data["files"][3]["parts"] = [PART, second["name"]]

    loaded = load_manifest(write_raw(tmp_path, data))

    assert [f.name for f in loaded.files if f.kind == "server-part"] == [PART, second["name"]]


def test_parts_keep_their_listed_order(tmp_path):
    data = with_part(tmp_path)
    second = {**data["files"][4], "name": "a-first-by-name.tar.gz"}
    data["files"].insert(4, second)  # file order differs from the listed order
    data["files"][3]["parts"] = [PART, second["name"]]  # unpacked in this order
    path = tmp_path / "again.json"

    loaded = load_manifest(write_raw(tmp_path, data))
    write_manifest(loaded, path)

    assert loaded.files[3].parts == [PART, second["name"]]
    assert json.loads(path.read_text())["files"][3]["parts"] == [PART, second["name"]]


def test_in_memory_entries_follow_the_same_rule():
    m = make_manifest()
    model = replace(m.files[0], parts=["x.zip"])

    with pytest.raises(ManifestError, match="parts"):
        validate(replace(m, files=[model, *m.files[1:]]))
    with pytest.raises(ManifestError, match="parts"):
        validate(replace(m, files=[*m.files[:2], replace(m.files[2], parts=None)]))
