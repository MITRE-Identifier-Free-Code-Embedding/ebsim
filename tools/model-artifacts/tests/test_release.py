import hashlib
import json
import re
import shutil
from urllib.parse import urlsplit

import pytest
from artifact_fixtures import (
    LICENSE_TEXT,
    SERVER_PARTS,
    SERVERS,
    TAG,
    gguf_name,
    write_checkpoint_archive,
    write_pins,
    write_run_outputs,
)

from model_artifacts import finalize, release
from model_artifacts.build import BuildError, verify_file
from model_artifacts.release import ReleaseError

TOKEN = "glpat-SECRET-token-value-1234"
API = "https://gitlab.mitre.org/api/v4/projects/ifce%2Febsim"
BASE = f"{API}/packages/generic"
LICENSE = f"llama.cpp-{TAG}-LICENSE"
SERVER_NAMES = [s[3] for s in SERVERS]
PART_NAMES = [p for s in SERVER_NAMES for p in SERVER_PARTS.get(s, ())]
ARCHIVE_NAMES = [n for s in SERVER_NAMES for n in (s, *SERVER_PARTS.get(s, ()))]
ALL_NAMES = [*ARCHIVE_NAMES, LICENSE, gguf_name("F16"), gguf_name("Q8_0"), "manifest.json"]


@pytest.fixture
def env(tmp_path):
    """Run outputs and manifest in ``out``, a fake llama.cpp release, an empty cache."""
    out = tmp_path / "out"
    write_run_outputs(out)
    pins = write_pins(tmp_path)
    assert finalize.main(["--build-out", str(out), "--pins", str(pins["pins"])]) == 0
    cache = tmp_path / "cache"
    return {"out": out, "cache": cache, **pins}


class FakeFetcher:
    """Downloads from the fake release folder, verifying as build.fetch does."""

    def __init__(self, remote, corrupt=None):
        self.remote = remote
        self.corrupt = corrupt
        self.urls = []

    def __call__(self, url, dest, sha256, size):
        self.urls.append(url)
        name = urlsplit(url).path.rsplit("/", 1)[1]
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = (self.remote / name).read_bytes()
        if name == self.corrupt:
            data = data[::-1]
        dest.write_bytes(data)
        try:
            verify_file(dest, sha256, size)
        except BuildError:
            dest.unlink()
            raise
        return dest


class FakeTransport:
    """GitLab's package API: a package listing, its files, and uploads."""

    def __init__(self, existing=None, status=201, wrong_sha=False, list_status=200):
        self.existing = existing or {}  # file name -> sha256 already in the package version
        self.status = status
        self.wrong_sha = wrong_sha
        self.list_status = list_status
        self.puts = []
        self.gets = []

    page_size = 2  # GitLab pages its listings; this fake pages after two items

    def get(self, url, headers):
        self.gets.append({"url": url, "headers": headers})
        if self.list_status != 200:
            return self.list_status, '{"message": "403 Forbidden"}', {}
        if "/package_files" in url:
            items = [
                {"file_name": n, "size": 1, "file_sha256": s} for n, s in self.existing.items()
            ]
        else:
            other = [{"id": i, "name": release.PACKAGE, "version": f"v0.{i}"} for i in (1, 2)]
            mine = [{"id": 7, "name": release.PACKAGE, "version": release.VERSION}]
            items = other + (mine if self.existing else [])
        query = dict(q.split("=", 1) for q in urlsplit(url).query.split("&") if "=" in q)
        page = int(query.get("page", "1"))
        chunk = items[(page - 1) * self.page_size : page * self.page_size]
        more = page * self.page_size < len(items)
        return 200, json.dumps(chunk), {"x-next-page": str(page + 1) if more else ""}

    def put(self, url, path, size, headers):
        body = path.read_bytes()
        assert len(body) == size
        self.puts.append({"url": url, "name": path.name, "size": size, "headers": headers})
        sha = "0" * 64 if self.wrong_sha else hashlib.sha256(body).hexdigest()
        return self.status, json.dumps({"file_name": path.name, "size": size, "file_sha256": sha})


def args(env, *extra):
    return [
        "--folder",
        str(env["out"]),
        "--pins",
        str(env["pins"]),
        "--cache",
        str(env["cache"]),
        *extra,
    ]


def run(env, *extra, transport=None, fetcher=None):
    return release.main(
        args(env, *extra),
        transport=transport or FakeTransport(),
        fetcher=fetcher or FakeFetcher(env["remote"]),
    )


# ---- URLs ----


def test_package_url_encodes_the_project_path():
    url = release.package_url(
        "https://gitlab.mitre.org", "ifce/ebsim", "model-BUSTA-IFCE-Qwen3-0.6B", "v1", "m.gguf"
    )

    assert url == f"{BASE}/model-BUSTA-IFCE-Qwen3-0.6B/v1/m.gguf"


def test_base_url_is_the_folder_clients_resolve_file_names_against():
    assert release.base_url() == f"{BASE}/{release.PACKAGE}/{release.VERSION}"
    assert release.PACKAGE == "model-BUSTA-IFCE-Qwen3-0.6B"


def test_default_package_version_is_v2_the_schema_2_package():
    # v1 is frozen with the schema 1 manifest; finalize writes only schema 2.
    assert release.VERSION == "v2"
    assert release.base_url() == f"{BASE}/model-BUSTA-IFCE-Qwen3-0.6B/v2"
    assert release.parse_args([]).package_version == "v2"


@pytest.mark.parametrize(
    ("package", "version", "name"),
    [("a/b", "v1", "m.gguf"), ("a", "v 1", "m.gguf"), ("a", "v1", "../m.gguf"), ("", "v1", "m")],
)
def test_package_url_refuses_unsafe_parts(package, version, name):
    with pytest.raises(ReleaseError):
        release.package_url("https://gitlab.mitre.org", "ifce/ebsim", package, version, name)


def test_package_url_refuses_plain_http_and_non_gitlab_hosts():
    with pytest.raises(ReleaseError, match="https"):
        release.package_url("http://gitlab.mitre.org", "ifce/ebsim", "p", "v1", "m")
    for host in ("https://github.com", "https://huggingface.co"):
        with pytest.raises(ReleaseError, match="GitLab"):
            release.package_url(host, "ifce/ebsim", "p", "v1", "m")


# ---- the plan: every manifest file under one base URL ----


def test_plan_puts_every_manifest_file_and_the_license_under_one_base_url(env):
    uploads = release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])

    assert [u.name for u in uploads] == ALL_NAMES
    assert {u.url.rsplit("/", 1)[0] for u in uploads} == {release.base_url()}
    manifest = json.loads((env["out"] / "manifest.json").read_text("utf-8"))
    listed = {f["name"]: f for f in manifest["files"]}
    assert set(listed) <= {u.name for u in uploads}
    for u in uploads:
        if u.name in listed:
            assert (u.size, u.sha256) == (listed[u.name]["size"], listed[u.name]["sha256"])


@pytest.fixture
def env_with_checkpoint(env):
    archive, digest = write_checkpoint_archive(env["out"], env["pins"])
    path = env["out"] / "manifest.json"
    data = json.loads(path.read_text("utf-8"))
    data["hf_checkpoint"] = {
        "name": archive.name,
        "format": "tar.gz",
        "size": archive.stat().st_size,
        "sha256": digest,
    }
    path.write_text(json.dumps(data), "utf-8")
    return env, archive, digest


def test_release_places_verified_checkpoint_before_manifest(env_with_checkpoint, capsys):
    env, path, digest = env_with_checkpoint
    uploads = release.plan(
        env["out"],
        env["out"] / "manifest.json",
        env["pins"],
        env["cache"],
        version="v3",
        with_checkpoint=True,
    )
    archive, manifest = uploads[-2:]
    assert (archive.kind, archive.name, archive.path) == ("checkpoint", path.name, path)
    assert (archive.size, archive.sha256) == (path.stat().st_size, digest)
    assert archive.url == f"{release.base_url('v3')}/{archive.name}"
    assert manifest.name == "manifest.json"

    transport = FakeTransport()
    assert run(env, "--with-checkpoint", "--package-version", "v3", transport=transport) == 0
    output = capsys.readouterr().out
    assert "DRY RUN" in output
    assert output.index(archive.url) < output.index(manifest.url)
    assert transport.puts == []


@pytest.mark.parametrize("version", [(), ("--package-version", "v2"), ("--package-version", "v1")])
def test_checkpoint_release_refuses_frozen_versions(
    env_with_checkpoint, version, monkeypatch, capsys
):
    env, _, _ = env_with_checkpoint
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    transport = FakeTransport()
    assert run(env, *version, "--with-checkpoint", "--apply", transport=transport) == 2
    assert transport.gets == transport.puts == []
    assert "checkpoint releases require an explicit --package-version" in capsys.readouterr().err


def test_checkpoint_replaced_after_preflight_never_reaches_registry(
    env_with_checkpoint, monkeypatch, capsys
):
    env, archive, _ = env_with_checkpoint
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    replacement = archive.with_suffix(".replacement")
    replacement.write_bytes(archive.read_bytes()[::-1])

    class SwapAfterPreflight(FakeTransport):
        def get(self, url, headers):
            if not self.gets:
                replacement.replace(archive)
            return super().get(url, headers)

    transport = SwapAfterPreflight()
    assert (
        run(env, "--with-checkpoint", "--package-version", "v3", "--apply", transport=transport)
        == 2
    )
    assert transport.gets
    assert transport.puts == []
    assert archive.name in capsys.readouterr().err


def test_checkpoint_put_uses_verified_private_copy(env_with_checkpoint, monkeypatch):
    env, archive, digest = env_with_checkpoint
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)

    class SwapDuringUpload(FakeTransport):
        def put(self, url, path, size, headers):
            if path.name == archive.name:
                self.snapshot = path
                archive.write_bytes(archive.read_bytes()[::-1])
            return super().put(url, path, size, headers)

    transport = SwapDuringUpload()
    assert (
        run(env, "--with-checkpoint", "--package-version", "v3", "--apply", transport=transport)
        == 0
    )
    assert [put["name"] for put in transport.puts[-2:]] == [archive.name, "manifest.json"]
    assert hashlib.sha256(archive.read_bytes()).hexdigest() != digest
    assert not transport.snapshot.parent.exists()


@pytest.mark.parametrize(
    "mismatch", ["no descriptor", "no pin", "bytes changed", "descriptor and bytes changed"]
)
def test_release_refuses_checkpoint_pin_or_bytes_mismatch(env_with_checkpoint, mismatch):
    env, archive, _ = env_with_checkpoint
    path = env["out"] / "manifest.json"
    data = json.loads(path.read_text("utf-8"))
    if mismatch == "no descriptor":
        del data["hf_checkpoint"]
    elif mismatch == "no pin":
        pins = env["pins"].read_text("utf-8").split("\n[hf_checkpoint]\n", 1)[0]
        env["pins"].write_text(pins, "utf-8")
    else:
        archive.write_bytes(archive.read_bytes()[::-1])
        if mismatch == "descriptor and bytes changed":
            data["hf_checkpoint"]["sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    path.write_text(json.dumps(data), "utf-8")

    with pytest.raises(ReleaseError, match=r"checkpoint|safetensors"):
        release.plan(
            env["out"], path, env["pins"], env["cache"], version="v3", with_checkpoint=True
        )
    transport = FakeTransport()
    assert (
        run(env, "--with-checkpoint", "--package-version", "v3", "--apply", transport=transport)
        == 2
    )
    assert transport.puts == []


def test_default_release_with_checkpoint_pin_keeps_v2_plan(env):
    before = plan_of(env)
    archive, _ = write_checkpoint_archive(env["out"], env["pins"])
    archive.unlink()

    assert plan_of(env) == before
    transport = FakeTransport()
    assert run(env, transport=transport) == 0
    assert transport.gets and not transport.puts


def test_release_refuses_checkpoint_manifest_without_opt_in(
    env_with_checkpoint, monkeypatch, capsys
):
    env, _, _ = env_with_checkpoint
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    transport = FakeTransport()

    assert run(env, "--package-version", "v3", "--apply", transport=transport) == 2
    assert transport.gets == transport.puts == []
    assert "--with-checkpoint" in capsys.readouterr().err


def test_plan_sources_servers_from_the_pinned_release_and_the_license_from_the_source(env):
    uploads = {
        u.name: u
        for u in release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])
    }

    for name in ARCHIVE_NAMES:
        assert uploads[name].source == (
            f"https://github.com/ggml-org/llama.cpp/releases/download/{TAG}/{name}"
        )
        assert uploads[name].path is None  # not cached yet
    assert uploads[LICENSE].source.endswith(f"{TAG}.tar.gz")
    assert uploads[LICENSE].sha256 is None  # known once the source archive is fetched


def test_plan_uses_verified_cached_archives(env):
    cached = env["cache"] / TAG / SERVER_NAMES[0]
    cached.parent.mkdir(parents=True)
    shutil.copy(env["remote"] / SERVER_NAMES[0], cached)
    shutil.copy(env["remote"] / f"{TAG}.tar.gz", env["cache"] / TAG / f"llama.cpp-{TAG}-src.tar.gz")

    uploads = {
        u.name: u
        for u in release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])
    }

    assert uploads[SERVER_NAMES[0]].path == cached
    assert uploads[LICENSE].sha256 == hashlib.sha256(LICENSE_TEXT).hexdigest()
    assert uploads[LICENSE].size == len(LICENSE_TEXT)


def test_plan_ignores_a_cached_archive_with_other_bytes(env):
    cached = env["cache"] / TAG / SERVER_NAMES[0]
    cached.parent.mkdir(parents=True)
    cached.write_bytes(b"tampered")

    uploads = {
        u.name: u
        for u in release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])
    }

    assert uploads[SERVER_NAMES[0]].path is None


def test_plan_refuses_a_manifest_whose_servers_differ_from_the_pins(env):
    text = env["pins"].read_text("utf-8")
    first_sha = text.split('sha256 = "')[2].split('"')[0]  # the first server's sha256
    env["pins"].write_text(text.replace(first_sha, "9" * 64, 1), "utf-8")

    with pytest.raises(ReleaseError, match=r"pins\.toml"):
        release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])


def test_release_plan_uploads_parts_with_server_archives(env):
    uploads = release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])

    names = [u.name for u in uploads]
    assert PART_NAMES
    for server, parts in SERVER_PARTS.items():
        at = names.index(server)
        assert names[at + 1 : at + 1 + len(parts)] == list(parts)  # right after their server
    assert names.index(PART_NAMES[-1]) < names.index(LICENSE)
    for u in uploads:
        if u.name in PART_NAMES:
            assert u.kind == "server-part"
            assert (
                u.source
                == f"https://github.com/ggml-org/llama.cpp/releases/download/{TAG}/{u.name}"
            )
            assert u.path is None and u.size and u.sha256


def test_release_refuses_part_not_in_pins(env):
    text = env["pins"].read_text("utf-8")
    env["pins"].write_text(  # pins.toml loses the part the manifest lists
        "\n".join(line for line in text.splitlines() if not line.startswith("parts")), "utf-8"
    )

    with pytest.raises(ReleaseError, match=PART_NAMES[0]):
        release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])


TWO_PARTS = ("z-runtime.tar.gz", "a-runtime.tar.gz")  # not sorted: listed order is unpacking order


@pytest.fixture
def env2(tmp_path):
    """Like ``env``, but the CUDA server has two parts."""
    out = tmp_path / "out"
    write_run_outputs(out)
    [server] = SERVER_PARTS
    pins = write_pins(tmp_path, parts={server: TWO_PARTS})
    assert finalize.main(["--build-out", str(out), "--pins", str(pins["pins"])]) == 0
    return {"out": out, "cache": tmp_path / "cache", **pins}


def plan_of(env):
    return release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])


def test_release_uploads_parts_in_their_listed_order(env2):
    manifest = env2["out"] / "manifest.json"
    data = json.loads(manifest.read_text("utf-8"))
    [server] = SERVER_PARTS
    at = [f["name"] for f in data["files"]].index(server)
    data["files"][at + 1], data["files"][at + 2] = data["files"][at + 2], data["files"][at + 1]
    manifest.write_text(json.dumps(data), "utf-8")  # file order no longer the listed order

    names = [u.name for u in plan_of(env2)]

    at = names.index(server)
    assert names[at + 1 : at + 3] == list(TWO_PARTS)


def test_release_refuses_parts_listed_in_another_order_than_the_pins(env2):
    text = env2["pins"].read_text("utf-8")
    line = next(x for x in text.splitlines() if x.startswith("parts"))
    first, second = re.findall(r"\{[^}]*\}", line)
    env2["pins"].write_text(text.replace(line, f"parts = [{second}, {first}]"), "utf-8")

    with pytest.raises(ReleaseError, match="order"):
        plan_of(env2)


def test_release_refuses_a_part_moved_to_another_server(env):
    text = env["pins"].read_text("utf-8")
    parts = next(line for line in text.splitlines() if line.startswith("parts"))
    lines = [line for line in text.splitlines() if line != parts]
    first_server_end = lines.index("[[server]]", lines.index("[[server]]") + 1) - 1
    lines.insert(first_server_end, parts)  # the same archive, pinned to the macOS build
    env["pins"].write_text("\n".join(lines) + "\n", "utf-8")

    with pytest.raises(ReleaseError, match=r"pins\.toml"):
        release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])


def test_prepare_fetches_and_verifies_parts(env):
    fetcher = FakeFetcher(env["remote"])
    uploads = release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])

    ready = {u.name: u for u in release.prepare(uploads, env["pins"], env["cache"], fetcher)}

    for name in PART_NAMES:
        assert ready[name].path == env["cache"] / TAG / name
        assert (
            f"https://github.com/ggml-org/llama.cpp/releases/download/{TAG}/{name}" in fetcher.urls
        )


def test_prepare_refuses_a_part_with_other_bytes(env):
    uploads = release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])

    with pytest.raises(ReleaseError, match="SHA-256"):
        release.prepare(
            uploads, env["pins"], env["cache"], FakeFetcher(env["remote"], corrupt=PART_NAMES[0])
        )


def test_plan_refuses_gguf_bytes_that_differ_from_the_manifest(env):
    path = env["out"] / gguf_name("Q8_0")
    path.write_bytes(path.read_bytes()[::-1])

    with pytest.raises(ReleaseError, match="SHA-256"):
        release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])


def test_plan_refuses_an_invalid_manifest(env):
    (env["out"] / "manifest.json").write_text("{}", "utf-8")

    with pytest.raises(ReleaseError, match="manifest"):
        release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])


# ---- prepare: every file fetched and verified before any upload ----


def test_prepare_fetches_and_verifies_servers_and_extracts_the_license(env):
    fetcher = FakeFetcher(env["remote"])
    uploads = release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])

    ready = release.prepare(uploads, env["pins"], env["cache"], fetcher)

    assert all(u.path is not None and u.sha256 and u.size for u in ready)
    for u in ready:
        assert hashlib.sha256(u.path.read_bytes()).hexdigest() == u.sha256
    lic = next(u for u in ready if u.name == LICENSE)
    assert lic.path.read_bytes() == LICENSE_TEXT
    assert len(fetcher.urls) == len(ARCHIVE_NAMES) + 1  # each archive and the source once


def test_prepare_refuses_a_downloaded_archive_with_other_bytes(env):
    uploads = release.plan(env["out"], env["out"] / "manifest.json", env["pins"], env["cache"])

    with pytest.raises(ReleaseError, match="SHA-256"):
        release.prepare(
            uploads, env["pins"], env["cache"], FakeFetcher(env["remote"], corrupt=SERVER_NAMES[1])
        )


# ---- existing package version ----


def test_existing_files_is_empty_for_a_new_version():
    t = FakeTransport()

    assert release.existing_files(t, release.VERSION, None) == {}
    assert t.gets[0]["url"] == (
        f"{API}/packages?package_type=generic&package_name={release.PACKAGE}"
        f"&package_version={release.VERSION}&per_page=100&page=1"
    )
    assert "PRIVATE-TOKEN" not in t.gets[0]["headers"]


def test_existing_files_lists_names_and_sha256_with_the_token(env):
    t = FakeTransport(existing={"a.gguf": "1" * 64})

    assert release.existing_files(t, release.VERSION, TOKEN) == {"a.gguf": {"1" * 64}}
    assert t.gets[-1]["url"].startswith(f"{API}/packages/7/package_files")
    assert all(g["headers"]["PRIVATE-TOKEN"] == TOKEN for g in t.gets)


def test_existing_files_follows_x_next_page_through_both_listings():
    names = {f"f{i}.gguf": str(i) * 64 for i in range(5)}
    t = FakeTransport(existing=names)  # the package is on page 2, its files span 3 pages

    found = release.existing_files(t, release.VERSION, None)

    assert found == {n: {s} for n, s in names.items()}
    package_pages = [g for g in t.gets if "/package_files" not in g["url"]]
    file_pages = [g for g in t.gets if "/package_files" in g["url"]]
    assert len(package_pages) == 2 and len(file_pages) == 3
    assert all("per_page=100" in g["url"] for g in t.gets)


def test_pages_without_x_next_page_stop_at_a_short_page():
    calls = []

    class NoHeader:
        def get(self, url, headers):
            calls.append(url)
            page = int(url.rsplit("page=", 1)[1])
            return 200, json.dumps([{"n": i} for i in range(100 if page == 1 else 3)]), {}

    items = release._get_pages(NoHeader(), "https://gitlab.mitre.org/x?a=1", {})

    assert len(items) == 103
    assert len(calls) == 2


def test_existing_files_refuses_an_api_error():
    with pytest.raises(ReleaseError, match="403"):
        release.existing_files(FakeTransport(list_status=403), release.VERSION, None)


def test_apply_skips_identical_files_and_uploads_the_rest(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    f16 = env["out"] / gguf_name("F16")
    t = FakeTransport(existing={f16.name: hashlib.sha256(f16.read_bytes()).hexdigest()})

    code = run(env, "--apply", transport=t)

    assert code == 0
    uploaded = [p["name"] for p in t.puts]
    assert f16.name not in uploaded
    assert uploaded == [n for n in ALL_NAMES if n != f16.name]
    assert f"skip {f16.name}" in capsys.readouterr().out


def test_apply_refuses_to_overwrite_a_file_with_another_sha256(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    t = FakeTransport(existing={"manifest.json": "9" * 64})

    code = run(env, "--apply", transport=t)

    assert code == 2
    assert t.puts == []
    err = capsys.readouterr().err
    assert "manifest.json" in err and "different SHA-256" in err


def test_dry_run_reports_a_conflict_and_fails(env, capsys):
    code = run(env, transport=FakeTransport(existing={"manifest.json": "9" * 64}))

    assert code == 2
    assert "CONFLICT" in capsys.readouterr().out


# ---- dry run (the default) ----


def test_dry_run_is_the_default_and_lists_every_upload(env, capsys, monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    t = FakeTransport()
    fetcher = FakeFetcher(env["remote"])

    code = run(env, transport=t, fetcher=fetcher)

    out = capsys.readouterr().out
    assert code == 0
    assert t.puts == []
    assert fetcher.urls == []  # a dry run downloads nothing
    assert "DRY RUN" in out and "--apply" in out
    for name in ALL_NAMES:
        assert f"{release.base_url()}/{name}" in out
    for name in (gguf_name("F16"), "manifest.json"):
        assert hashlib.sha256((env["out"] / name).read_bytes()).hexdigest() in out
    assert "new package version" in out
    assert "PRIVATE-TOKEN" not in json.dumps(t.gets)  # the dry run lists anonymously


def test_dry_run_labels_parts(env, capsys):
    assert run(env) == 0

    out = capsys.readouterr().out
    for name in PART_NAMES:
        assert f"  {name} [server-part]: upload" in out
    assert "downloaded and verified on --apply" in out.split(f"  {PART_NAMES[0]} [")[1]


def test_dry_run_needs_no_token_and_survives_an_unreadable_registry(env, monkeypatch, capsys):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)

    def no_glab():
        raise AssertionError("dry run must not look for a token")

    monkeypatch.setattr(release, "glab_token", no_glab)

    assert run(env, transport=FakeTransport(list_status=403)) == 0
    assert "not checked" in capsys.readouterr().out


# ---- apply ----


def test_apply_uploads_every_file_in_order_with_the_token_header(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    t = FakeTransport()

    code = run(env, "--apply", transport=t)

    assert code == 0
    assert [p["name"] for p in t.puts] == ALL_NAMES  # manifest last
    for p in t.puts:
        assert p["headers"]["PRIVATE-TOKEN"] == TOKEN
        assert p["url"].startswith(release.base_url() + "/")
        assert p["url"].endswith("?select=package_file")
    assert "uploaded" in capsys.readouterr().out


def test_apply_verifies_every_download_before_uploading_anything(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    t = FakeTransport()

    code = run(env, "--apply", transport=t, fetcher=FakeFetcher(env["remote"], SERVER_NAMES[2]))

    assert code == 2
    assert t.puts == []
    assert "SHA-256" in capsys.readouterr().err


def test_token_never_appears_in_any_output(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    run(env)
    run(env, "--apply")
    run(env, "--apply", transport=FakeTransport(status=403))
    run(env, "--apply", transport=FakeTransport(wrong_sha=True))

    class Leaky(FakeTransport):
        def put(self, url, path, size, headers):
            raise OSError(f"connection reset while sending {headers}")

    run(env, "--apply", transport=Leaky())

    captured = capsys.readouterr()
    assert TOKEN not in captured.out
    assert TOKEN not in captured.err
    assert "[token]" in captured.err  # the leaky error was printed, redacted


def test_apply_stops_on_an_http_error(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    t = FakeTransport(status=403)

    code = run(env, "--apply", transport=t)

    assert code == 2
    assert len(t.puts) == 1
    assert "403" in capsys.readouterr().err


def test_apply_refuses_a_stored_file_with_another_sha256(env, monkeypatch, capsys):
    monkeypatch.setenv("GITLAB_TOKEN", TOKEN)
    t = FakeTransport(wrong_sha=True)

    code = run(env, "--apply", transport=t)

    assert code == 2
    assert len(t.puts) == 1
    assert "SHA-256" in capsys.readouterr().err


def test_apply_without_a_token_fails_before_downloading_or_uploading(env, monkeypatch, capsys):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    monkeypatch.setattr(release, "glab_token", lambda: None)
    t = FakeTransport()
    fetcher = FakeFetcher(env["remote"])

    code = run(env, "--apply", transport=t, fetcher=fetcher)

    assert code == 2
    assert t.puts == [] and fetcher.urls == []
    assert "GITLAB_TOKEN" in capsys.readouterr().err


def test_token_falls_back_to_glab(monkeypatch):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    monkeypatch.setattr(release, "glab_token", lambda: TOKEN)

    assert release.find_token() == TOKEN


def test_glab_token_asks_glab_for_this_host(monkeypatch):
    seen = {}

    class Done:
        returncode = 0
        stdout = TOKEN + "\n"

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        return Done()

    monkeypatch.setattr(release.subprocess, "run", fake_run)

    assert release.glab_token() == TOKEN
    assert seen["cmd"] == ["glab", "config", "get", "token", "--host", "gitlab.mitre.org"]


# ---- the real HTTP layer ----


def _serve(handler_cls):
    import http.server
    import threading

    server = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    return server, thread


def test_urllib_transport_streams_the_file_with_the_headers(tmp_path):
    import http.server

    received = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            n = int(self.headers["Content-Length"])
            received["body"] = self.rfile.read(n)
            received["path"] = self.path
            received["token"] = self.headers["PRIVATE-TOKEN"]
            reply = json.dumps({"size": n}).encode()
            self.send_response(201)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server, thread = _serve(Handler)
    path = tmp_path / "m.gguf"
    path.write_bytes(b"x" * 300_000)
    url = f"http://127.0.0.1:{server.server_port}/up/m.gguf?select=package_file"

    status, body = release.UrllibTransport().put(
        url, path, 300_000, {"PRIVATE-TOKEN": TOKEN, "Content-Length": "300000"}
    )

    thread.join(5)
    server.server_close()
    assert status == 201
    assert json.loads(body) == {"size": 300_000}
    assert received == {
        "body": b"x" * 300_000,
        "path": "/up/m.gguf?select=package_file",
        "token": TOKEN,
    }


def test_urllib_transport_never_follows_a_redirect_with_the_token(tmp_path):
    import http.server

    seen = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"[]")

        def log_message(self, *args):
            pass

    target, _target_thread = _serve(Target)

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/stolen")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    origin, origin_thread = _serve(Redirect)

    status, _, _ = release.UrllibTransport().get(
        f"http://127.0.0.1:{origin.server_port}/packages", {"PRIVATE-TOKEN": TOKEN}
    )

    origin_thread.join(5)
    origin.server_close()
    target.server_close()
    assert status == 302  # reported, not followed
    assert seen == []  # the other host never saw a request, let alone the token


def test_urllib_transport_get_returns_status_and_body():
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            reply = b"[]"
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server, thread = _serve(Handler)

    status, body, headers = release.UrllibTransport().get(
        f"http://127.0.0.1:{server.server_port}/packages", {}
    )

    thread.join(5)
    server.server_close()
    assert (status, body) == (200, "[]")
    assert headers["content-length"] == "2"
