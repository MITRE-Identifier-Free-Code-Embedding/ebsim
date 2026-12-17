"""Upload every file the manifest lists, plus llama.cpp's LICENSE, to one internal GitLab package.

Target: the ``ifce/ebsim`` project on gitlab.mitre.org, generic package ``PACKAGE`` version
``VERSION``. Every file the manifest names (both GGUF files, every pinned ``llama-server``
archive and its parts, such as the CUDA runtime), llama.cpp's MIT ``LICENSE`` (as
``llama.cpp-<tag>-LICENSE``, its notice must travel with the redistributed archives) and
``manifest.json`` itself go under one folder with the optional checkpoint archive, so clients
resolve every manifest file name against ONE base URL (``base_url()``) or one local folder.
Uploads go to that GitLab only; there is no path to GitHub or Hugging Face before the public
release (#21). The archives, their parts and the LICENSE are only downloaded from the pinned
llama.cpp release (or taken from the local cache).

A dry run is the default: it re-hashes the GGUFs and optional checkpoint, checks the cached
archives, lists the package version's existing files anonymously, and prints every upload with
its size, SHA-256, source and target URL. Nothing is downloaded or sent. ``--apply``:

1. finds the token (``GITLAB_TOKEN`` or ``glab config get token``);
2. downloads any archive or source archive not cached, and verifies every file's size and
   SHA-256 against the manifest and ``pins.toml`` before anything is uploaded;
3. lists the files already in the package version: an identical file (same name and SHA-256) is
   skipped, a file of the same name with another SHA-256 refuses the whole run;
4. uploads the rest, ``manifest.json`` last, and checks the size and SHA-256 GitLab reports.

The token is sent only as the ``PRIVATE-TOKEN`` header and never printed, logged or written to
a file; every error message is redacted.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol
from urllib.parse import quote, urlencode, urlsplit

from model_artifacts.build import (
    DEFAULT_CACHE,
    PROJECT_DIR,
    BuildError,
    PinsError,
    Runner,
    fetch,
    load_pins,
    sha256_file,
    verify_file,
)
from model_artifacts.common import ArtifactError, cache_arg, exit_on_terminate
from model_artifacts.manifest import CheckpointArchive, FileEntry, ManifestError, load_manifest

HOST = "https://gitlab.mitre.org"
ALLOWED_HOSTS = ("gitlab.mitre.org",)  # internal GitLab only until the public release
PROJECT = "ifce/ebsim"
PACKAGE = "model-BUSTA-IFCE-Qwen3-0.6B"
VERSION = "v2"  # v1 holds the frozen schema 1 manifest
MANIFEST_NAME = "manifest.json"
SERVER_KINDS = ("server", "server-part")  # llama.cpp release assets, fetched from the release
_SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
UPLOAD_TIMEOUT = 3600  # seconds; a GGUF file is up to about 1.2 GB
LIST_TIMEOUT = 60
PER_PAGE = 100


class ReleaseError(ArtifactError):
    """The release cannot be planned, a file does not verify, or an upload failed."""


class Transport(Protocol):
    def put(self, url: str, path: Path, size: int, headers: dict[str, str]) -> tuple[int, str]:
        """PUT the file's bytes to ``url``; return the HTTP status and the response body."""
        ...

    def get(self, url: str, headers: dict[str, str]) -> tuple[int, str, dict[str, str]]:
        """GET ``url``; return the HTTP status, the body and the headers (lowercase names)."""
        ...


Fetcher = Callable[[str, Path, str, int | None], Path]


def default_fetcher(url: str, dest: Path, sha256: str, size: int | None) -> Path:
    """Download into the cache unless a verified copy is there; verify size and SHA-256."""
    return fetch(Runner(), url, dest, sha256, size)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: urllib would copy PRIVATE-TOKEN to the redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None  # urllib then raises HTTPError with the 3xx status


class UrllibTransport:
    """Streams files from disk with urllib (no extra dependency). Never follows a redirect."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(_NoRedirect())

    def _send(self, req: urllib.request.Request, timeout: float) -> tuple[int, str, dict[str, str]]:
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp.read().decode("utf-8", errors="replace"), headers
        except urllib.error.HTTPError as exc:
            headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            return exc.code, exc.read().decode("utf-8", errors="replace"), headers

    def put(self, url: str, path: Path, size: int, headers: dict[str, str]) -> tuple[int, str]:
        with open(path, "rb") as fh:
            req = urllib.request.Request(url, data=fh, method="PUT", headers=headers)
            status, body, _ = self._send(req, UPLOAD_TIMEOUT)
            return status, body

    def get(self, url: str, headers: dict[str, str]) -> tuple[int, str, dict[str, str]]:
        return self._send(urllib.request.Request(url, headers=headers), LIST_TIMEOUT)


@dataclass(frozen=True)
class Upload:
    name: str
    kind: str  # "server", "server-part", "license", "model", "checkpoint" or "manifest"
    url: str  # target in the package registry
    source: str  # where the bytes come from
    path: Path | None = None  # local copy, once it is available and verified
    size: int | None = None
    sha256: str | None = None


# ---- URLs ----


def _safe(part: str, what: str) -> str:
    if not isinstance(part, str) or not _SAFE.fullmatch(part):
        raise ReleaseError(f"{what} {part!r} may hold only letters, digits, '.', '_', '+', '-'")
    return part


def _check_host(host: str) -> None:
    parts = urlsplit(host)
    if parts.scheme != "https":
        raise ReleaseError(f"{host} is not an https URL")
    if parts.hostname not in ALLOWED_HOSTS:
        raise ReleaseError(
            f"uploads go only to the internal GitLab ({', '.join(ALLOWED_HOSTS)}),"
            f" not {parts.hostname}"
        )


def _api(host: str = HOST) -> str:
    _check_host(host)
    return f"{host.rstrip('/')}/api/v4/projects/{quote(PROJECT, safe='')}"


def package_url(host: str, project: str, package: str, version: str, filename: str) -> str:
    """The generic package registry URL of one file."""
    _check_host(host)
    return (
        f"{host.rstrip('/')}/api/v4/projects/{quote(project, safe='')}/packages/generic/"
        f"{_safe(package, 'package')}/{_safe(version, 'version')}/{_safe(filename, 'file name')}"
    )


def base_url(version: str = VERSION) -> str:
    """The one folder URL every manifest file name resolves against."""
    return package_url(HOST, PROJECT, PACKAGE, version, MANIFEST_NAME).rsplit("/", 1)[0]


# ---- plan (no network) ----


def license_name(tag: str) -> str:
    return f"llama.cpp-{tag}-LICENSE"


def source_archive(cache: Path, tag: str) -> Path:
    """Where ``build`` caches the pinned source archive."""
    return cache / tag / f"llama.cpp-{tag}-src.tar.gz"


def _verified(path: Path, sha256: str, size: int | None = None) -> bool:
    if not path.is_file():
        return False
    try:
        verify_file(path, sha256, size)
    except BuildError:
        return False
    return True


def extract_license(archive: Path, dest: Path) -> Path:
    """Copy ``<top>/LICENSE`` out of a verified llama.cpp source archive."""
    with tarfile.open(archive) as t:
        members = [m for m in t.getmembers() if m.isfile() and m.name.count("/") == 1]
        found = [m for m in members if m.name.split("/", 1)[1] == "LICENSE"]
        if len(found) != 1:
            raise ReleaseError(f"{archive.name} has no top-level LICENSE")
        fh = t.extractfile(found[0])
        assert fh is not None
        data = fh.read()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return dest


def plan(
    folder: Path,
    manifest_path: Path,
    pins_path: Path,
    cache: Path,
    version: str = VERSION,
    *,
    with_checkpoint: bool = False,
) -> list[Upload]:
    """Every upload in order: server archives (each followed by its parts), LICENSE, GGUF
    files, the optional checkpoint, then the manifest. Archive metadata must match ``pins.toml``.

    GGUF files, the checkpoint and the manifest are hashed here. Server archives and the LICENSE
    use a verified cached copy when there is one and are otherwise left for ``prepare`` to download.
    """
    try:
        manifest = load_manifest(manifest_path)
    except (ManifestError, OSError) as exc:
        raise ReleaseError(f"manifest {manifest_path} is not valid: {exc}") from exc
    try:
        pins = load_pins(pins_path)
    except (PinsError, OSError) as exc:
        raise ReleaseError(f"{pins_path}: {exc}") from exc
    lc = pins.llama_cpp
    if manifest.llama_cpp_tag != lc.tag:
        raise ReleaseError(f"manifest is llama.cpp {manifest.llama_cpp_tag}, pins.toml {lc.tag}")
    checkpoint = manifest.hf_checkpoint
    if with_checkpoint:
        if version in ("v1", "v2"):
            raise ReleaseError(
                "checkpoint releases require an explicit --package-version outside frozen v1 and v2"
            )
        pin = pins.hf_checkpoint
        if pin is None:
            raise ReleaseError("--with-checkpoint requires an [hf_checkpoint] pin")
        if checkpoint != CheckpointArchive(pin.asset, "tar.gz", pin.size, pin.sha256):
            raise ReleaseError(
                "the manifest's hf_checkpoint differs from pins.toml; rerun "
                "ma-finalize --with-checkpoint"
            )
    elif checkpoint is not None:
        raise ReleaseError(
            "the manifest has an hf_checkpoint; rerun ma-finalize without it or "
            "release with --with-checkpoint and a new --package-version"
        )
    pinned = {
        (a.asset, a.size, a.sha256, owner)
        for s in pins.servers
        for a, owner in ((s, None), *((p, s.asset) for p in s.parts))
    }
    by_name = {f.name: f for f in manifest.files}
    servers = [f for f in manifest.files if f.kind == "server"]
    owners = {p: f.name for f in servers for p in f.parts}
    archives = [f for f in manifest.files if f.kind in SERVER_KINDS]
    listed = {(f.name, f.size, f.sha256, owners.get(f.name)) for f in archives}
    if listed != pinned:
        raise ReleaseError(
            "the manifest's llama-server archives and parts differ from pins.toml:"
            f" {sorted({n for n, _, _, _ in listed ^ pinned})}; rerun ma-finalize"
        )
    # The listed order is the unpacking order, so it must be the pinned order too.
    pinned_order = {s.asset: [p.asset for p in s.parts] for s in pins.servers}
    reordered = [f.name for f in servers if f.parts != pinned_order[f.name]]
    if reordered:
        raise ReleaseError(
            f"{', '.join(reordered)} list their parts in another order than pins.toml (the"
            " listed order is the unpacking order); rerun ma-finalize"
        )

    def target(name: str) -> str:
        return package_url(HOST, PROJECT, PACKAGE, version, name)

    tag_cache = cache / lc.tag
    uploads = []
    # Each server (in manifest order) followed by its parts in their listed order.
    for f in (a for server in servers for a in (server, *(by_name[p] for p in server.parts))):
        dest = tag_cache / f.name
        uploads.append(
            Upload(
                name=f.name,
                kind=f.kind,
                url=target(f.name),
                source=f"{lc.release_url}/{f.name}",
                path=dest if _verified(dest, f.sha256, f.size) else None,
                size=f.size,
                sha256=f.sha256,
            )
        )
    lic = Upload(
        name=license_name(lc.tag),
        kind="license",
        url=target(license_name(lc.tag)),
        source=f"LICENSE in {lc.source_url}",
    )
    src = source_archive(cache, lc.tag)
    if _verified(src, lc.source_sha256):
        lic = _license_from(src, tag_cache, lic)
    uploads.append(lic)
    local_files: list[tuple[FileEntry | CheckpointArchive, str]] = [
        (f, "model") for f in manifest.files if f.kind == "model"
    ]
    if checkpoint is not None:
        local_files.append((checkpoint, "checkpoint"))
    for f, kind in local_files:
        path = folder / f.name
        try:
            verify_file(path, f.sha256, f.size)
        except (BuildError, OSError) as exc:
            raise ReleaseError(str(exc)) from exc
        uploads.append(Upload(f.name, kind, target(f.name), str(path), path, f.size, f.sha256))
    uploads.append(
        Upload(
            MANIFEST_NAME,
            "manifest",
            target(MANIFEST_NAME),
            str(manifest_path),
            manifest_path,
            manifest_path.stat().st_size,
            sha256_file(manifest_path),
        )
    )
    return uploads


def _license_from(src: Path, tag_cache: Path, lic: Upload) -> Upload:
    path = extract_license(src, tag_cache / lic.name)
    return replace(lic, path=path, size=path.stat().st_size, sha256=sha256_file(path))


def prepare(uploads: list[Upload], pins_path: Path, cache: Path, fetcher: Fetcher) -> list[Upload]:
    """Every upload with a local, just-verified file; downloads what is not cached."""
    lc = load_pins(pins_path).llama_cpp
    ready = []
    for u in uploads:
        try:
            if u.kind in SERVER_KINDS and u.path is None:
                assert u.sha256 is not None
                u = replace(u, path=fetcher(u.source, cache / lc.tag / u.name, u.sha256, u.size))
            elif u.kind == "license" and u.path is None:
                src = fetcher(lc.source_url, source_archive(cache, lc.tag), lc.source_sha256, None)
                verify_file(src, lc.source_sha256)
                u = _license_from(src, cache / lc.tag, u)
            assert u.path is not None and u.sha256 is not None
            verify_file(u.path, u.sha256, u.size)
        except (BuildError, OSError) as exc:
            raise ReleaseError(f"{u.name} does not verify, nothing was uploaded: {exc}") from exc
        ready.append(u)
    return ready


# ---- the package version already in the registry ----


MAX_PAGES = 1000


def _get_pages(transport: Transport, url: str, headers: dict[str, str]) -> list[dict]:
    """Every item of a paged GitLab listing.

    Follows ``X-Next-Page`` (empty on the last page); without that header, a page shorter than
    ``PER_PAGE`` is the last one.
    """
    items: list[dict] = []
    page = 1
    for _ in range(MAX_PAGES):
        sep = "&" if "?" in url else "?"
        status, body, resp_headers = transport.get(
            f"{url}{sep}{urlencode({'per_page': PER_PAGE, 'page': page})}", headers
        )
        if status != 200:
            raise ReleaseError(f"cannot list the package registry: HTTP {status}: {body[:200]}")
        try:
            chunk = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ReleaseError(f"the package registry answered with no JSON: {exc}") from exc
        if not isinstance(chunk, list):
            raise ReleaseError("the package registry answered with no list")
        items.extend(chunk)
        if "x-next-page" in resp_headers:
            following = resp_headers["x-next-page"].strip()
            if not following:
                return items
            page = int(following)
        elif len(chunk) < PER_PAGE:
            return items
        else:
            page += 1
    raise ReleaseError(f"the package registry listing has more than {MAX_PAGES} pages")


def existing_files(transport: Transport, version: str, token: str | None) -> dict[str, set[str]]:
    """File name -> SHA-256 values already stored in the package version (empty if none)."""
    headers = {"PRIVATE-TOKEN": token} if token else {}
    query = urlencode(
        {"package_type": "generic", "package_name": PACKAGE, "package_version": version}
    )
    found: dict[str, set[str]] = {}
    for p in _get_pages(transport, f"{_api()}/packages?{query}", headers):
        # The exact match also guards against a GitLab that ignores the version filter.
        if p.get("name") != PACKAGE or p.get("version") != version:
            continue
        for f in _get_pages(transport, f"{_api()}/packages/{p['id']}/package_files", headers):
            found.setdefault(f["file_name"], set()).add(f.get("file_sha256") or "unknown")
    return found


def action(u: Upload, existing: dict[str, set[str]] | None) -> str:
    """``upload``, ``skip`` (identical file stored), ``conflict`` or ``unknown``."""
    if existing is None or u.name not in existing:
        return "upload"
    if u.sha256 is None:
        return "unknown"
    return "skip" if existing[u.name] == {u.sha256} else "conflict"


def conflicts(uploads: list[Upload], existing: dict[str, set[str]]) -> list[str]:
    return [u.name for u in uploads if action(u, existing) == "conflict"]


# ---- output ----


def describe(uploads: list[Upload], apply: bool, existing: dict[str, set[str]] | None) -> str:
    head = (
        "APPLY: uploading to the internal GitLab package registry."
        if apply
        else "DRY RUN: nothing is downloaded or uploaded. Run again with --apply to upload."
    )
    if existing is None:
        state = "existing files: not checked (the registry could not be listed)"
    elif existing:
        state = f"existing files: {len(existing)} already in this package version"
    else:
        state = "existing files: none (new package version)"
    total = sum(u.size or 0 for u in uploads)
    lines = [head, f"base URL: {uploads[0].url.rsplit('/', 1)[0]}", state]
    labels = {
        "upload": "upload",
        "skip": "skip (identical file already stored)",
        "conflict": "CONFLICT: stored with a different SHA-256, refused",
        "unknown": "stored already; compared once the file is downloaded",
    }
    for u in uploads:
        size = f"size {u.size} bytes" if u.size is not None else "size known after download"
        sha = f"sha256 {u.sha256}" if u.sha256 else "sha256 known after download"
        if u.kind in (*SERVER_KINDS, "license"):
            origin = "cached, verified" if u.path else "downloaded and verified on --apply"
            src = f"    from {u.source} ({origin})"
        else:
            src = f"    from {u.source}"
        lines += [
            f"  {u.name} [{u.kind}]: {labels[action(u, existing)]}",
            f"    {size}, {sha}",
            src,
            f"    -> {u.url}",
        ]
    lines.append(f"{len(uploads)} files, {total} bytes known")
    return "\n".join(lines)


# ---- token ----


def glab_token() -> str | None:
    """The token glab stores for the internal GitLab, or None."""
    host = urlsplit(HOST).hostname
    try:
        r = subprocess.run(
            ["glab", "config", "get", "token", "--host", host],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    token = r.stdout.strip() if r.returncode == 0 else ""
    return token or None


def find_token() -> str | None:
    return os.environ.get("GITLAB_TOKEN") or glab_token()


# ---- upload ----


def upload(u: Upload, token: str, transport: Transport) -> None:
    assert u.path is not None and u.size is not None
    headers = {
        "PRIVATE-TOKEN": token,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(u.size),
    }
    status, body = transport.put(f"{u.url}?select=package_file", u.path, u.size, headers)
    if status not in (200, 201):
        raise ReleaseError(f"upload of {u.name} failed: HTTP {status}: {body[:300]}")
    try:
        stored = json.loads(body)
    except json.JSONDecodeError:
        stored = {}
    if stored.get("size") not in (None, u.size):
        raise ReleaseError(f"GitLab stored {u.name} with size {stored['size']}, sent {u.size}")
    sha = stored.get("file_sha256")
    if sha is not None and sha != u.sha256:
        raise ReleaseError(f"GitLab stored {u.name} with SHA-256 {sha}, sent {u.sha256}")
    checked = "size and SHA-256 checked" if sha else "GitLab reported no SHA-256"
    print(f"uploaded {u.name} ({checked})", flush=True)


# ---- command ----


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="ma-release",
        description="Upload the listed files, optional checkpoint, llama.cpp's LICENSE and"
        " manifest.json to the internal GitLab registry (dry run unless --apply).",
    )
    p.add_argument(
        "--folder",
        type=Path,
        default=PROJECT_DIR / "out",
        help="folder with the GGUFs, optional checkpoint and manifest.json (default: %(default)s)",
    )
    p.add_argument("--manifest", type=Path, default=None, help="default: FOLDER/manifest.json")
    p.add_argument("--pins", type=Path, default=PROJECT_DIR / "pins.toml")
    p.add_argument(
        "--with-checkpoint",
        action="store_true",
        help="include the pinned checkpoint in a new version",
    )
    p.add_argument(
        "--cache",
        type=Path,
        default=DEFAULT_CACHE,
        help="download cache for the llama.cpp archives (default: %(default)s)",
    )
    p.add_argument(
        "--package-version",
        default=VERSION,
        help="package version (default: %(default)s); a checkpoint requires a new version",
    )
    p.add_argument("--apply", action="store_true", help="download, verify and upload for real")
    ns = p.parse_args(argv)
    ns.manifest = ns.manifest or ns.folder / MANIFEST_NAME
    ns.cache = cache_arg(p, ns.cache)
    return ns


def _redact(text: str, token: str | None) -> str:
    return text.replace(token, "[token]") if token else text


def main(
    argv: list[str] | None = None,
    transport: Transport | None = None,
    fetcher: Fetcher | None = None,
) -> int:
    ns = parse_args(argv)
    transport = transport or UrllibTransport()
    token = None
    try:
        folder = ns.folder.expanduser().resolve()
        pins = ns.pins.expanduser().resolve()
        cache = ns.cache
        uploads = plan(
            folder,
            ns.manifest.expanduser().resolve(),
            pins,
            cache,
            ns.package_version,
            with_checkpoint=ns.with_checkpoint,
        )
        if not ns.apply:
            try:
                existing = existing_files(transport, ns.package_version, None)
            except (ReleaseError, OSError):
                existing = None
            print(describe(uploads, False, existing), flush=True)
            refused = conflicts(uploads, existing or {})
            if refused:
                raise ReleaseError(f"would refuse to overwrite {', '.join(refused)}")
            return 0
        token = find_token()
        if not token:
            raise ReleaseError(
                "no token: set GITLAB_TOKEN or log in with glab for gitlab.mitre.org"
            )
        uploads = prepare(uploads, pins, cache, fetcher or default_fetcher)
        existing = existing_files(transport, ns.package_version, token)
        print(describe(uploads, True, existing), flush=True)
        refused = conflicts(uploads, existing)
        if refused:
            raise ReleaseError(
                f"{', '.join(refused)} already stored in {PACKAGE}/{ns.package_version} with a"
                " different SHA-256; refusing to overwrite (use a new --package-version)"
            )
        with ExitStack() as scratch:
            # Bind the checkpoint PUT to verified bytes even if staging changes during upload.
            for i, u in enumerate(uploads):
                if u.kind == "checkpoint" and action(u, existing) == "upload":
                    assert u.path is not None and u.sha256 is not None
                    private_dir = scratch.enter_context(
                        tempfile.TemporaryDirectory(prefix="ma-release-")
                    )
                    snapshot = Path(private_dir) / u.name
                    shutil.copyfile(u.path, snapshot)
                    verify_file(snapshot, u.sha256, u.size)
                    uploads[i] = replace(u, path=snapshot)
                    break
            for u in uploads:
                if action(u, existing) == "skip":
                    print(f"skip {u.name} (identical file already stored)", flush=True)
                else:
                    upload(u, token, transport)
    except Exception as exc:
        # Every message is redacted: an exception could in principle carry request headers.
        print(f"release: error: {_redact(str(exc), token)}", file=sys.stderr)
        return 2
    print(f"done: {len(uploads)} files under {uploads[0].url.rsplit('/', 1)[0]}")
    return 0


def cli() -> None:
    """The console-script entry point: SIGTERM releases the locks, then ``main``."""
    exit_on_terminate()
    sys.exit(main())


if __name__ == "__main__":
    cli()
