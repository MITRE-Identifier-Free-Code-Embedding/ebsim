"""Exercise headless identity regressions against a built extension zip."""

import argparse
import json
import os
import subprocess
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class EmbeddingStub(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/v1/models":
            self.server.discoveries += 1
            name = "verified-model" if self.server.discoveries == 1 else "another-model"
            self.send_json({"data": [{"id": name}]})
        elif self.path == "/props":
            self.send_json({"default_generation_settings": {"n_ctx": 32768}})
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/v1/embeddings":
            self.send_error(404)
            return
        if self.server.embedding_failure:
            self.send_error(503, "fixture response body")
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.models.append(body["model"])
        inputs = body["input"]
        count = len(inputs) if isinstance(inputs, list) else 1
        self.send_json(
            {"data": [{"index": i, "embedding": [1, 0, 0, 0]} for i in range(count)]}
        )

    def send_json(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        pass


def write_manifest(path):
    model_id = "BUSTA-IFCE-Qwen3-0.6B"
    model_file = f"{model_id}-Q8_0.gguf"
    manifest = {
        "schema_version": 1,
        "model": {
            "id": model_id,
            "dimension": 4,
            "pooling": "last",
            "normalize": True,
            "context_length": 32768,
        },
        "llama_cpp_tag": "b12651",
        "gguf_version": "0.19.0",
        "default_model_file": model_file,
        "files": [
            {
                "name": model_file,
                "kind": "model",
                "format": "gguf",
                "quant": "Q8_0",
                "size": 1,
                "sha256": "0" * 64,
            }
        ],
        "fingerprint": {
            "probes": [f"int probe_{i}(void) {{ return {i}; }}" for i in range(16)],
            "vectors": [[1, 0, 0, 0] for _ in range(16)],
            "threshold": 0.995,
        },
    }
    path.write_text(json.dumps(manifest), encoding="utf-8")


def check(ghidra, extension, binary, root, server):
    properties = dict(
        line.split("=", 1)
        for line in (ghidra / "Ghidra/application.properties").read_text().splitlines()
        if line.startswith("application.") and "=" in line
    )
    version = properties["application.version"]
    release = properties["application.release.name"]
    settings = root / "settings"
    extensions = settings / f"fixture-ghidra/ghidra_{version}_{release}/Extensions"
    with zipfile.ZipFile(extension) as archive:
        archive.extractall(extensions)
    scripts = extensions / "BSimEmbedding/ghidra_scripts"
    project = root / "project"
    project.mkdir()
    home = root / "home"
    home.mkdir()
    manifest = root / "manifest.json"
    write_manifest(manifest)
    test_scripts = root / "test-scripts"
    test_scripts.mkdir()
    env = os.environ | {"JDK_JAVA_OPTIONS": f"-Duser.home={home} -Duser.name=fixture"}

    def run(*args, manifest_path=manifest):
        run_env = env | {
            "GHIDRA_HEADLESS_JAVA_OPTIONS": (
                f"-Dapplication.settingsdir={settings} "
                f"-Dghidra.bsim.embedding.fingerprintManifest={manifest_path}"
            )
        }
        return subprocess.run(
            [
                ghidra / "support/analyzeHeadless",
                project,
                "fixture",
                "-scriptPath",
                f"{scripts};{test_scripts}",
                *args,
            ],
            env=run_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=120,
            check=False,
        )

    failures = []
    existing = root / "existing-output.jsonl"
    existing.write_bytes(b"keep this output\n")
    missing = root / "missing-parent/new-output.jsonl"
    requires_apply = "rebuild-vectors requires --apply"
    for output, flags, message in [
        (existing, [], requires_apply),
        (missing, ["--only-differing", "--apply=false"], requires_apply),
        (existing, ["--apply=maybe"], "--apply must be a boolean flag, not maybe"),
    ]:
        refusal = run(
            "-preScript",
            "EmbeddingBsimHeadless.java",
            "--command",
            "rebuild-vectors",
            "--db",
            root / "absent-db",
            "--output",
            output,
            *flags,
        )
        if f'"message":"{message}"' not in refusal.stdout:
            failures.append(
                f"Missing structured refusal for {output.name}\n{refusal.stdout}"
            )
    if existing.read_bytes() != b"keep this output\n":
        failures.append("Rebuild refusal overwrote the existing output")
    if missing.parent.exists():
        failures.append("Rebuild refusal created the output parent")

    for option in [
        "--model=remote",
        "--dimension=4",
        "--allow-custom-model",
        "--api-key-env=MY_KEY",
    ]:
        flag = option.split("=")[0]
        target = root / "refused-builtin"
        output = root / "builtin-refusal.jsonl"
        refusal = run(
            "-preScript",
            "EmbeddingBsimHeadless.java",
            "--command",
            "configure-db",
            "--db",
            target,
            "--engine",
            "builtin",
            "--output",
            output,
            option,
        )
        expected = f"--engine builtin cannot be combined with {flag}"
        if (
            not output.exists()
            or json.loads(output.read_text()).get("message") != expected
            or target.exists()
        ):
            failures.append(
                f"Missing configure-db refusal for {flag}\n{refusal.stdout}"
            )

    db = root / "db"
    db.mkdir()
    config = db / "embedding-bsim.properties"
    original = f"version=1\nserverAddress=http://127.0.0.1:{server.server_port}\nmodelId=\ndimension=4\n"
    config.write_text(original, encoding="utf-8")
    output = root / "search.jsonl"
    search = run(
        "-import",
        binary,
        "-postScript",
        "EmbeddingBsimHeadless.java",
        "--command",
        "search-program",
        "--db",
        db,
        "--output",
        output,
    )
    records = (
        [json.loads(line) for line in output.read_text().splitlines()]
        if output.exists()
        else []
    )
    summaries = [record for record in records if record["recordType"] == "summary"]
    if not summaries or search.returncode:
        failures.append(f"Headless search did not finish\n{search.stdout}")
    elif summaries[0]["identity"]["server"]["verdict"] != "published":
        failures.append(
            f"Headless search did not report the cached published verdict: {summaries}"
        )
    elif summaries[0]["queryCount"] == 0:
        failures.append("The test binary yielded no queries")
    if (
        server.discoveries != 1
        or set(server.models) != {"verified-model"}
        or len(server.models) < 3
    ):
        failures.append(
            f"Discovery, fingerprint, and query model requests: {server.discoveries}, {server.models}"
        )
    if config.read_text(encoding="utf-8") != original:
        failures.append("Headless search changed the blank model configuration")

    # Suggest-names reports its own search check: a missing manifest leaves no cached
    # result, so the summary must carry the search's own warning, not "not-checked".
    names_db = root / "names-db"
    names_db.mkdir()
    (names_db / "embedding-bsim.properties").write_text(
        f"version=1\nserverAddress=http://127.0.0.1:{server.server_port}\n"
        "modelId=verified-model\ndimension=4\n",
        encoding="utf-8",
    )
    names_output = root / "suggest-names.jsonl"
    names = run(
        "-process",
        binary.name,
        "-noanalysis",
        "-postScript",
        "EmbeddingBsimHeadless.java",
        "--command",
        "suggest-names",
        "--db",
        names_db,
        "--output",
        names_output,
        "--min-binary-tokens",
        "0",
        "--overwrite-existing-names",
        manifest_path=root / "absent-manifest.json",
    )
    names_records = (
        [json.loads(line) for line in names_output.read_text().splitlines()]
        if names_output.exists()
        else []
    )
    names_summaries = [r for r in names_records if r["recordType"] == "summary"]
    if not names_summaries or names.returncode:
        failures.append(f"Headless suggest-names did not finish\n{names.stdout}")
    else:
        names_server = names_summaries[0]["identity"]["server"]
        if names_summaries[0].get("scannedFunctions", 0) == 0:
            failures.append(f"Suggest-names searched nothing: {names_summaries}")
        elif names_server[
            "verdict"
        ] != "check-failed" or "no usable fingerprint manifest" not in (
            names_server["message"] or ""
        ):
            failures.append(
                f"Suggest-names did not report its own missing-manifest check: {names_server}"
            )

    server.embedding_failure = True
    error_output = root / "search-error.jsonl"
    app_log = root / "search-error.log"
    edit_script = test_scripts / "EditBeforeSearch.java"
    edited_path = "/ebsim-abort-fixture"
    edit_marker = "EBSIM_EARLIER_EDIT_SUCCEEDED"
    edit_script.write_text(
        "import ghidra.app.script.GhidraScript;\n"
        "public class EditBeforeSearch extends GhidraScript {\n"
        "    public void run() {\n"
        f'        currentProgram.setExecutablePath("{edited_path}");\n'
        f'        if (!"{edited_path}".equals(currentProgram.getExecutablePath())) {{\n'
        '            throw new IllegalStateException("Could not edit the executable path");\n'
        "        }\n"
        f'        println("{edit_marker}");\n'
        "    }\n"
        "}\n"
    )
    sentinel = test_scripts / "LaterSearchScript.java"
    later_script_marker = "EBSIM_LATER_SCRIPT_RAN"
    sentinel.write_text(
        "import ghidra.app.script.GhidraScript;\n"
        "public class LaterSearchScript extends GhidraScript {\n"
        "    public void run() { "
        f'println("{later_script_marker} " + currentProgram.getExecutablePath()); }}\n'
        "}\n"
    )
    unavailable = run(
        "-process",
        binary.name,
        "-noanalysis",
        "-log",
        app_log,
        "-postScript",
        edit_script.name,
        "-postScript",
        "EmbeddingBsimHeadless.java",
        "--command",
        "search-program",
        "--db",
        names_db,
        "--output",
        error_output,
        "-postScript",
        sentinel.name,
        manifest_path=root / "absent-manifest.json",
    )
    errors = (
        [json.loads(line) for line in error_output.read_text().splitlines()]
        if error_output.exists()
        else []
    )
    message = (
        "Could not embed the search query using the embedding server at "
        f"http://127.0.0.1:{server.server_port}/v1/embeddings (HTTP 503). "
        "Reverse Search over stored functions still works."
    )
    if (
        [record["recordType"] for record in errors] != ["error"]
        or errors[0]["message"] != message
        or unavailable.stdout.count(message) != 1
        or "fixture response body" in unavailable.stdout
        or "at ghidra.features.bsim.embedding." in unavailable.stdout
    ):
        failures.append(
            f"Headless search did not report one safe error\n{unavailable.stdout}"
        )
    if (
        not app_log.exists()
        or "at ghidra.features.bsim.embedding." not in app_log.read_text()
    ):
        failures.append("The Ghidra log did not retain the failed search stack trace")
    if later_script_marker in unavailable.stdout:
        failures.append("A later headless script ran after search-program failed")
    if edit_marker not in unavailable.stdout:
        failures.append(
            f"The script before search did not verify its edit\n{unavailable.stdout}"
        )
    # Reopen the program to prove the sentinel is runnable and check what Ghidra saved.
    control = run(
        "-process",
        binary.name,
        "-noanalysis",
        "-postScript",
        sentinel.name,
    )
    if control.returncode != 0 or later_script_marker not in control.stdout:
        failures.append(f"Could not run the continuation control\n{control.stdout}")
    elif f"{later_script_marker} {edited_path}" not in control.stdout:
        failures.append(
            f"ABORT did not preserve the earlier script's edit\n{control.stdout}"
        )

    if failures:
        raise AssertionError("\n".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ghidra", type=Path)
    parser.add_argument("extension", type=Path)
    parser.add_argument(
        "binary", type=Path, help="Small native binary with analyzable functions"
    )
    args = parser.parse_args()
    with (
        tempfile.TemporaryDirectory(prefix="ebsim-identity-") as directory,
        ThreadingHTTPServer(("127.0.0.1", 0), EmbeddingStub) as server,
    ):
        server.discoveries, server.models = 0, []
        server.embedding_failure = False
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            check(args.ghidra, args.extension, args.binary, Path(directory), server)
        finally:
            server.shutdown()
            worker.join()
    print(
        "Headless rebuild refusal, search model reuse, search failure and suggest-names passed"
    )


if __name__ == "__main__":
    main()
