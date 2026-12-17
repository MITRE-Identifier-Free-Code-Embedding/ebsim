import gzip
import hashlib
import io
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(sys.platform == "win32", reason="the documented packer uses POSIX open flags")
@pytest.mark.parametrize("replacement", ["symlink", "directory"])
def test_documented_packer_refuses_replaced_source_at_open(tmp_path, monkeypatch, replacement):
    readme = Path(__file__).resolve().parents[1] / "README.md"
    packer = next(
        block
        for block in readme.read_text("utf-8").split("```python\n")[1:]
        if block.startswith("import gzip")
    ).split("```", 1)[0]
    license_file = tmp_path / "LICENSE"
    license_file.write_bytes(b"fixture license")
    packer = packer.replace(
        "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
        hashlib.sha256(license_file.read_bytes()).hexdigest(),
    )
    checkpoint = tmp_path / "checkpoint"
    checkpoint.mkdir()
    (checkpoint / "1_Pooling").mkdir()
    (checkpoint / "2_Normalize").mkdir()
    for name in (
        "1_Pooling/config.json",
        "added_tokens.json",
        "config.json",
        "config_sentence_transformers.json",
        "merges.txt",
        "model.safetensors",
        "modules.json",
        "sentence_bert_config.json",
        "special_tokens_map.json",
        "tokenizer.json",
        "tokenizer_config.json",
        "vocab.json",
    ):
        (checkpoint / name).write_bytes(b"fixture")
    victim = checkpoint / "1_Pooling/config.json"
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside the allowlist")
    gzip_file = gzip.GzipFile

    def swap_then_compress(*args, **kwargs):
        victim.unlink()
        if replacement == "symlink":
            victim.symlink_to(outside)
        else:
            victim.mkdir()
        return gzip_file(*args, **kwargs)

    monkeypatch.setattr(gzip, "GzipFile", swap_then_compress)
    monkeypatch.setattr(sys, "argv", ["pack.py", str(checkpoint), str(license_file)])
    with io.TextIOWrapper(io.BytesIO(), encoding="utf-8") as stdout, monkeypatch.context() as m:
        m.setattr(sys, "stdout", stdout)
        with pytest.raises(SystemExit, match=r"Expected a regular file: .*config\.json"):
            exec(compile(packer, str(readme), "exec"), {})
