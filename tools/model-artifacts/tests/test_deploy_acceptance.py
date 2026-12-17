import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "docs/deploy/acceptance.sh"


@pytest.fixture
def acceptance(tmp_path):
    scratch = tmp_path / "scratch"
    scratch.mkdir(mode=0o700)
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\nprintf "%s\\n" "curl stub reached" >&2\nexit 68\n')
    curl.chmod(0o700)
    env = {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "SCRATCH": str(scratch.resolve()),
        "MODEL": "embedding-test",
        "BASE": "http://127.0.0.1:18081/v1",
    }
    return scratch, env


def run(acceptance, *args):
    _, env = acceptance
    return subprocess.run(
        ["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize(
    ("base", "allowed"),
    [
        ("https://example.invalid/v1", ""),
        ("http://example.invalid/v1", "1"),
        ("https://user@example.invalid/v1", "1"),
    ],
)
def test_refuses_unapproved_or_invalid_remote_base_before_curl(acceptance, base, allowed):
    _, env = acceptance
    env.update(BASE=base, EBSIM_ALLOW_REMOTE_HTTPS=allowed)
    result = run(acceptance, "smoke")
    assert result.returncode == 2
    assert "BASE" in result.stderr
    assert "curl stub reached" not in result.stderr


@pytest.mark.parametrize(
    "base",
    ["http://localhost:18081/v1", "http://[::1]:18081/v1", "https://example.invalid/v1"],
)
def test_reaches_curl_for_loopback_or_approved_https(acceptance, base):
    _, env = acceptance
    env["BASE"] = base
    if base.startswith("https:"):
        env["EBSIM_ALLOW_REMOTE_HTTPS"] = "1"
    result = run(acceptance, "smoke")
    assert result.returncode == 68
    assert "curl stub reached" in result.stderr


def test_refuses_invalid_key_without_echoing_it(acceptance):
    scratch, env = acceptance
    env["EBSIM_API_KEY"] = "private fixture"
    result = run(acceptance, "smoke")
    assert result.returncode == 2
    assert "EBSIM_API_KEY" in result.stderr
    assert env["EBSIM_API_KEY"] not in result.stderr
    assert "curl stub reached" not in result.stderr
    assert not (scratch / "key-patterns").exists()


@pytest.mark.parametrize(
    ("timeout", "key", "expected"),
    [(None, "", "600"), ("1800", "", "1800"), ("1800", "private-fixture", "1800")],
)
def test_direct_http_timeout_reaches_curl(acceptance, tmp_path, timeout, key, expected):
    scratch, env = acceptance
    env["EBSIM_API_KEY"] = key
    if timeout is not None:
        env["EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS"] = timeout
    (tmp_path / "curl").write_text('#!/bin/sh\nprintf "%s\\n" "$@" >&2\nexit 68\n')
    payload = scratch / "payload.txt"
    payload.write_text("int identity(int value) { return value; }")
    result = run(acceptance, "direct", str(payload), str(scratch / "response.json"))
    assert result.returncode == 68
    assert f"--max-time\n{expected}\n" in result.stderr


@pytest.mark.parametrize(
    ("command", "key"), [("smoke", ""), ("smoke", "test-token"), ("reject_over", "test-token")]
)
@pytest.mark.parametrize("timeout", ["0", "next"])
def test_refuses_invalid_http_timeout_before_curl(acceptance, timeout, command, key):
    scratch, env = acceptance
    env["EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS"] = timeout
    env["EBSIM_API_KEY"] = key
    args = []
    if command == "reject_over":
        payload = scratch / "payload.txt"
        payload.write_text("test payload")
        args = [str(payload)]
    result = run(acceptance, command, *args)
    assert result.returncode == 2
    assert result.stderr.splitlines() == [
        "EBSIM_ACCEPTANCE_HTTP_TIMEOUT_SECONDS must be a positive integer"
    ]


@pytest.mark.parametrize(
    "base",
    [
        "http://127.0.0.1:18081/v1",
        "http://localhost:18081/v1",
        "http://[::1]:18081/v1",
        "https://example.invalid/v1",
    ],
)
@pytest.mark.parametrize("key", ["", "test-token"])
def test_http_proxy_bypass_is_limited_to_loopback(acceptance, tmp_path, base, key):
    scratch, env = acceptance
    env.update(
        BASE=base,
        EBSIM_ALLOW_REMOTE_HTTPS="1",
        EBSIM_API_KEY=key,
        http_proxy="http://proxy.invalid:8080",
        https_proxy="http://proxy.invalid:8080",
        NO_PROXY="example.invalid",
    )
    (tmp_path / "curl").write_text('#!/bin/sh\nprintf "%s\\n" "$@" >&2\nexit 68\n')
    payload = scratch / "payload.txt"
    payload.write_text("test payload")
    result = run(acceptance, "direct", str(payload), str(scratch / "response.json"))
    assert result.returncode == 68
    args = result.stderr.splitlines()
    if base == "https://example.invalid/v1":
        assert "--noproxy" not in args
    else:
        assert args[args.index("--noproxy") + 1] == "127.0.0.1,localhost,::1"
    assert "test-token" not in args


def test_scan_skips_only_a_recorded_keyless_run(acceptance):
    scratch, _ = acceptance
    (scratch / "keyless-run").write_text("keyless\n")
    result = run(acceptance, "scan")
    assert result.returncode == 0
    assert "keyless" in result.stdout


def test_scan_without_patterns_or_keyless_record_refuses(acceptance):
    scratch, _ = acceptance
    (scratch / "retained").mkdir()
    (scratch / "retained" / "log").write_text("diagnostics\n")
    result = run(acceptance, "scan")
    assert result.returncode == 2
    assert "key-patterns" in result.stderr


def test_scan_with_key_requires_patterns(acceptance):
    _, env = acceptance
    env["EBSIM_API_KEY"] = "private-fixture"
    result = run(acceptance, "scan")
    assert result.returncode == 2
    assert "key-patterns" in result.stderr


def test_scan_reports_key_match_without_echoing_it(acceptance):
    scratch, _ = acceptance
    (scratch / "key-patterns").write_text("private-fixture\n")
    (scratch / "retained").mkdir()
    (scratch / "retained" / "log").write_text("private-fixture\n")
    result = run(acceptance, "scan")
    assert result.returncode == 1
    assert "key" in result.stderr
    assert "private-fixture" not in result.stderr


def test_refuses_invalid_scratch_with_reason(acceptance):
    scratch, _ = acceptance
    scratch.chmod(0o755)
    result = run(acceptance, "scan")
    assert result.returncode == 2
    assert "SCRATCH" in result.stderr


def test_assert_failure_prints_a_reason(acceptance):
    scratch, _ = acceptance
    evidence = scratch / "evidence.json"
    evidence.write_text("false\n")
    result = run(acceptance, "assert", ".", str(evidence))
    assert result.returncode == 1
    assert "Assertion failed" in result.stderr


def test_cleanup_refuses_unrecognized_directory(acceptance):
    scratch, env = acceptance
    env["TMPDIR"] = str(scratch.parent)
    result = run(acceptance, "cleanup")
    assert result.returncode == 2
    assert "cleanup" in result.stderr and "SCRATCH" in result.stderr
    assert scratch.is_dir()


def test_cleanup_removes_named_acceptance_directory(acceptance):
    scratch, env = acceptance
    named = scratch.with_name("ebsim-acceptance.ABCDEFGHIJ")
    scratch.rename(named)
    env.update(TMPDIR=str(named.parent), SCRATCH=str(named))
    assert run(acceptance, "cleanup").returncode == 0
    assert not named.exists()
