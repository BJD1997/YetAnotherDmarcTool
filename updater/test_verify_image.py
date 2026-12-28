import subprocess

import pytest

import verify_image
from verify_image import UnverifiedImage, verify


def _cosign(monkeypatch, code, stderr=""):
    commands = []

    def run(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, code, stdout="", stderr=stderr)

    monkeypatch.setattr(verify_image.subprocess, "run", run)
    return commands


def test_asks_for_our_release_workflow_and_exactly_this_version(monkeypatch):
    commands = _cosign(monkeypatch, 0)
    verify("ghcr.io/x/app@sha256:abc", "v0.4.0")
    command = commands[0]
    assert command[command.index("--certificate-identity") + 1] == (
        "https://github.com/BJD1997/YetAnotherDmarcTool/.github/workflows/release.yml@refs/tags/v0.4.0"
    )
    assert command[-1] == "ghcr.io/x/app@sha256:abc"


def test_refuses_what_cosign_refuses(monkeypatch):
    _cosign(monkeypatch, 1, "Error: x\nno matching attestations")
    with pytest.raises(UnverifiedImage, match="no matching attestations"):
        verify("ghcr.io/x/app:v0.4.0", "v0.4.0")


def test_refuses_when_the_check_cannot_run(monkeypatch):
    def missing(*_args, **_kwargs):
        raise FileNotFoundError("cosign")

    monkeypatch.setattr(verify_image.subprocess, "run", missing)
    with pytest.raises(UnverifiedImage, match="couldn't check"):
        verify("ghcr.io/x/app:v0.4.0", "v0.4.0")
