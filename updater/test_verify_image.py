import io
import subprocess

import pytest

import verify_image
from verify_image import UnverifiedImage, pinned, verify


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


def _registry(monkeypatch, digest):
    asked = []

    def urlopen(request, timeout):
        asked.append(request if isinstance(request, str) else (request.method, request.full_url, request.headers["Authorization"]))
        response = io.BytesIO(b'{"token": "t"}')
        response.headers = {"Docker-Content-Digest": digest}
        return response

    monkeypatch.setattr(verify_image.urllib.request, "urlopen", urlopen)
    return asked


def test_pinned_is_the_digest_behind_the_tag(monkeypatch):
    digest = "sha256:" + "a" * 64
    asked = _registry(monkeypatch, digest)
    assert pinned("ghcr.io/x/app", "v0.4.0") == f"ghcr.io/x/app@{digest}"
    assert asked == [
        "https://ghcr.io/token?service=ghcr.io&scope=repository:x/app:pull",
        ("HEAD", "https://ghcr.io/v2/x/app/manifests/v0.4.0", "Bearer t"),
    ]


@pytest.mark.parametrize("digest", [None, "", "sha256:short"])
def test_no_digest_means_no_update(monkeypatch, digest):
    _registry(monkeypatch, digest)
    with pytest.raises(UnverifiedImage, match="no digest"):
        pinned("ghcr.io/x/app", "v0.4.0")


def test_a_registry_that_cannot_be_reached_means_no_update(monkeypatch):
    def down(*_args, **_kwargs):
        raise OSError("no route")

    monkeypatch.setattr(verify_image.urllib.request, "urlopen", down)
    with pytest.raises(UnverifiedImage, match="couldn't look up"):
        pinned("ghcr.io/x/app", "v0.4.0")
