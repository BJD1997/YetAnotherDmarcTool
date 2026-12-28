"""Run with: python3 -m pytest updater/test_server.py"""

import json
import subprocess

import pytest

import server
import verify_image
from server import check_requested_version, set_env_var


@pytest.mark.parametrize(
    ("requested", "running"),
    [
        ("v0.1.6", "v0.1.5"),
        ("v0.1.5", "v0.1.5-rc3"),
        ("v0.1.5-rc1", "v0.1.5-beta9"),
        ("v0.1.5-beta10", "v0.1.5-beta9"),
    ],
)
def test_allows_a_strictly_newer_release(requested, running):
    assert check_requested_version(requested, running) is None


@pytest.mark.parametrize(
    ("requested", "running"),
    [
        ("latest", "v0.1.5"),  # not a release tag
        ("v0.1.5-beta9-policyfix", "v0.1.5"),  # not a release tag
        ("v0.1.5;rm -rf /", "v0.1.5"),  # not a release tag
        ("v0.1.4", "v0.1.5"),  # downgrade to an older release
        ("v0.1.5", "v0.1.5"),  # same version
        ("v0.1.5-beta9", "v0.1.5-rc1"),  # beta ranks below rc
        ("v0.1.6", "dev"),  # running a local build
        ("v0.1.6", None),  # couldn't reach the app
    ],
)
def test_refuses_anything_else(requested, running):
    assert check_requested_version(requested, running) is not None


def test_set_env_var_replaces_existing_line_and_keeps_the_rest(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# comment\nPOSTGRES_PASSWORD=secret\nIMAGE_TAG=v0.1.4\nOTHER=1")
    inode = env.stat().st_ino

    set_env_var(str(env), "IMAGE_TAG", "v0.1.5")

    assert env.read_text() == "# comment\nPOSTGRES_PASSWORD=secret\nIMAGE_TAG=v0.1.5\nOTHER=1"
    assert env.stat().st_ino == inode  # written in place — a bind-mounted file must keep its inode


def test_set_env_var_appends_when_missing(tmp_path):
    env = tmp_path / ".env"
    env.write_text("OTHER=1")

    set_env_var(str(env), "IMAGE_TAG", "v0.1.5")

    assert env.read_text() == "OTHER=1\nIMAGE_TAG=v0.1.5\n"


def test_run_update_pulls_migrates_restarts_records_tag_then_self_updates(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("IMAGE_TAG=v0.1.4\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "_compose_project_name", lambda: "proj")
    monkeypatch.setattr(server, "_project_host_dir", lambda: "/srv/dmarc")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        assert kwargs.get("env", {"IMAGE_TAG": "v0.1.5"})["IMAGE_TAG"] == "v0.1.5"
        if "inspect" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps([cmd[3].rpartition(":")[0] + "@sha256:abc"]))
        app = {"image": "ghcr.io/x/app:v0.1.5"}
        services = {"api": app, "worker": app, "migrate": app, "updater": {"image": "ghcr.io/x/updater:v0.1.5"}}
        stdout = json.dumps({"services": services})
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout)

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    verified = []
    monkeypatch.setattr(server, "verify", lambda image, version: verified.append((image, version, len(calls))))

    assert server._run_update("v0.1.5") is True

    # By digest, after the pull and before anything runs.
    assert verified == [("ghcr.io/x/app@sha256:abc", "v0.1.5", 3), ("ghcr.io/x/updater@sha256:abc", "v0.1.5", 4)]
    compose_file = f"{tmp_path}/docker-compose.yml"
    compose_steps = [cmd[cmd.index(compose_file) + 1:] for cmd in calls if compose_file in cmd]
    assert compose_steps == [
        ["pull", "api", "worker", "migrate", "updater"],
        ["config", "--format", "json"],
        ["run", "--rm", "--no-deps", "migrate"],
        ["up", "-d", "--no-deps", "api", "worker"],
        ["config", "--format", "json"],
    ]
    assert (tmp_path / ".env").read_text() == "IMAGE_TAG=v0.1.5\n"

    helper = calls[-1]
    assert helper[:4] == ["docker", "run", "-d", "--rm"]
    assert "/srv/dmarc:/srv/dmarc:ro" in helper  # checkout at its real host path
    assert "ghcr.io/x/updater:v0.1.5" in helper  # the NEW image does the recreating
    assert helper[-1].endswith(
        "--project-directory /srv/dmarc --env-file /srv/dmarc/.env -f /srv/dmarc/docker-compose.yml up -d --no-deps updater"
    )


def test_failed_update_leaves_tag_and_updater_alone(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("IMAGE_TAG=v0.1.4\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "_compose_project_name", lambda: "proj")
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "migrate" in cmd and "run" in cmd:
            raise server.subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    monkeypatch.setattr(server, "_verify_pulled", lambda *_args: None)

    assert server._run_update("v0.1.5") is False

    assert len(calls) == 2  # pull, then the failing migrate — nothing after
    assert (tmp_path / ".env").read_text() == "IMAGE_TAG=v0.1.4\n"


def test_an_image_from_elsewhere_is_not_run(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text("IMAGE_TAG=v0.1.4\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "_compose_project_name", lambda: "proj")
    calls = []
    monkeypatch.setattr(server.subprocess, "run", lambda cmd, **_kw: calls.append(cmd))

    def refuse(*_args):
        raise verify_image.UnverifiedImage("not ours")

    monkeypatch.setattr(server, "_verify_pulled", refuse)
    assert server._run_update("v0.1.5") is False
    assert len(calls) == 1  # only the pull
    assert (tmp_path / ".env").read_text() == "IMAGE_TAG=v0.1.4\n"
    assert "refused, nothing changed: not ours" in capsys.readouterr().out

    redeployed = []
    monkeypatch.setattr(server.portainer_update.Portainer, "from_env", lambda: redeployed.append(1))
    monkeypatch.setattr(server, "verify", refuse)
    assert server._run_portainer_update("v0.1.5") is False
    assert redeployed == []


def test_a_failed_update_can_be_tried_again(monkeypatch):
    monkeypatch.setattr(server, "_installed", None)
    monkeypatch.setattr(server.portainer_update, "portainer_mode", lambda: False)
    monkeypatch.setattr(server, "_run_update", lambda _version: False)
    server._install("v0.1.5")
    assert server._installed is None
    monkeypatch.setattr(server, "_run_update", lambda _version: True)
    server._install("v0.1.5")
    assert server._installed == "v0.1.5"


def test_portainer_mode_without_its_settings_says_what_is_missing(monkeypatch):
    import json
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer

    import server

    monkeypatch.setattr(server, "SHARED_SECRET", "s" * 32)
    monkeypatch.setenv("PORTAINER_URL", "https://portainer.example:9443")
    monkeypatch.delenv("PORTAINER_API_KEY", raising=False)
    monkeypatch.delenv("PORTAINER_STACK_ID", raising=False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{httpd.server_address[1]}/trigger",
            data=json.dumps({"version": "v9.9.9"}).encode(),
            headers={"X-Updater-Token": "s" * 32},
            method="POST",
        )
        try:
            urllib.request.urlopen(request, timeout=10)
            raise AssertionError("expected 503")
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
            assert "PORTAINER_API_KEY" in json.loads(exc.read())["error"]
    finally:
        httpd.shutdown()


def test_the_floor_is_the_highest_known_version(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("FOO=1\nIMAGE_TAG=v0.3.0-beta30\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "ENV_FILE", ".env")
    monkeypatch.setattr(server, "_installed", None)

    # The api reporting an older version doesn't allow a downgrade.
    assert server.version_floor("v0.3.0-beta2") == "v0.3.0-beta30"
    assert server.version_floor("v0.3.0-beta31") == "v0.3.0-beta31"
    monkeypatch.setattr(server, "_installed", "v0.3.0-rc1")
    assert server.version_floor("v0.3.0-beta31") == "v0.3.0-rc1"


def test_a_dev_build_with_no_release_tag_stays_a_dev_build(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("IMAGE_TAG=latest\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "ENV_FILE", ".env")
    monkeypatch.setattr(server, "_installed", None)
    assert server.version_floor("dev") == "dev"
