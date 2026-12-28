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


RESOLVER = "ghcr.io/bjd1997/yetanotherdmarctool-resolver"


def _config(resolver: str | None = None) -> str:
    app = {"image": "ghcr.io/x/app:v0.1.5"}
    services = {"api": app, "worker": app, "migrate": app, "updater": {"image": "ghcr.io/x/updater:v0.1.5"}}
    if resolver:
        services["resolver"] = {"image": resolver}
    return json.dumps({"services": services})


def _update(tmp_path, monkeypatch, resolver, failing=lambda cmd: False):
    """Runs an update to v0.1.5; returns (result, commands, verified images)."""
    (tmp_path / ".env").write_text("IMAGE_TAG=v0.1.4\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "_compose_project_name", lambda: "proj")
    monkeypatch.setattr(server, "_project_host_dir", lambda: "/srv/dmarc")
    calls, verified = [], []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if failing(cmd):
            raise subprocess.CalledProcessError(1, cmd)
        digests = json.dumps([cmd[3].rpartition(":")[0] + "@sha256:abc"]) if "inspect" in cmd else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=digests or _config(resolver))

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    monkeypatch.setattr(server, "verify", lambda image, version: verified.append(image))
    return server._run_update("v0.1.5"), calls, verified


def test_our_resolver_is_checked_and_replaced_before_the_app(tmp_path, monkeypatch):
    done, calls, verified = _update(tmp_path, monkeypatch, f"{RESOLVER}:v0.1.5")
    assert done and f"{RESOLVER}@sha256:abc" in verified
    pull, helper, app = (
        next(i for i, cmd in enumerate(calls) if wanted <= set(cmd))
        for wanted in ({"pull", "resolver"}, {"--wait", "resolver"}, {"up", "api", "worker"})
    )
    assert pull < helper < app
    # In a container of the new updater, with the checkout at its host path.
    assert calls[helper][:3] == ["docker", "run", "--rm"] and "ghcr.io/x/updater:v0.1.5" in calls[helper]
    assert "/srv/dmarc:/srv/dmarc:ro" in calls[helper] and "--no-deps" in calls[helper]


@pytest.mark.parametrize("image", ["mvance/unbound:1.22.0", "example/unbound:1", f"{RESOLVER}:v0.1.0", None])
def test_another_or_pinned_resolver_is_left_alone(tmp_path, monkeypatch, capsys, image):
    done, calls, _ = _update(tmp_path, monkeypatch, image)
    assert done and not any("resolver" in cmd for cmd in calls)
    assert ("left as it is" in capsys.readouterr().out) == bool(image)


def test_a_failing_resolver_doesnt_stop_the_update(tmp_path, monkeypatch, capsys):
    done, calls, _ = _update(tmp_path, monkeypatch, f"{RESOLVER}:v0.1.5", failing=lambda cmd: "--wait" in cmd)
    assert done and any({"up", "api", "worker"} <= set(cmd) for cmd in calls)
    assert (tmp_path / ".env").read_text() == "IMAGE_TAG=v0.1.5\n"
    assert "resolver update to v0.1.5 failed" in capsys.readouterr().out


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
        return subprocess.CompletedProcess(cmd, 0, stdout=_config())

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    verified = []
    monkeypatch.setattr(server, "verify", lambda image, version: verified.append((image, version, len(calls))))

    assert server._run_update("v0.1.5") is True

    # By digest, after the pull and before anything runs.
    assert verified == [("ghcr.io/x/app@sha256:abc", "v0.1.5", 3), ("ghcr.io/x/updater@sha256:abc", "v0.1.5", 4)]
    compose_file = f"{tmp_path}/docker-compose.yml"
    compose_steps = [cmd[cmd.index(compose_file) + 1:] for cmd in calls if compose_file in cmd]
    assert compose_steps == [
        ["config", "--format", "json"],
        ["pull", "api", "worker", "migrate", "updater"],
        ["run", "--rm", "--no-deps", "migrate"],
        ["up", "-d", "--no-deps", "api", "worker"],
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
        return subprocess.CompletedProcess(cmd, 0, stdout=_config())

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    monkeypatch.setattr(server, "_verify_pulled", lambda *_args: None)

    assert server._run_update("v0.1.5") is False

    assert len(calls) == 3  # config, pull, then the failing migrate — nothing after
    assert (tmp_path / ".env").read_text() == "IMAGE_TAG=v0.1.4\n"


def test_an_image_from_elsewhere_is_not_run(tmp_path, monkeypatch, capsys):
    (tmp_path / ".env").write_text("IMAGE_TAG=v0.1.4\n")
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "_compose_project_name", lambda: "proj")
    calls = []
    monkeypatch.setattr(server.subprocess, "run", lambda cmd, **_kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, stdout=_config()))

    def refuse(*_args):
        raise verify_image.UnverifiedImage("not ours")

    monkeypatch.setattr(server, "_verify_pulled", refuse)
    assert server._run_update("v0.1.5") is False
    assert len(calls) == 2  # config and the pull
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


# As shipped until v0.3.0, comments shortened.
FORWARD = """# Cloudflare
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    #forward-addr: 2606:4700:4700::1111@853#cloudflare-dns.com
include: /opt/unbound/etc/unbound/unbound.conf.d/overrides.conf
"""
OVERRIDES = """server:
    access-control: 172.28.0.0/24 allow
    cache-min-ttl: 0
    cache-max-negative-ttl: 60
    serve-expired-client-timeout: 1800
"""
OLD = "mvance/unbound:1.22.0"
UPDATER = "ghcr.io/bjd1997/yetanotherdmarctool-updater:v0.4.0"


def _old_install(tmp_path, monkeypatch, *, forward=FORWARD, running=OLD, updater=UPDATER, failing=lambda cmd: False, **extra):
    """An install whose compose file still has the old resolver."""
    (tmp_path / ".env").write_text("IMAGE_TAG=v0.3.1\n")
    (tmp_path / "forward.conf").write_text(forward)
    (tmp_path / "overrides.conf").write_text(OVERRIDES)
    monkeypatch.setattr(server, "WORKSPACE", str(tmp_path))
    monkeypatch.setattr(server, "_compose_project_name", lambda: "proj")
    monkeypatch.setattr(server, "_project_host_dir", lambda: "/srv/dmarc")
    volumes = [
        {"source": str(tmp_path / "forward.conf"), "target": "/opt/unbound/etc/unbound/forward-records.conf"},
        {"source": str(tmp_path / "overrides.conf"), "target": "/opt/unbound/etc/unbound/unbound.conf.d/overrides.conf"},
    ]
    app = {"image": "ghcr.io/x/app:v0.4.0"}
    calls, verified = [], []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if failing(cmd):
            raise subprocess.CalledProcessError(1, cmd)
        out = ""
        if "config" in cmd:
            ours = server.RESOLVER_OVERRIDE in cmd
            resolver = {"image": f"{RESOLVER}:v0.4.0"} if ours else {"image": OLD, "volumes": volumes, **extra}
            services = {"api": app, "worker": app, "migrate": app, "updater": {"image": UPDATER}, "resolver": resolver}
            out = json.dumps({"services": services})
        elif cmd[:3] == ["docker", "image", "inspect"]:
            out = json.dumps([cmd[3].rpartition(":")[0] + "@sha256:abc"])
        elif cmd[:2] == ["docker", "inspect"]:
            out = updater + "\n"
        elif cmd[:2] == ["docker", "ps"]:
            out = running + "\n"
        return subprocess.CompletedProcess(cmd, 0, stdout=out)

    monkeypatch.setattr(server.subprocess, "run", fake_run)
    monkeypatch.setattr(server, "verify", lambda image, version: verified.append((image, version)))
    return calls, verified


def _started(calls):
    """For each time the resolver was started: whether it was ours."""
    return [server.RESOLVER_OVERRIDE in cmd for cmd in calls if "--wait" in cmd]


def test_an_update_replaces_the_old_default_resolver(tmp_path, monkeypatch, capsys):
    calls, verified = _old_install(tmp_path, monkeypatch)
    assert server._run_update("v0.4.0")
    assert _started(calls) == [True] and (f"{RESOLVER}@sha256:abc", "v0.4.0") in verified
    assert "still names the old resolver" in capsys.readouterr().out


def test_a_new_updater_replaces_the_resolver_the_old_one_left(tmp_path, monkeypatch):
    calls, verified = _old_install(tmp_path, monkeypatch)
    server._replace_old_resolver()
    assert _started(calls) == [True] and verified == [(f"{RESOLVER}@sha256:abc", "v0.4.0")]
    assert not any({"up", "api"} <= set(cmd) or "migrate" in cmd for cmd in calls)


@pytest.mark.parametrize(
    "changed",
    [
        {"forward": FORWARD.replace("1.1.1.1@853", "9.9.9.9@853")},
        {"forward": FORWARD + "local-zone: example. static\n"},
        {"command": ["unbound", "-c", "/mine.conf"]},
        {"environment": {"X": "1"}},
        {"volumes": []},
    ],
)
def test_a_resolver_with_other_settings_stays(tmp_path, monkeypatch, changed):
    calls, _ = _old_install(tmp_path, monkeypatch, **changed)
    server._replace_old_resolver()
    assert server._run_update("v0.4.0")
    assert _started(calls) == []


@pytest.mark.parametrize(
    "state",
    [{"running": f"{RESOLVER}:v0.4.0"}, {"running": ""}, {"updater": "local/updater:dev"}, {"updater": UPDATER.replace("v0.4.0", "latest")}],
)
def test_nothing_to_do_at_the_start(tmp_path, monkeypatch, state):
    calls, _ = _old_install(tmp_path, monkeypatch, **state)
    server._replace_old_resolver()
    assert _started(calls) == [] and not any("pull" in cmd for cmd in calls)


def test_the_old_resolver_comes_back_when_ours_doesnt_start(tmp_path, monkeypatch, capsys):
    calls, _ = _old_install(
        tmp_path, monkeypatch, failing=lambda cmd: "--wait" in cmd and server.RESOLVER_OVERRIDE in cmd
    )
    assert server._run_update("v0.4.0")
    assert _started(calls) == [True, False]
    assert "the old resolver is running again" in capsys.readouterr().out


def test_an_unsigned_resolver_is_not_started(tmp_path, monkeypatch, capsys):
    calls, _ = _old_install(tmp_path, monkeypatch)

    def refuse(image, version):
        raise verify_image.UnverifiedImage("no signature")

    monkeypatch.setattr(server, "verify", refuse)
    server._replace_old_resolver()
    assert _started(calls) == [] and "the old resolver stays: no signature" in capsys.readouterr().out
