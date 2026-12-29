"""Run with: python3 -m pytest updater/test_azure_update.py"""

import pytest

import azure_update
from azure_update import UpdateError, retag_template, update

ENV = {
    "TARGET_VERSION": "v0.1.5-rc2",
    "APP_HEALTH_URL": "https://yadt-api.example/api/health",
    "UPDATE_REQUEST_URL": "https://yadt-api.example/api/update-request",
    "IMAGE_REPOS": "ghcr.io/bjd1997/yetanotherdmarctool,ghcr.io/bjd1997/yetanotherdmarctool-resolver,ghcr.io/bjd1997/yetanotherdmarctool-updater",
    "API_APP": "yadt-api", "WORKER_APP": "yadt-worker", "MIGRATE_JOB": "yadt-migrate", "UPDATER_JOB": "yadt-updater",
    "SUBSCRIPTION_ID": "sub", "RESOURCE_GROUP": "rg", "AZURE_CLIENT_ID": "client",
}


@pytest.fixture(autouse=True)
def verified(monkeypatch):
    seen = []
    monkeypatch.setattr(azure_update, "pinned", lambda repo, version: f"{repo}@{version}")
    monkeypatch.setattr(azure_update, "verify", lambda image, version: seen.append((image, version)))
    return seen


SCHEDULED = {k: v for k, v in ENV.items() if k != "TARGET_VERSION"}


class FakeArm:
    tag = None

    def image_tag(self, path, repos):
        return self.tag

    def __init__(self):
        self.calls = []

    def retag(self, path, images):
        assert list(images) == ENV["IMAGE_REPOS"].split(",")
        (version,) = {image.partition("@")[2] for image in images.values()}
        self.calls.append(("retag", path, version))

    def run_job(self, job):
        self.calls.append(("run", job))

    def set_env(self, path, name, value):
        self.calls.append(("env", path, name, value))

    def ensure_schedule(self, path, minutes=15):
        self.calls.append(("schedule", path))


def _running(monkeypatch, version):
    monkeypatch.setattr(azure_update, "running_version", lambda _env, _arm: version)


def test_runs_migrations_first_then_worker_api_and_itself(monkeypatch):
    _running(monkeypatch, "v0.1.5-rc1")
    arm = FakeArm()

    update(ENV, arm)

    assert arm.calls == [
        ("retag", "jobs/yadt-migrate", "v0.1.5-rc2"),
        ("run", "yadt-migrate"),
        ("retag", "containerApps/yadt-worker", "v0.1.5-rc2"),
        ("retag", "containerApps/yadt-api", "v0.1.5-rc2"),
        ("env", "jobs/yadt-updater", "INSTALLED_VERSION", "v0.1.5-rc2"),
        ("retag", "jobs/yadt-updater", "v0.1.5-rc2"),
        ("schedule", "jobs/yadt-updater"),
    ]


@pytest.mark.parametrize(
    ("target", "running"),
    [("v0.1.5-rc1", "v0.1.5-rc1"), ("v0.1.4", "v0.1.5-rc1"), ("latest", "v0.1.5-rc1"), ("v0.1.5-rc2", None)],
)
def test_refuses_anything_but_a_newer_release(monkeypatch, target, running):
    _running(monkeypatch, running)
    arm = FakeArm()

    with pytest.raises(UpdateError, match="refusing update"):
        update({**ENV, "TARGET_VERSION": target}, arm)
    assert arm.calls == []


def test_every_image_is_checked_before_anything_changes(monkeypatch, verified):
    _running(monkeypatch, "v0.1.5-rc1")
    update(ENV, FakeArm())
    assert verified == [(f"{repo}@v0.1.5-rc2", "v0.1.5-rc2") for repo in ENV["IMAGE_REPOS"].split(",")]

    def refuse(_image, _version):
        raise azure_update.UnverifiedImage("not ours")

    monkeypatch.setattr(azure_update, "verify", refuse)
    arm = FakeArm()
    with pytest.raises(UpdateError, match="nothing changed: not ours"):
        update(ENV, arm)
    assert arm.calls == []


def test_migration_failure_stops_before_the_app_changes(monkeypatch):
    _running(monkeypatch, "v0.1.5-rc1")

    class FailingMigration(FakeArm):
        def run_job(self, job):
            super().run_job(job)
            raise UpdateError("yadt-migrate execution failed")

    arm = FailingMigration()
    with pytest.raises(UpdateError):
        update(ENV, arm)
    assert [c[1] for c in arm.calls] == ["jobs/yadt-migrate", "yadt-migrate"]


@pytest.mark.parametrize(
    ("reported", "tag", "expected"),
    [("v0.4.0", "latest", "v0.4.0"), (None, "v0.4.0", "v0.4.0"), ("v0.3.0", "v0.4.0", "v0.4.0"), (None, "latest", None), ("dev", None, "dev")],
)
def test_running_version_comes_from_the_api_and_the_image_tag(monkeypatch, reported, tag, expected):
    seen = []
    monkeypatch.setattr(azure_update, "_http", lambda m, u, *, headers=None, body=None: (seen.append(headers), (200, {"version": reported} if reported else {}))[1])
    arm = FakeArm()
    arm.tag = tag
    assert azure_update.running_version({**ENV, "UPDATER_SHARED_SECRET": "s3cret"}, arm) == expected
    assert seen == [{"X-Updater-Token": "s3cret"}]


def test_running_version_on_a_digest_is_what_was_installed_last(monkeypatch):
    monkeypatch.setattr(azure_update, "_http", lambda *_a, **_k: (200, {}))
    env = {**ENV, "INSTALLED_VERSION": "v0.4.0"}
    arm = FakeArm()
    assert azure_update.running_version(env, arm) == "v0.4.0"
    arm.tag = "v0.3.2"  # redeployed from the template since
    assert azure_update.running_version(env, arm) == "v0.3.2"


@pytest.mark.parametrize(
    ("image", "expected"),
    [("ghcr.io/x/app:v1", ("ghcr.io/x/app", "v1")), ("ghcr.io/x/app@sha256:ab", ("ghcr.io/x/app", None)), ("", ("", ""))],
)
def test_split_image(image, expected):
    assert azure_update.split_image(image) == expected


def test_a_rehearsal_without_a_named_version_uses_the_running_one(monkeypatch):
    _running(monkeypatch, "v0.4.0")
    monkeypatch.setattr(azure_update, "requested_update", lambda _url, _token: ("req-9", "", True))
    arm = FakeArm()
    update(SCHEDULED, arm)
    assert ("retag", "containerApps/yadt-api", "v0.4.0") in arm.calls


def test_retag_moves_only_our_images_and_drops_app_version():
    template = {
        "revisionSuffix": "v1",
        "containers": [
            {"name": "api", "image": "ghcr.io/bjd1997/yetanotherdmarctool:v0.1.5-rc1",
             "env": [{"name": "APP_VERSION", "value": "v0.1.5-rc1"}, {"name": "FERNET_KEY", "secretRef": "fernet-key"}]},
            {"name": "resolver", "image": "ghcr.io/bjd1997/yetanotherdmarctool-resolver@sha256:old"},
            {"name": "other", "image": "mcr.microsoft.com/something:1.2"},
        ]
    }

    result = retag_template(template, {repo: f"{repo}@sha256:new" for repo in ENV["IMAGE_REPOS"].split(",")})

    assert [c["image"] for c in result["containers"]] == [
        "ghcr.io/bjd1997/yetanotherdmarctool@sha256:new",
        "ghcr.io/bjd1997/yetanotherdmarctool-resolver@sha256:new",
        "mcr.microsoft.com/something:1.2",
    ]
    assert result["containers"][0]["env"] == [{"name": "FERNET_KEY", "secretRef": "fernet-key"}]
    assert "revisionSuffix" not in result


def test_retag_keeps_the_resolver_port_as_the_template_set_it():
    resolver = "ghcr.io/bjd1997/yetanotherdmarctool-resolver"
    port = {"name": "DNS_RESOLVER_PORT", "value": "5335"}
    start = {"command": ["unbound-plain"], "args": ["-d", "-c", "/etc/unbound/unbound-5335.conf"],
             "probes": [{"type": "Liveness", "tcpSocket": {"port": 5335}}]}
    images = {repo: f"{repo}@sha256:new" for repo in ENV["IMAGE_REPOS"].split(",")}

    new = retag_template({"containers": [
        {"name": "api", "image": "ghcr.io/bjd1997/yetanotherdmarctool:v0.4.0", "env": [port]},
        {"name": "resolver", "image": f"{resolver}:v0.4.0", **start},
    ]}, images)
    assert new["containers"][0]["env"] == [port]
    assert new["containers"][1] == {"name": "resolver", "image": f"{resolver}@sha256:new", **start}

    # From a template before port 5335: both sides stay on 53.
    old = retag_template({"containers": [
        {"name": "api", "image": "ghcr.io/bjd1997/yetanotherdmarctool:v0.3.2", "env": []},
        {"name": "resolver", "image": f"{resolver}:v0.3.2"},
    ]}, images)
    assert old["containers"][0]["env"] == []
    assert old["containers"][1] == {"name": "resolver", "image": f"{resolver}@sha256:new"}


def test_arm_patches_the_template_and_waits(monkeypatch):
    requests = []
    states = iter(["Updating", "Succeeded"])

    def fake_http(method, url, *, headers=None, body=None):
        requests.append((method, url.split("?")[0].rsplit("/Microsoft.App/", 1)[1], body))
        if method == "GET" and len(requests) == 1:
            return 200, {"properties": {"template": {"containers": [{"name": "w", "image": "ghcr.io/bjd1997/yetanotherdmarctool:v1"}]}}}
        if method == "GET":
            return 200, {"properties": {"provisioningState": next(states)}}
        return 200, {}

    monkeypatch.setattr(azure_update, "_http", fake_http)
    arm = azure_update.Arm("token", "sub", "rg", sleep=lambda _s: None)

    arm.retag("containerApps/yadt-worker", {"ghcr.io/bjd1997/yetanotherdmarctool": "ghcr.io/bjd1997/yetanotherdmarctool@sha256:new"})

    patch = [r for r in requests if r[0] == "PATCH"][0]
    assert patch[1] == "containerApps/yadt-worker"
    assert patch[2]["properties"]["template"]["containers"][0]["image"].endswith("@sha256:new")
    assert [r[0] for r in requests] == ["GET", "PATCH", "GET", "GET"]


def test_run_job_waits_for_success_and_reports_failure(monkeypatch):
    statuses = iter(["Running", "Failed"])

    def fake_http(method, url, *, headers=None, body=None):
        if method == "POST":
            return 202, {"name": "yadt-migrate-abc"}
        return 200, {"properties": {"status": next(statuses)}}

    monkeypatch.setattr(azure_update, "_http", fake_http)
    arm = azure_update.Arm("token", "sub", "rg", sleep=lambda _s: None)

    with pytest.raises(UpdateError, match="yadt-migrate-abc failed"):
        arm.run_job("yadt-migrate")


def test_reads_the_requested_version_from_the_app(monkeypatch):
    _running(monkeypatch, "v0.1.5-rc1")
    monkeypatch.setattr(azure_update, "requested_update", lambda url, _token: ("req-1", "v0.1.5-rc2", False) if url.endswith("/api/update-request") else ("", "", False))
    arm = FakeArm()

    update(SCHEDULED, arm)

    assert arm.calls[:2] == [
        ("env", "jobs/yadt-updater", "LAST_REQUEST_ID", "req-1"),
        ("retag", "jobs/yadt-migrate", "v0.1.5-rc2"),
    ]


@pytest.mark.parametrize("request_id", ["", "req-1"])
def test_no_new_request_means_no_update(monkeypatch, request_id):
    _running(monkeypatch, "v0.1.5-rc1")
    monkeypatch.setattr(azure_update, "requested_update", lambda _url, _token: (request_id, "v0.1.5-rc2", False))
    arm = FakeArm()

    update({**SCHEDULED, "LAST_REQUEST_ID": "req-1"}, arm)

    assert arm.calls == []


def test_a_refused_request_is_not_tried_again(monkeypatch):
    _running(monkeypatch, "v0.1.5-rc2")
    monkeypatch.setattr(azure_update, "requested_update", lambda _url, _token: ("req-2", "v0.1.5-rc1", False))
    arm = FakeArm()

    with pytest.raises(UpdateError, match="refusing update"):
        update(SCHEDULED, arm)
    assert arm.calls == [("env", "jobs/yadt-updater", "LAST_REQUEST_ID", "req-2")]


def test_rehearsal_runs_every_step_on_the_running_version(monkeypatch):
    _running(monkeypatch, "v0.1.5-rc2")
    monkeypatch.setattr(azure_update, "requested_update", lambda _url, _token: ("req-3", "v0.1.5-rc2", True))
    arm = FakeArm()

    update(SCHEDULED, arm)

    assert arm.calls == [
        ("env", "jobs/yadt-updater", "LAST_REQUEST_ID", "req-3"),
        ("retag", "jobs/yadt-migrate", "v0.1.5-rc2"),
        ("run", "yadt-migrate"),
        ("retag", "containerApps/yadt-worker", "v0.1.5-rc2"),
        ("retag", "containerApps/yadt-api", "v0.1.5-rc2"),
        ("env", "jobs/yadt-updater", "INSTALLED_VERSION", "v0.1.5-rc2"),
        ("retag", "jobs/yadt-updater", "v0.1.5-rc2"),
        ("schedule", "jobs/yadt-updater"),
    ]


@pytest.mark.parametrize(
    ("requested", "running"),
    [("v0.1.5-rc3", "v0.1.5-rc2"), ("v0.1.5-rc1", "v0.1.5-rc2"), ("latest", "latest"), ("v0.1.5-rc2", None)],
)
def test_rehearsal_cannot_switch_versions(monkeypatch, requested, running):
    """A rehearsal of anything but the exact running release is refused, so
    it can't be used to install (or downgrade to) another version."""
    _running(monkeypatch, running)
    monkeypatch.setattr(azure_update, "requested_update", lambda _url, _token: ("req-4", requested, True))
    arm = FakeArm()

    with pytest.raises(UpdateError, match="refusing test update"):
        update(SCHEDULED, arm)
    assert [c[0] for c in arm.calls] == ["env"]


def test_switches_an_api_started_job_to_the_schedule(monkeypatch):
    requests = []

    def fake_http(method, url, *, headers=None, body=None):
        requests.append((method, body))
        if method == "GET" and len(requests) == 1:
            return 200, {"properties": {"configuration": {
                "triggerType": "Manual", "replicaTimeout": 3600,
                "manualTriggerConfig": {"parallelism": 1, "replicaCompletionCount": 1},
            }}}
        if method == "GET":
            return 200, {"properties": {"provisioningState": "Succeeded"}}
        return 200, {}

    monkeypatch.setattr(azure_update, "_http", fake_http)
    azure_update.Arm("token", "sub", "rg", sleep=lambda _s: None).ensure_schedule("jobs/yadt-updater")

    patch = [body for method, body in requests if method == "PATCH"][0]
    assert patch == {"properties": {"configuration": {
        "triggerType": "Schedule", "replicaTimeout": 3600, "scheduleTriggerConfig": azure_update.schedule(15),
    }}}


def test_set_env_replaces_the_value(monkeypatch):
    requests = []

    def fake_http(method, url, *, headers=None, body=None):
        requests.append((method, body))
        if method == "GET" and len(requests) == 1:
            return 200, {"properties": {"template": {"containers": [
                {"name": "updater", "env": [{"name": "LAST_REQUEST_ID", "value": "old"}, {"name": "A", "value": "1"}]},
            ]}}}
        if method == "GET":
            return 200, {"properties": {"provisioningState": "Succeeded"}}
        return 200, {}

    monkeypatch.setattr(azure_update, "_http", fake_http)
    azure_update.Arm("token", "sub", "rg", sleep=lambda _s: None).set_env("jobs/yadt-updater", "LAST_REQUEST_ID", "new")

    patch = [body for method, body in requests if method == "PATCH"][0]
    assert patch["properties"]["template"]["containers"][0]["env"] == [
        {"name": "A", "value": "1"}, {"name": "LAST_REQUEST_ID", "value": "new"},
    ]


def test_a_request_already_installed_is_not_an_error(monkeypatch):
    _running(monkeypatch, "v0.1.5-rc2")
    monkeypatch.setattr(azure_update, "requested_update", lambda _url, _token: ("req-5", "v0.1.5-rc2", False))
    arm = FakeArm()

    update(SCHEDULED, arm)

    assert arm.calls == []


@pytest.mark.parametrize(("minutes", "cron"), [(5, "*/5 * * * *"), (15, "*/15 * * * *"), (60, "0 * * * *")])
def test_schedule_cron(minutes, cron):
    assert azure_update.schedule(minutes)["cronExpression"] == cron
