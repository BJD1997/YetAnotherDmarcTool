"""In-app updates on Azure Container Apps — the counterpart of server.py for
deployments without a Docker socket. Runs as a scheduled Container Apps job
(`<prefix>-updater`, every UPDATE_CHECK_MINUTES, see deploy/azure/modules/updater.bicep).
The api has no Azure permissions for it: it only records the request, which
the job reads from GET /api/update-request. Each request runs once; the job
keeps the last one it handled in its own LAST_REQUEST_ID setting. The job's
managed identity, limited by a custom role to this resource group's
container apps and jobs, does the actual update through Azure Resource
Manager:

1. refuse anything but a newer release tag (server.check_requested_version);
2. look up each image's digest and check that it comes from the release
   workflow (verify_image.py). The steps below use that digest, not the tag;
3. move the migrate job to the new image and run it, waiting for success;
4. move the worker, then the api, to the new image (resolver sidecar too);
5. move this updater job to the new image, so the next update runs it (and
   switch it to the schedule if it was still started by the api).

Stdlib only, like server.py: this identity can change what runs in the
resource group, so every dependency is attack surface.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request

from server import _parse_version, check_requested_version
from verify_image import UnverifiedImage, pinned, verify

ARM = "https://management.azure.com"
API_VERSION = "2024-03-01"
POLL_SECONDS = 10
DEFAULT_CHECK_MINUTES = 15


def schedule(minutes: int) -> dict:
    # */60 isn't valid cron: hourly is minute 0.
    cron = "0 * * * *" if minutes == 60 else f"*/{minutes} * * * *"
    return {"cronExpression": cron, "parallelism": 1, "replicaCompletionCount": 1}
MIGRATE_TIMEOUT_SECONDS = 30 * 60
PROVISION_TIMEOUT_SECONDS = 15 * 60


class UpdateError(Exception):
    pass


def log(message: str) -> None:
    print(message, flush=True)


def _http(method: str, url: str, *, headers: dict | None = None, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:500]
        raise UpdateError(f"{method} {url.split('?')[0]} failed ({exc.code}): {detail}") from exc


def managed_identity_token(client_id: str) -> str:
    """Token for this job's user-assigned identity, from the identity
    endpoint Container Apps provides to every replica."""
    endpoint, secret = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
    if not endpoint or not secret:
        raise UpdateError("no managed identity endpoint (IDENTITY_ENDPOINT/IDENTITY_HEADER unset)")
    url = f"{endpoint}?resource={ARM}/&api-version=2019-08-01&client_id={client_id}"
    _status, body = _http("GET", url, headers={"X-IDENTITY-HEADER": secret})
    return body["access_token"]


def split_image(image: str) -> tuple[str, str | None]:
    """(repository, tag); no tag for repository@digest."""
    name, _, digest = image.partition("@")
    if digest:
        return name, None
    repo, _, tag = name.rpartition(":")
    return repo, tag


def retag_template(template: dict, images: dict[str, str]) -> dict:
    """Points every container that runs one of our repositories at its new
    image (`images`: repository -> full reference), and drops any
    APP_VERSION env override so the image's own baked-in
    version is what the app reports. A fixed revisionSuffix is dropped too:
    reusing the current one would be refused as a duplicate revision."""
    template.pop("revisionSuffix", None)
    for key in ("containers", "initContainers"):
        for container in template.get(key) or []:
            repo, _tag = split_image(container.get("image", ""))
            if repo in images:
                container["image"] = images[repo]
            if container.get("env"):
                container["env"] = [e for e in container["env"] if e.get("name") != "APP_VERSION"]
    return template


class Arm:
    def __init__(self, token: str, subscription: str, resource_group: str, sleep=time.sleep) -> None:
        self.headers = {"Authorization": f"Bearer {token}"}
        self.base = f"{ARM}/subscriptions/{subscription}/resourceGroups/{resource_group}/providers/Microsoft.App"
        self.sleep = sleep

    def _url(self, path: str) -> str:
        return f"{self.base}/{path}?api-version={API_VERSION}"

    def get(self, path: str) -> dict:
        return _http("GET", self._url(path), headers=self.headers)[1]

    def image_tag(self, path: str, repos: list[str]) -> str | None:
        """The tag our image runs on; None when it runs on a digest."""
        for container in self.get(path)["properties"]["template"].get("containers") or []:
            repo, tag = split_image(container.get("image", ""))
            if repo == repos[0]:
                return tag
        return None

    def retag(self, path: str, images: dict[str, str]) -> None:
        resource = self.get(path)
        template = retag_template(resource["properties"]["template"], images)
        _http("PATCH", self._url(path), headers=self.headers, body={"properties": {"template": template}})
        self._wait_provisioned(path)

    def set_env(self, path: str, name: str, value: str) -> None:
        """Sets one env var on every container of a job or app."""
        template = self.get(path)["properties"]["template"]
        template.pop("revisionSuffix", None)
        for container in template.get("containers") or []:
            env = [e for e in container.get("env") or [] if e.get("name") != name]
            container["env"] = [*env, {"name": name, "value": value}]
        _http("PATCH", self._url(path), headers=self.headers, body={"properties": {"template": template}})
        self._wait_provisioned(path)

    def ensure_schedule(self, path: str, minutes: int = DEFAULT_CHECK_MINUTES) -> None:
        """Jobs deployed before v0.3.0-beta29 were started by the api."""
        configuration = self.get(path)["properties"]["configuration"]
        if configuration.get("triggerType") == "Schedule":
            return
        configuration["triggerType"] = "Schedule"
        configuration.pop("manualTriggerConfig", None)
        configuration["scheduleTriggerConfig"] = schedule(minutes)
        _http("PATCH", self._url(path), headers=self.headers, body={"properties": {"configuration": configuration}})
        self._wait_provisioned(path)

    def _wait_provisioned(self, path: str) -> None:
        deadline = time.monotonic() + PROVISION_TIMEOUT_SECONDS
        while True:
            state = self.get(path)["properties"].get("provisioningState")
            if state == "Succeeded":
                return
            if state in ("Failed", "Canceled"):
                raise UpdateError(f"{path} provisioning {state.lower()}")
            if time.monotonic() > deadline:
                raise UpdateError(f"{path} still {state} after {PROVISION_TIMEOUT_SECONDS // 60} minutes")
            self.sleep(POLL_SECONDS)

    def run_job(self, job: str) -> None:
        _status, started = _http("POST", self._url(f"jobs/{job}/start"), headers=self.headers, body={})
        execution = started["name"]
        log(f"  started {job} execution {execution}")
        deadline = time.monotonic() + MIGRATE_TIMEOUT_SECONDS
        while True:
            status = self.get(f"jobs/{job}/executions/{execution}")["properties"].get("status")
            if status == "Succeeded":
                return
            if status in ("Failed", "Stopped", "Degraded"):
                raise UpdateError(f"{job} execution {execution} {status.lower()} — see its logs in the Azure portal")
            if time.monotonic() > deadline:
                raise UpdateError(f"{job} execution {execution} still {status} after {MIGRATE_TIMEOUT_SECONDS // 60} minutes")
            self.sleep(POLL_SECONDS)


def _app_headers(token: str) -> dict:
    return {"X-Updater-Token": token} if token else {}


def reported_version(health_url: str, token: str) -> str | None:
    try:
        return _http("GET", health_url, headers=_app_headers(token))[1].get("version")
    except (UpdateError, OSError, ValueError):
        return None


def running_version(env: dict, arm: "Arm") -> str | None:
    """The newest of what the api reports and the release it runs in Azure:
    its image tag, or what the last update installed when it runs on a digest."""
    reported = reported_version(env["APP_HEALTH_URL"], env.get("UPDATER_SHARED_SECRET", ""))
    tagged = arm.image_tag(f"containerApps/{env['API_APP']}", [r for r in env["IMAGE_REPOS"].split(",") if r])
    tagged = tagged or env.get("INSTALLED_VERSION")
    releases = [v for v in (reported, tagged) if v and _parse_version(v) is not None]
    return max(releases, key=_parse_version) if releases else reported


def requested_update(request_url: str, token: str) -> tuple[str, str, bool]:
    """(request id, version, rehearsal) as the admin requested it; ("", "", False) if none."""
    try:
        body = _http("GET", request_url, headers=_app_headers(token))[1]
    except (UpdateError, OSError, ValueError):
        return "", "", False
    return body.get("id") or "", body.get("version") or "", bool(body.get("rehearsal"))


def check_rehearsal(requested: str, running: str | None) -> str | None:
    """A rehearsal runs every step on the version already running — so it
    must be exactly that version (and a real release), never a way to switch
    versions."""
    if _parse_version(requested) is None:
        return f"{requested!r} is not a release tag"
    if requested != running:
        return f"a test update must target the running version ({running}), not {requested}"
    return None


def update(env: dict, arm: Arm | None = None) -> None:
    request_id = ""
    if env.get("TARGET_VERSION"):
        # Started by hand in the portal, with this env override.
        version, rehearsal = env["TARGET_VERSION"], env.get("REHEARSAL") == "1"
    else:
        request_id, version, rehearsal = requested_update(env["UPDATE_REQUEST_URL"], env.get("UPDATER_SHARED_SECRET", ""))
        if not request_id or request_id == env.get("LAST_REQUEST_ID"):
            log("no new update request")
            return
    repos = [r for r in env["IMAGE_REPOS"].split(",") if r]
    arm = arm or Arm(managed_identity_token(env["AZURE_CLIENT_ID"]), env["SUBSCRIPTION_ID"], env["RESOURCE_GROUP"])
    running = running_version(env, arm)
    if rehearsal and not version:
        # An api without UPDATER_SHARED_SECRET doesn't name what it runs.
        version = running or ""
    if request_id and not rehearsal and version == running:
        # Already done; LAST_REQUEST_ID is lost when the template is redeployed.
        log(f"already running {version}")
        return
    refusal = check_rehearsal(version, running) if rehearsal else check_requested_version(version, running)

    if request_id:
        # Handled once, also when it fails: no new attempt on every check.
        arm.set_env(f"jobs/{env['UPDATER_JOB']}", "LAST_REQUEST_ID", request_id)
    if refusal is not None:
        raise UpdateError(f"refusing {'test ' if rehearsal else ''}update: {refusal}")

    log(f"test update: every step on the running {version}, nothing changes" if rehearsal else f"updating to {version}")
    try:
        images = {repo: pinned(repo, version) for repo in repos}
        for image in images.values():
            verify(image, version)
    except UnverifiedImage as exc:
        raise UpdateError(f"refusing update, nothing changed: {exc}") from exc
    log("1/4 database migrations")
    arm.retag(f"jobs/{env['MIGRATE_JOB']}", images)
    arm.run_job(env["MIGRATE_JOB"])
    log("2/4 worker")
    arm.retag(f"containerApps/{env['WORKER_APP']}", images)
    log("3/4 api")
    arm.retag(f"containerApps/{env['API_APP']}", images)
    arm.set_env(f"jobs/{env['UPDATER_JOB']}", "INSTALLED_VERSION", version)
    log("4/4 updater")
    arm.retag(f"jobs/{env['UPDATER_JOB']}", images)
    arm.ensure_schedule(
        f"jobs/{env['UPDATER_JOB']}", int(env.get("UPDATE_CHECK_MINUTES") or DEFAULT_CHECK_MINUTES)
    )
    log(f"test update on {version} completed — all steps and permissions work" if rehearsal else f"update to {version} completed")


if __name__ == "__main__":
    try:
        update(dict(os.environ))
    except UpdateError as exc:
        log(f"update failed: {exc}")
        sys.exit(1)
