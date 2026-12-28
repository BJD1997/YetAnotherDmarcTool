"""Minimal internal-only HTTP server that actually performs an update:
docker compose pull -> run migrate -> replace the resolver -> up -d api
worker -> record the new IMAGE_TAG in the env file -> recreate this updater itself. This is the one
piece of the updater feature with Docker socket access — mounted in
docker-compose.yml as /var/run/docker.sock, which is host-root-equivalent
(a container with it can control any container on the host and trivially
escalate to full host root). That's inherent to any updater architecture
that recreates containers this way, real watchtower included, not a flaw
specific to this design. Mitigated by keeping this container as small and
single-purpose as possible (stdlib only, no host port, shared-secret
auth even though it's not internet-reachable, read-only project mount
apart from the env file's IMAGE_TAG line, hardcoded command scope — never
touches the database container) — but
none of that eliminates the underlying risk: compromising this one
container (a bug here, a base-image CVE, a leaked UPDATER_SHARED_SECRET)
is equivalent to full host compromise, including whatever other
unrelated services run on the same host. Weigh that before deploying
this on a host that also carries workloads unrelated to this app.
"""

import hmac
import json
import os
import re
import shlex
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import portainer_update
from verify_image import UnverifiedImage, verify

WORKSPACE = "/workspace"
# The running app's own health endpoint, which reports its baked-in version
# to a caller with the shared secret.
# The api is this sidecar's only legitimate caller, so if it can't be reached
# the request didn't come through the admin console — refuse rather than guess.
APP_HEALTH_URL = os.environ.get("UPDATER_APP_HEALTH_URL", "http://api:8000/api/health")

# Mirrors backend/app/services/update_check.py's _VERSION_RE/_parse_version —
# duplicated rather than imported because this is a separate stdlib-only image.
_VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-(beta|rc)(\d+))?$")
_CHANNEL_RANK = {"beta": 0, "rc": 1, None: 2}


def _parse_version(version: str) -> tuple[int, int, int, int, int] | None:
    match = _VERSION_RE.match(version)
    if match is None:
        return None
    major, minor, patch, channel, number = match.groups()
    return (int(major), int(minor), int(patch), _CHANNEL_RANK[channel], int(number) if number else 0)


def check_requested_version(requested: str, running: str | None) -> str | None:
    """Returns why an update to `requested` must be refused, or None if it's
    allowed. The shared secret is the only other gate in front of a
    container with Docker-socket (host-root) access, so this independently
    enforces what the backend already checks: a real release tag, strictly
    newer than what's running — never an arbitrary tag, and never a
    downgrade to an older (possibly since-patched) release."""
    requested_parsed = _parse_version(requested)
    if requested_parsed is None:
        return f"{requested!r} is not a release tag"
    if running is None:
        return "couldn't determine the running version"
    running_parsed = _parse_version(running)
    if running_parsed is None:
        return f"running version {running!r} is a development build — update it manually"
    if requested_parsed <= running_parsed:
        return f"{requested} is not newer than the running {running}"
    return None


def _running_version() -> str | None:
    request = urllib.request.Request(APP_HEALTH_URL, headers={"X-Updater-Token": SHARED_SECRET})
    try:
        with urllib.request.urlopen(request, timeout=5) as resp:
            return json.load(resp).get("version")
    except (OSError, ValueError):
        return None


# The newest version this process installed.
_installed: str | None = None
# One change to the containers at a time.
_busy = threading.Lock()


def get_env_var(path: str, key: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.lstrip().startswith(f"{key}="):
                    return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        return None
    return None


def version_floor(reported: str | None) -> str | None:
    """The version an update must be newer than. The api reports what it
    runs, but the api is also the caller, so the env file's IMAGE_TAG and
    the last version installed here count too: the highest one wins."""
    known = [v for v in (reported, get_env_var(f"{WORKSPACE}/{ENV_FILE}", "IMAGE_TAG"), _installed) if v]
    releases = [v for v in known if _parse_version(v) is not None]
    if not releases:
        return reported
    return max(releases, key=_parse_version)

_IMAGE = "ghcr.io/bjd1997/yetanotherdmarctool"
# What docker-compose.portainer.yml runs on IMAGE_TAG.
PORTAINER_IMAGES = (_IMAGE, f"{_IMAGE}-resolver", f"{_IMAGE}-updater")
SHARED_SECRET = os.environ.get("UPDATER_SHARED_SECRET", "")
# Both docker-compose.yml (the real instance) and docker-compose.demo.yml
# (the isolated public demo) share this same image and mount the same
# read-only /workspace (the whole repo checkout, since both files live
# side by side there) — this MUST be set per-deployment. Getting it wrong
# doesn't fail loudly: `-p <this project> -f <wrong file>` is still valid
# docker compose invocation, it just applies the WRONG file's service
# definitions (ports, images, env_file) under this project's name, which
# for prod vs demo means colliding host ports and cross-deployment secrets.
COMPOSE_FILE = os.environ.get("UPDATER_COMPOSE_FILE", "docker-compose.yml")
# Just as important and easy to miss: `docker compose` auto-loads a file
# literally named `.env` from the project directory for ${VAR} substitution
# in the compose YAML itself — regardless of which -f file is given. Since
# both .env and .env.demo live in the same /workspace, an update running
# under the demo project without an explicit --env-file would silently
# substitute the REAL instance's secrets (POSTGRES_PASSWORD,
# DMARC_APP_DB_PASSWORD, ...) into the demo's containers instead of its own
# — confirmed live: this had already happened before this variable existed,
# and demo's actual Postgres roles had to be rotated to match .env.demo
# for real once the substitution was fixed.
ENV_FILE = os.environ.get("UPDATER_ENV_FILE", ".env")


def _own_label(label: str) -> str:
    container_id = os.environ.get("HOSTNAME", "")
    result = subprocess.run(
        ["docker", "inspect", container_id, "--format", f"{{{{ index .Config.Labels \"{label}\" }}}}"],
        capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


def _compose_project_name() -> str:
    """The project name compose actually used to create every sibling
    container (including this one) — read from this container's own
    label rather than inferred from a directory basename, since
    self-hosters clone this repo into all kinds of directory names and
    basename-inference would silently target the wrong (or no) project."""
    return _own_label("com.docker.compose.project")


def _project_host_dir() -> str:
    """Where the checkout lives on the HOST (mounted here as /workspace)."""
    return _own_label("com.docker.compose.project.working_dir")


def set_env_var(path: str, key: str, value: str) -> None:
    """Sets KEY=value in an env file, replacing an existing KEY= line or
    appending one, leaving every other line as it was. Written in place
    (not write-temp-then-rename) because the file is a single-file bind
    mount — a rename would swap out the inode the host never sees."""
    with open(path, "r+", encoding="utf-8") as f:
        lines = f.read().splitlines(keepends=True)
        new_line = f"{key}={value}\n"
        for i, line in enumerate(lines):
            if line.lstrip().startswith(f"{key}="):
                lines[i] = new_line
                break
        else:
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(new_line)
        f.seek(0)
        f.write("".join(lines))
        f.truncate()


def _services(compose: list[str], env: dict) -> dict:
    config = subprocess.run(
        compose + ["config", "--format", "json"], cwd=WORKSPACE, env=env, check=True, capture_output=True, text=True
    )
    return json.loads(config.stdout)["services"]


def _follows_updates(services: dict, version: str) -> bool:
    """Whether the compose file runs this project's resolver on IMAGE_TAG.
    Another resolver, or one pinned to a version, is the owner's choice."""
    return services.get("resolver", {}).get("image") == f"{_IMAGE}-resolver:{version}"


# The resolver in compose files from before v0.3.1, and what its two config
# files said.
_OLD_RESOLVERS = {"mvance/unbound:1.22.0", "mvance/unbound:latest"}
_OLD_TARGETS = {
    "/opt/unbound/etc/unbound/forward-records.conf",
    "/opt/unbound/etc/unbound/unbound.conf.d/overrides.conf",
}
_OLD_SETTINGS = {
    "forward-zone:", 'name: "."', "forward-tls-upstream: yes",
    "forward-addr: 1.1.1.1@853", "forward-addr: 1.0.0.1@853",
    "include: /opt/unbound/etc/unbound/unbound.conf.d/overrides.conf",
    "server:", "access-control: 172.28.0.0/24 allow", "cache-min-ttl: 0", "cache-max-negative-ttl: 60",
    "serve-expired-client-timeout: 1800",
}
RESOLVER_OVERRIDE = "/resolver.override.yml"


def _runs_old_default(services: dict) -> bool:
    """Whether the compose file still runs the resolver as we used to ship
    it. One with other settings is the owner's choice."""
    service = services.get("resolver", {})
    volumes = service.get("volumes") or []
    if service.get("image") not in _OLD_RESOLVERS or {v.get("target") for v in volumes} != _OLD_TARGETS:
        return False
    if service.get("command") or service.get("entrypoint") or service.get("environment"):
        return False
    settings = set()
    try:
        for volume in volumes:
            with open(volume["source"], encoding="utf-8") as f:
                settings |= {line.split("#", 1)[0].strip() for line in f}
    except (OSError, KeyError, UnicodeDecodeError):
        return False
    return settings - {""} == _OLD_SETTINGS


def _verify_pulled(services: dict, names: list[str], version: str) -> None:
    """Checks the images just pulled by digest, so what gets checked is what
    runs, whatever the tag points at by then."""
    for image in sorted({services[name]["image"] for name in names}):
        inspected = subprocess.run(
            ["docker", "image", "inspect", image, "--format", "{{json .RepoDigests}}"],
            check=True, capture_output=True, text=True,
        )
        repo = image.rpartition(":")[0]
        digests = [d for d in json.loads(inspected.stdout) or [] if d.startswith(f"{repo}@")]
        if not digests:
            raise UnverifiedImage(f"{image} didn't come from a registry")
        for digest in digests:
            verify(digest, version)


def _compose_command() -> list[str]:
    return [
        "docker", "compose", "-p", _compose_project_name(),
        "--env-file", f"{WORKSPACE}/{ENV_FILE}", "-f", f"{WORKSPACE}/{COMPOSE_FILE}",
    ]


def _run_update(version: str) -> bool:
    compose = _compose_command()
    # Overrides whatever IMAGE_TAG the env file might (not) define —
    # process environment takes precedence over --env-file in compose's
    # substitution order, so THIS is what actually controls which tag gets
    # pulled. Without it, `pull` always resolved to :latest regardless of
    # which version the admin console said was available — confirmed
    # live: harmless while :latest happened to get overwritten by every
    # prerelease (a since-fixed separate bug), broken for real once
    # :latest correctly went back to meaning "stable only" — pull would
    # then fetch an OLDER image than what's already running, missing
    # whatever migrations shipped after it.
    #
    # Deliberately NOT named APP_VERSION: that name is reserved for the
    # Dockerfile ARG baked into the image at build/publish time, which is
    # what the running app reports as its own version (app/config.py's
    # app_version). IMAGE_TAG only ever selects which tag `docker compose`
    # resolves for the image: line — it must never also become a container
    # env var, or it would win over (and permanently desync from) the
    # image's own correct baked-in APP_VERSION on every future container
    # recreation, since env_file-provided vars always override an image's
    # ENV instructions regardless of which image is actually running.
    env = {**os.environ, "IMAGE_TAG": version}
    try:
        services = _services(compose, env)
        names = ["api", "worker", "migrate", "updater"]
        old_default = _runs_old_default(services)
        if old_default:
            compose += ["-f", RESOLVER_OVERRIDE]
            services = _services(compose, env)
        resolver = _follows_updates(services, version)
        if resolver:
            names.append("resolver")
        elif "resolver" in services:
            print(f"the compose file runs its own resolver ({services['resolver'].get('image')}): left as it is", flush=True)
        subprocess.run(compose + ["pull", *names], cwd=WORKSPACE, env=env, check=True)
        _verify_pulled(services, names, version)
        # --no-deps on all: the database is a long-running, already-healthy
        # service with nothing to do with an app-code update — without
        # this, `run`/`up` evaluate the whole dependency graph and can
        # decide to recreate it too (confirmed live: this happened once,
        # tied to introducing this compose file's new structure — db came
        # back up cleanly on its existing volume, but a live db restart is
        # real disruption this shouldn't ever risk on a routine update).
        subprocess.run(compose + ["run", "--rm", "--no-deps", "migrate"], cwd=WORKSPACE, env=env, check=True)
        if resolver:
            _replace_resolver(version, services["updater"]["image"], old_default)
        subprocess.run(compose + ["up", "-d", "--no-deps", "api", "worker"], cwd=WORKSPACE, env=env, check=True)
        print(f"update to {version} completed successfully", flush=True)
    except subprocess.CalledProcessError as exc:
        print(f"update to {version} failed: {exc}", flush=True)
        return False
    except (UnverifiedImage, KeyError, ValueError) as exc:
        print(f"update to {version} refused, nothing changed: {exc}", flush=True)
        return False

    # Persist the tag, or the next manual `docker compose up -d` would put
    # api/worker back on the old image — on top of the newer schema the
    # migrate step just applied.
    try:
        set_env_var(f"{WORKSPACE}/{ENV_FILE}", "IMAGE_TAG", version)
    except OSError as exc:
        print(f"couldn't record IMAGE_TAG={version} in {ENV_FILE} — set it by hand: {exc}", flush=True)

    _self_update(version, services["updater"]["image"])
    return True


def _run_portainer_update(version: str) -> bool:
    """Portainer mode: Portainer redeploys the whole stack, this updater
    included, so this process usually ends before the answer comes back."""
    try:
        for repo in PORTAINER_IMAGES:
            verify(f"{repo}:{version}", version)
    except UnverifiedImage as exc:
        print(f"update to {version} refused, nothing changed: {exc}", flush=True)
        return False
    print(f"asking Portainer to redeploy the stack on {version}", flush=True)
    try:
        portainer_update.Portainer.from_env().redeploy(version)
        print(f"Portainer accepted the update to {version}: it pulls the images and redeploys the stack", flush=True)
    except portainer_update.PortainerError as exc:
        print(f"update to {version} failed: {exc}", flush=True)
        return False
    return True


def _install(version: str) -> None:
    """Remembers the version from the start, so a second click can't start
    it twice, and forgets it when it failed, so it can be tried again."""
    global _installed
    before, _installed = _installed, version
    run = _run_portainer_update if portainer_update.portainer_mode() else _run_update
    with _busy:
        if not run(version):
            _installed = before


def _compose_on_host(version: str, image: str, up: list[str], override: bool = False) -> tuple[list[str], list[str]]:
    """(docker run options, compose command) for `docker compose up` from a
    throwaway container of the new updater image, with the checkout at its
    real host path: compose resolves relative bind mounts (this service's own
    `.:/workspace`) against the project directory, and the Docker daemon reads
    the result as a host path — so the project directory compose sees has to
    BE the host path, or a service would come up with a mount from a
    nonexistent host dir."""
    host_dir = _project_host_dir()
    options = [
        "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "-v", f"{host_dir}:{host_dir}:ro",
        "-e", f"IMAGE_TAG={version}",
    ]
    command = [
        "docker", "compose", "-p", _compose_project_name(), "--project-directory", host_dir,
        "--env-file", f"{host_dir}/{ENV_FILE}", "-f", f"{host_dir}/{COMPOSE_FILE}",
        *(["-f", RESOLVER_OVERRIDE] if override else []),
        "up", "-d", "--no-deps", *up,
    ]
    return options, command


def _start_resolver(version: str, image: str, override: bool) -> None:
    options, command = _compose_on_host(version, image, ["--wait", "--wait-timeout", "60", "resolver"], override)
    subprocess.run(
        ["docker", "run", "--rm", *options, "--entrypoint", command[0], image, *command[1:]], check=True, timeout=180
    )


def _replace_resolver(version: str, image: str, old_default: bool = False) -> None:
    """Before the api and worker, so they start with it running. DNS checks
    fail for the few seconds in between; the rest of the update goes on if
    this doesn't work. With old_default the compose file still names the old
    resolver, which then comes back."""
    try:
        _start_resolver(version, image, old_default)
        print(f"resolver updated to {version}", flush=True)
        if old_default:
            print(f"{COMPOSE_FILE} still names the old resolver: `docker compose up` brings that one back", flush=True)
        return
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"resolver update to {version} failed (the app is still updated): {exc}", flush=True)
    if old_default:
        try:
            _start_resolver(version, image, False)
            print("the old resolver is running again", flush=True)
        except (subprocess.SubprocessError, OSError) as exc:
            print(f"couldn't start the old resolver again: {exc}", flush=True)


def _replace_old_resolver() -> None:
    """When this updater starts: an update from before this version was run by
    the old updater, which left the old resolver in place."""
    try:
        image = subprocess.run(
            ["docker", "inspect", os.environ.get("HOSTNAME", ""), "--format", "{{.Config.Image}}"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        repo, _, version = image.rpartition(":")
        if repo != f"{_IMAGE}-updater" or _parse_version(version) is None:
            return
        env = {**os.environ, "IMAGE_TAG": version}
        compose = _compose_command()
        if not _runs_old_default(_services(compose, env)):
            return
        running = subprocess.run(
            ["docker", "ps", "--filter", f"label=com.docker.compose.project={_compose_project_name()}",
             "--filter", "label=com.docker.compose.service=resolver", "--format", "{{.Image}}"],
            check=True, capture_output=True, text=True,
        ).stdout.split()
        if len(running) != 1 or running[0] not in _OLD_RESOLVERS:
            return
        compose += ["-f", RESOLVER_OVERRIDE]
        services = _services(compose, env)
        subprocess.run(compose + ["pull", "resolver"], cwd=WORKSPACE, env=env, check=True)
        _verify_pulled(services, ["resolver"], version)
    except (subprocess.SubprocessError, OSError, UnverifiedImage, KeyError, ValueError) as exc:
        print(f"the old resolver stays: {exc}", flush=True)
        return
    _replace_resolver(version, image, True)


def _replace_old_resolver_soon() -> None:
    # Whatever started this container may still be starting the others.
    time.sleep(30)
    with _busy:
        _replace_old_resolver()


def _self_update(version: str, image: str) -> None:
    """Replaces this container with the new updater image. It can't
    recreate itself directly (stopping this container kills the compose
    process mid-way), so a throwaway container from the NEW image does it,
    after a short delay so this process can finish logging."""
    try:
        options, command = _compose_on_host(version, image, ["updater"])
        subprocess.run(
            ["docker", "run", "-d", "--rm", *options, "--entrypoint", "sh", image,
             "-c", f"sleep 3 && exec {shlex.join(command)}"],
            check=True,
        )
        print(f"updater self-update to {version} scheduled", flush=True)
    except subprocess.CalledProcessError as exc:
        print(f"updater self-update to {version} failed (api/worker are updated): {exc}", flush=True)


class Handler(BaseHTTPRequestHandler):
    # A stalled client is dropped instead of holding the server.
    timeout = 10

    def do_POST(self) -> None:
        if self.path != "/trigger":
            self.send_response(404)
            self.end_headers()
            return

        token = self.headers.get("X-Updater-Token", "")
        if not SHARED_SECRET or not hmac.compare_digest(token, SHARED_SECRET):
            self.send_response(401)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b"{}"
        try:
            version = json.loads(body)["version"]
            if not isinstance(version, str) or not version:
                raise ValueError
        except (json.JSONDecodeError, KeyError, ValueError):
            self.send_response(400)
            self.end_headers()
            self.wfile.write(json.dumps({"error": "missing or invalid 'version' in request body"}).encode())
            return

        problem = portainer_update.config_problem()
        if problem:
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": problem}).encode())
            return

        refusal = check_requested_version(version, version_floor(_running_version()))
        if refusal is not None:
            self.send_response(409)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": refusal}).encode())
            return

        # Responds before starting the update, not after — `docker compose
        # up -d api worker` recreates the very api container whose request
        # triggered this, so a synchronous response would never make it
        # back on a successful update.
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "started", "version": version}).encode())

        threading.Thread(target=_install, args=(version,), daemon=True).start()

    def log_message(self, format: str, *args) -> None:
        print(f"{self.address_string()} - {format % args}", flush=True)


if __name__ == "__main__":
    if not SHARED_SECRET:
        print("UPDATER_SHARED_SECRET is unset — in-app updates are off, so nothing listens here", flush=True)
        # Waits instead of exiting: `restart: unless-stopped` would otherwise
        # start this container again and again.
        threading.Event().wait()
    if portainer_update.portainer_mode():
        problem = portainer_update.config_problem()
        print(f"SETUP PROBLEM: {problem}" if problem else "configured for Portainer stack updates", flush=True)
    else:
        print(f"configured for {COMPOSE_FILE} (env: {ENV_FILE})", flush=True)
        threading.Thread(target=_replace_old_resolver_soon, daemon=True).start()
    # One request at a time: only the api calls this.
    server = HTTPServer(("0.0.0.0", 9999), Handler)
    print("updater listening on :9999", flush=True)
    server.serve_forever()
