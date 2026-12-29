"""Checks that a release image was built by this project's own release
workflow, for exactly the version asked for, before the updater runs it.

The release workflow (.github/workflows/release.yml) stores signed build
provenance next to each image. The signature names the workflow and the git
tag it ran for, so an image from anywhere else, an unsigned one, or an older
release under a newer tag is refused. cosign does the checking."""

import json
import os
import re
import subprocess
import urllib.request

SIGNER = "https://github.com/BJD1997/YetAnotherDmarcTool/.github/workflows/release.yml@refs/tags/{version}"
ISSUER = "https://token.actions.githubusercontent.com"
TIMEOUT_SECONDS = 120
MANIFEST_TYPES = ", ".join((
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json",
))


class UnverifiedImage(Exception):
    pass


def pinned(repo: str, version: str) -> str:
    """repository@digest for what the version's tag points at now. A tag can
    be moved after the check, a digest can't."""
    host, _, name = repo.partition("/")
    try:
        with urllib.request.urlopen(f"https://{host}/token?service={host}&scope=repository:{name}:pull", timeout=30) as r:
            token = json.load(r)["token"]
        request = urllib.request.Request(
            f"https://{host}/v2/{name}/manifests/{version}", method="HEAD",
            headers={"Authorization": f"Bearer {token}", "Accept": MANIFEST_TYPES},
        )
        with urllib.request.urlopen(request, timeout=30) as r:
            digest = r.headers.get("Docker-Content-Digest") or ""
    except (OSError, ValueError, KeyError) as exc:
        raise UnverifiedImage(f"couldn't look up {repo}:{version}: {exc}") from exc
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise UnverifiedImage(f"the registry gave no digest for {repo}:{version}")
    return f"{repo}@{digest}"


def verify(image: str, version: str) -> None:
    """`image` is a full reference: repository:tag or repository@digest."""
    command = [
        "cosign", "verify-attestation", "--type", "slsaprovenance1",
        "--certificate-oidc-issuer", ISSUER, "--certificate-identity", SIGNER.format(version=version), image,
    ]
    env = {**os.environ, "HOME": "/tmp", "TUF_ROOT": "/tmp/sigstore"}
    try:
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UnverifiedImage(f"couldn't check who built {image}: {exc}") from exc
    if result.returncode != 0:
        reason = (result.stderr.strip().splitlines() or ["no reason given"])[-1][:300]
        raise UnverifiedImage(f"{image} isn't signed by the release workflow for {version}: {reason}")
