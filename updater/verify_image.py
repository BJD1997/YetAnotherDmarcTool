"""Checks that a release image was built by this project's own release
workflow, for exactly the version asked for, before the updater runs it.

The release workflow (.github/workflows/release.yml) stores signed build
provenance next to each image. The signature names the workflow and the git
tag it ran for, so an image from anywhere else, an unsigned one, or an older
release under a newer tag is refused. cosign does the checking."""

import os
import subprocess

SIGNER = "https://github.com/BJD1997/YetAnotherDmarcTool/.github/workflows/release.yml@refs/tags/{version}"
ISSUER = "https://token.actions.githubusercontent.com"
TIMEOUT_SECONDS = 120


class UnverifiedImage(Exception):
    pass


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
