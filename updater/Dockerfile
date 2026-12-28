# Deliberately minimal and purpose-built rather than a general-purpose
# webhook runner — this container gets Docker socket access (see
# docker-compose.yml's updater service), which is host-root-equivalent,
# so every extra dependency here is extra attack surface. See server.py's
# own header comment for the full risk writeup.
FROM docker:27-cli

RUN apk add --no-cache docker-cli-compose python3

# Checks who built a release image (verify_image.py).
COPY --from=ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d /ko-app/cosign /usr/local/bin/cosign

COPY server.py /server.py
COPY verify_image.py /verify_image.py
COPY resolver.override.yml /resolver.override.yml
# Azure Container Apps has no Docker socket: there the same image runs as a
# manually started job with azure_update.py as its command instead.
COPY azure_update.py /azure_update.py
COPY portainer_update.py /portainer_update.py

EXPOSE 9999

ENTRYPOINT ["python3", "/server.py"]
