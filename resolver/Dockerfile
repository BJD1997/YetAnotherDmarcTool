# DNSSEC-validating Unbound: a service of its own in Docker Compose, a sidecar
# of the api and worker on Azure Container Apps (which has no UDP ingress).
FROM alpine:3.25.1

# upgrade: security fixes since the base image was built.
# setcap: port 53 as a non-root user, where the platform doesn't allow that by itself.
RUN apk upgrade --no-cache && apk add --no-cache unbound ca-certificates libcap-setcap \
    && setcap cap_net_bind_service=+ep /usr/sbin/unbound && apk del --no-cache libcap-setcap
COPY resolver/unbound.conf /etc/unbound/unbound.conf
RUN unbound-checkconf /etc/unbound/unbound.conf

USER unbound
EXPOSE 53/udp 53/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
    CMD nslookup -type=soa . 127.0.0.1 >/dev/null || exit 1
CMD ["unbound", "-d", "-c", "/etc/unbound/unbound.conf"]
