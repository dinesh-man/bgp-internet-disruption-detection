# Keycloak with its configuration built in ("kc.sh build"), so the container
# starts with --optimized and needs no write access to its installation: the
# root filesystem stays read-only.
ARG KEYCLOAK=quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165

FROM ${KEYCLOAK} AS build
ENV KC_DB=postgres \
    KC_HEALTH_ENABLED=true \
    KC_METRICS_ENABLED=true \
    KC_FEATURES=passkeys
RUN /opt/keycloak/bin/kc.sh build

FROM ${KEYCLOAK}
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/dinesh-man/bgp-internet-disruption-detection" \
      org.opencontainers.image.title="keycloak" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /opt/keycloak/ /opt/keycloak/
USER 1000
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
