# The monster-business bridge: serves a company's decrypted customer data as plain JSON on its own network
# (README.md, "Docker: the bridge"). Built by build.sh from the command-line jar.
# eclipse-temurin:21-jre-alpine, pinned by digest (the multi-platform index); to update:
#   docker buildx imagetools inspect eclipse-temurin:21-jre-alpine   (the Digest line)
FROM eclipse-temurin:21-jre-alpine@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70

LABEL org.opencontainers.image.title="monster-business bridge" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.url="https://mycontact.monster" \
      org.opencontainers.image.source="https://github.com/gongsearch/monster-business" \
      org.opencontainers.image.description="The monster-business bridge: serves a company's decrypted mycontact.monster customer data as JSON on its own network"

RUN addgroup -S monster && adduser -S -G monster -h /data monster \
    && mkdir -p /data /opt/monster-business && chown monster:monster /data && chmod 700 /data
COPY monster-business.jar LICENSE /opt/monster-business/

USER monster
# inside its own network namespace the bridge listens on all of the container's addresses (publish the port on
# 127.0.0.1 or a private address only); outside Docker it defaults to 127.0.0.1
ENV MONSTER_STATE_DIR=/data PORT=8080 MONSTER_BRIDGE_HOST=0.0.0.0
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
    CMD wget -q -O /dev/null "http://127.0.0.1:${PORT}/health" || exit 1
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/opt/monster-business/monster-business.jar"]
CMD ["serve"]
