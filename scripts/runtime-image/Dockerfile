# The gvx runtime image: the static rungvx of a release on distroless/static.
# release.yml builds it for linux/amd64 and linux/arm64 and pushes it to
# ghcr.io. The build context holds one directory for each architecture with
# the rungvx binary and its license files, and an empty cache directory.
# See docs/recipes/snapshot-image.md.
FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETARCH
COPY --chown=65532:65532 ${TARGETARCH}/rungvx /usr/local/bin/rungvx
COPY ${TARGETARCH}/LICENSE ${TARGETARCH}/THIRD_PARTY_LICENSES.txt /usr/share/doc/rungvx/
# UID 65532 owns the layer cache, so the image needs no writable home.
COPY --chown=65532:65532 cache /cache
ENV XDG_CACHE_HOME=/cache
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rungvx"]
