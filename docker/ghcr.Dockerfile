FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN for attempt in 1 2 3; do \
      apk add --no-cache ca-certificates tzdata iptables && exit 0; \
      sleep "$attempt"; \
    done; exit 1
COPY geodata/ /root/.config/mihomo/
VOLUME ["/root/.config/mihomo/"]

ARG TARGETARCH
COPY --chmod=0755 bin/mihomo-${TARGETARCH} /mihomo
ENTRYPOINT ["/mihomo"]
