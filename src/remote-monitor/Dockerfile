# Standalone source build Dockerfile (for manual builds from the workspace root:
#   docker build -f src/remote-monitor/Dockerfile -t nervctf-monitor:latest .)
# Note: `nervctf setup` / `nervctf setup --upgrade` generate their own Dockerfile
# in nervctf_playbook.yml and nervctf_upgrade_playbook.yml.
FROM rust:bookworm AS builder

WORKDIR /src
COPY . .

RUN cargo build --release --locked -p remote-monitor

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg libsqlite3-0 openssh-client && \
    install -m 0755 -d /etc/apt/keyrings && \
    curl -fsSL https://download.docker.com/linux/debian/gpg \
      | gpg --dearmor -o /etc/apt/keyrings/docker.gpg && \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
      https://download.docker.com/linux/debian bookworm stable" \
      > /etc/apt/sources.list.d/docker.list && \
    apt-get update && \
    apt-get install -y --no-install-recommends docker-ce-cli docker-buildx-plugin docker-compose-plugin && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/remote-monitor /usr/local/bin/remote-monitor

ENV MONITOR_BIND=0.0.0.0
ENV MONITOR_PORT=33133

EXPOSE 33133

CMD ["/usr/local/bin/remote-monitor"]
