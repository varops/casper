FROM rust:1.100-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config ca-certificates time && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN rustup component add rustfmt clippy
COPY . .
RUN cargo build --locked --release -p casper

FROM build AS test
RUN sh scripts/notices-check.sh && cargo fmt -p casper -p casper-providers --check && cargo clippy -p casper --all-targets -- -D warnings && cargo test -p casper -p casper-providers

# The adopted approval tests compare against a real bash; their table encodes
# newer bash parsing than Debian bookworm's 5.2.15 and expect dash as `sh`.
FROM rust:1.100-slim-trixie AS baseline
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl dash procps libcap2-bin && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN bash --version | head -n 1 && cargo test --locked --no-fail-fast -p casper-core -p casper-providers -p casper-approval -p casper-net -p casper-testkit -p casper-state -p casper-gateway -p casper-cron -p casper-tools

FROM debian:bookworm-slim AS runtime
RUN groupadd --gid 10001 casper && useradd --uid 10001 --gid 10001 --no-create-home casper \
    && mkdir -p /var/lib/casper /etc/casper \
    && chown casper:casper /var/lib/casper && chmod 0700 /var/lib/casper
COPY --from=build /src/target/release/casper /usr/local/bin/casper
COPY config.example.yaml /etc/casper/config.yaml
COPY LICENSE LICENSE-MIT NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/casper/
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/casper"]
CMD ["start"]
