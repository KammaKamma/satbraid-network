FROM rust:1.98.1-bookworm
WORKDIR /src
ENV CARGO_TARGET_DIR=/opt/target
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY adapters adapters
RUN cargo build --locked --manifest-path adapters/mcp/Cargo.toml \
 && cargo build --locked --manifest-path adapters/relay/Cargo.toml \
 && cargo build --locked --manifest-path adapters/nostr/Cargo.toml --example lab_probe \
 && cargo build --locked --manifest-path adapters/desktop/Cargo.toml \
  && cargo test --locked --manifest-path adapters/kernel-host/Cargo.toml --test approved_cln_regtest --no-run \
  && cargo test --locked --manifest-path adapters/kernel-host/Cargo.toml --test seller_settlement_regtest --no-run \
  && cargo test --locked --manifest-path adapters/lightning/Cargo.toml --test cln_regtest --no-run \
  && find /opt/target/debug/deps -maxdepth 1 -type f -executable -name 'approved_cln_regtest-*' -exec cp {} /usr/local/bin/lab-approved-cln \; \
  && find /opt/target/debug/deps -maxdepth 1 -type f -executable -name 'seller_settlement_regtest-*' -exec cp {} /usr/local/bin/lab-seller-settlement \; \
  && find /opt/target/debug/deps -maxdepth 1 -type f -executable -name 'cln_regtest-*' -exec cp {} /usr/local/bin/lab-cln \;
ENV PATH=/opt/target/debug:/opt/target/debug/examples:$PATH
WORKDIR /work
ENTRYPOINT []
