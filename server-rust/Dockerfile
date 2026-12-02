FROM rust:alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target x86_64-unknown-linux-musl \
    && strip target/x86_64-unknown-linux-musl/release/parola-sync

FROM scratch
COPY --from=builder /src/target/x86_64-unknown-linux-musl/release/parola-sync /parola-sync
ENV PAROLA_BIND=0.0.0.0:8732
EXPOSE 8732
ENTRYPOINT ["/parola-sync"]
CMD ["serve", "/data/sync.db"]
