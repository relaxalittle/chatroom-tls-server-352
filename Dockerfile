FROM rust:latest
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN cargo build --release
EXPOSE 3500
CMD ["./target/release/tls_server"]
