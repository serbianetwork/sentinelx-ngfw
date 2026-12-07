# SentinelX NGFW

SentinelX is an experimental Linux-based Next-Generation Firewall written in Rust. It uses Linux nftables and Netfilter NFQUEUE to inspect packets and enforce configurable firewall policies.

**Status:** Active development. Intended for isolated security testing, not production deployment.

## Current Features

- IPv4 and IPv6 packet parsing and validation.
- IPv4 and IPv6 fragment handling and reassembly.
- Stateful TCP connection tracking.
- TCP sequence and receive-window validation.
- Firewall rules with default-deny policy.
- DNS, HTTP and TLS-related application inspection components.
- TCP stream reassembly.
- NFQUEUE packet filtering.
- IPv4 TCP reset generation for supported rejection cases.
- Runtime statistics and graceful shutdown.

## Architecture

The engine includes packet parsing, fragment reassembly, connection tracking, application inspection, policy evaluation, and NFQUEUE integration.

Main source directories:

- `engine/src/packet_parser.rs`: Packet parsing.
- `engine/src/fragment_reassembly.rs`: Fragment handling.
- `engine/src/connection_tracker.rs`: Connection tracking.
- `engine/src/dpi/`: Application protocol inspection.
- `engine/src/nfqueue/`: Linux NFQUEUE integration.
- `engine/src/policy.rs`: Firewall policy.
- `config/firewall.json`: Firewall configuration.
- `scripts/nftables-setup.sh`: Lab nftables setup.

## Requirements

- Linux with Netfilter NFQUEUE support.
- Rust and Cargo with Rust 2024 edition support.
- nftables and iproute2.
- `libnetfilter_queue` development library.
- C build tools.

Ubuntu prerequisites:

    sudo apt update
    sudo apt install -y build-essential pkg-config libnetfilter-queue-dev nftables iproute2

## Build and Test

From the `engine` directory:

    cargo build --release
    cargo test
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings

## Run

The default mode validates the firewall configuration and evaluates a sample packet. It does not filter live traffic.

    cargo run

For the NFQUEUE runtime, first review the lab setup script and verify the interface names. Then:

    sudo ../scripts/nftables-setup.sh
    cargo build --release
    sudo ./target/release/engine --runtime

The runtime currently uses NFQUEUE 100 and the `enp0s9` lab interface.

## Current Limitations

- The setup script queues incoming lab traffic through the INPUT hook.
- This is not yet a complete routed gateway or transparent proxy.
- Locally generated OUTPUT traffic is deliberately excluded.
- TCP reset generation is IPv4-specific.
- TLS-related inspection does not imply TLS decryption.
- Interface names and network assumptions are lab-specific.

Use an isolated virtual network for testing. Do not rely on this experimental implementation as the sole security boundary of a production network.

## Roadmap

Future work includes routed gateway support, FORWARD-hook processing, expanded application inspection, DoS protections, web application firewall capabilities, proxy firewall architectures, and additional security testing.

Roadmap items are planned work, not completed features.

## License

No license has been declared. All rights are reserved until a license is added.
