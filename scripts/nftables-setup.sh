#!/usr/bin/env bash
#
# SentinelX NGFW - nftables setup
# Purpose: Controlled NFQUEUE configuration for the isolated lab interface.
#
# SAFETY:
# - Never flush the global nftables ruleset.
# - Never intercept management interface enp0s8.
# - Never intercept WAN interface enp0s3.
# - Never queue locally generated OUTPUT traffic.
# - Use dedicated table: inet sentinelx
# - NFQUEUE number: 100

set -Eeuo pipefail
# Configuration
TABLE_FAMILY="inet"
TABLE_NAME="sentinelx"
QUEUE_NUMBER="100"

LAB_INTERFACE="enp0s9"
SERVER_INTERFACE="enp0s10"
MANAGEMENT_INTERFACE="enp0s8"
WAN_INTERFACE="enp0s3"

# Require root privileges
if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Run this script with sudo."
    exit 1
fi
# Verify required commands
for command in nft ip; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "ERROR: Required command not found: $command"
        exit 1
    fi
done

# Verify network interfaces exist
for interface in "$LAB_INTERFACE" "$SERVER_INTERFACE" "$MANAGEMENT_INTERFACE" "$WAN_INTERFACE"; do
    if ! ip link show "$interface" >/dev/null 2>&1; then
        echo "ERROR: Network interface not found: $interface"
        exit 1
    fi
done
# Refuse to overwrite an existing SentinelX ruleset
if nft list table "$TABLE_FAMILY" "$TABLE_NAME" >/dev/null 2>&1; then
    echo "ERROR: Table $TABLE_FAMILY $TABLE_NAME already exists."
    echo "Refusing to modify an existing ruleset."
    exit 1
fi

# Confirm interface separation
interfaces=("$LAB_INTERFACE" "$SERVER_INTERFACE" "$MANAGEMENT_INTERFACE" "$WAN_INTERFACE")
for ((i = 0; i < ${#interfaces[@]}; i++)); do
    for ((j = i + 1; j < ${#interfaces[@]}; j++)); do
        if [[ "${interfaces[i]}" == "${interfaces[j]}" ]]; then
            echo "ERROR: Interface configuration contains a duplicate: ${interfaces[i]}"
            exit 1
        fi
    done
done
# Track whether this script created its own table
TABLE_CREATED=0

# Roll back only the table created by this script if setup fails
rollback_on_error() {
    local exit_code=$?

    if [[ "$TABLE_CREATED" -eq 1 ]]; then
        echo "ERROR: Setup failed. Rolling back SentinelX nftables table."
        nft delete table "$TABLE_FAMILY" "$TABLE_NAME" || true
    fi

    exit "$exit_code"
}

trap rollback_on_error ERR
# Create the dedicated SentinelX nftables table
nft add table "$TABLE_FAMILY" "$TABLE_NAME"
TABLE_CREATED=1

# Create INPUT and FORWARD base chains
nft add chain "$TABLE_FAMILY" "$TABLE_NAME" input \
    '{ type filter hook input priority filter; policy accept; }'
nft add chain "$TABLE_FAMILY" "$TABLE_NAME" forward \
    '{ type filter hook forward priority filter; policy drop; }'

echo "SentinelX nftables table and base chains created."

# Queue incoming lab traffic destined for the firewall
nft add rule "$TABLE_FAMILY" "$TABLE_NAME" input \
    iifname "$LAB_INTERFACE" counter queue num "$QUEUE_NUMBER"

# Queue client-to-server traffic for SentinelX inspection.
nft add rule "$TABLE_FAMILY" "$TABLE_NAME" forward \
    iifname "$LAB_INTERFACE" oifname "$SERVER_INTERFACE" counter queue num "$QUEUE_NUMBER"

# NFQUEUE accept verdict continues to this explicit allow rule.
nft add rule "$TABLE_FAMILY" "$TABLE_NAME" forward \
    iifname "$LAB_INTERFACE" oifname "$SERVER_INTERFACE" accept

# Queue established/related return traffic so connection tracking
# observes both directions of the TCP handshake.
nft add rule "$TABLE_FAMILY" "$TABLE_NAME" forward \
    iifname "$SERVER_INTERFACE" oifname "$LAB_INTERFACE" \
    ct state established,related counter queue num "$QUEUE_NUMBER"

# NFQUEUE accept verdict continues to this explicit return allow rule.
nft add rule "$TABLE_FAMILY" "$TABLE_NAME" forward \
    iifname "$SERVER_INTERFACE" oifname "$LAB_INTERFACE" \
    ct state established,related accept

echo "SentinelX NFQUEUE rules configured."
echo "Queue number: $QUEUE_NUMBER"
echo "Client interface: $LAB_INTERFACE"
echo "Server interface: $SERVER_INTERFACE"
# Disable automatic rollback after successful setup
trap - ERR

echo "SentinelX nftables setup completed successfully."

