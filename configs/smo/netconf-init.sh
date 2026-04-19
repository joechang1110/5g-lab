#!/bin/sh
# First-boot setup for the SMO O1 NETCONF endpoint (netopeer2).
# Idempotent: re-running only refreshes passwords and NACM policy.
set -eu

STATE=/var/lib/smo-netconf-init.done

# Predictable passwords for tests: admin 'netconf' (full), 'ro' (read-only).
echo 'netconf:netconf' | chpasswd
id ro >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin ro
echo 'ro:ro' | chpasswd

# Bump netopeer2-server verbosity so RPCs land in stderr -> supervisord -> docker logs
# (serves as the audit log surface for TS 104 105 O1.3 checks).
if ! grep -q 'netopeer2-server -d -v2' /etc/supervisord.conf; then
  sed -i 's|netopeer2-server -d$|netopeer2-server -d -v2|' /etc/supervisord.conf
fi

# Load NACM policy (deny-by-default write/exec; explicit permits for o1-admins /
# read-only permits for o1-readers). sysrepo persists in /etc/sysrepo so second
# boot is a no-op if nothing changed.
if command -v sysrepocfg >/dev/null 2>&1; then
  sysrepocfg --datastore=startup --format=xml --module=ietf-netconf-acm \
    --import=/nacm.xml >/dev/null 2>&1 || true
  sysrepocfg --datastore=running --format=xml --module=ietf-netconf-acm \
    --import=/nacm.xml >/dev/null 2>&1 || true
fi

touch "$STATE"
