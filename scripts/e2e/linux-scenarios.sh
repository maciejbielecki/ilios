#!/usr/bin/env bash
# Harmless activity on a Linux host that the built-in detection rules should pick up.
# Run as root on the machine where the ILIOS agent runs. Everything is removed again.
set -u

echo "[1] cron persistence: create and remove a file in /etc/cron.d"
echo '# ilios e2e test - harmless comment only' > /etc/cron.d/ilios-e2e-test
sleep 3
rm -f /etc/cron.d/ilios-e2e-test

echo "[2] decode-and-execute: base64 piped to a shell (payload is: echo ilios-e2e)"
# The trailing sleep keeps the process alive long enough for hosts where the agent has to
# poll /proc (containers, WSL2); with kernel process events it is caught either way.
bash -c 'echo ZWNobyBpbGlvcy1lMmU= | base64 -d | sh; sleep 5; true'

echo "[3] SSH brute force: 12 failed logins for unknown users against the local sshd"
for i in $(seq 1 12); do
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=none -o ConnectTimeout=3 -o LogLevel=ERROR \
      "ilios-e2e-nouser$i@127.0.0.1" true 2>/dev/null
done
echo "done"
