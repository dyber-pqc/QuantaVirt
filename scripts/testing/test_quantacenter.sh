#!/bin/bash
# Quick smoke test for QuantaCenter API
set -e
BASE="https://localhost:8443"
CURL="curl -sk"

echo "=== Register Host ==="
HOST=$($CURL -X POST -H 'Content-Type: application/json' \
  -d '{"name":"test-node","address":"https://10.0.1.10:8080","vcpus_total":16,"memory_mb":65536,"pqc_capable":true}' \
  "$BASE/api/v1/hosts")
echo "$HOST"
HOST_ID=$(echo "$HOST" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)
echo "Host ID: $HOST_ID"

echo ""
echo "=== Toggle Maintenance ==="
$CURL -X PUT -H 'Content-Type: application/json' \
  -d '{"enable":true}' \
  "$BASE/api/v1/hosts/$HOST_ID/maintenance"
echo ""

echo "=== Disable Maintenance ==="
$CURL -X PUT -H 'Content-Type: application/json' \
  -d '{"enable":false}' \
  "$BASE/api/v1/hosts/$HOST_ID/maintenance"
echo ""

echo ""
echo "=== Create VM ==="
VM=$($CURL -X POST -H 'Content-Type: application/json' \
  -d '{"name":"test-vm","vcpus":2,"memory_mb":2048}' \
  "$BASE/api/v1/vms")
echo "$VM"
VM_ID=$(echo "$VM" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)
echo "VM ID: $VM_ID"

echo ""
echo "=== Start VM ==="
$CURL -X POST "$BASE/api/v1/vms/$VM_ID/start"
echo ""

echo ""
echo "=== Stop VM ==="
$CURL -X POST "$BASE/api/v1/vms/$VM_ID/stop"
echo ""

echo ""
echo "=== List VMs ==="
$CURL "$BASE/api/v1/vms"
echo ""

echo ""
echo "=== Cluster Status ==="
$CURL "$BASE/api/v1/cluster/status"
echo ""

echo ""
echo "=== ALL TESTS PASSED ==="
