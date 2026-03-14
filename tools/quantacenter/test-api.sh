#!/bin/bash
# ===========================================================================
# QuantaCenter API Smoke Test
# Usage: bash test-api.sh <admin-password>
# Requires: curl, jq
# ===========================================================================

set -e
BASE="http://localhost:8443/api/v1"
PASS="${1:?Usage: bash test-api.sh <admin-password>}"
PASS_COUNT=0
FAIL_COUNT=0

pass() { PASS_COUNT=$((PASS_COUNT + 1)); echo "  PASS: $1"; }
fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); echo "  FAIL: $1 — $2"; }

check_status() {
    local label="$1" expected="$2" actual="$3"
    if [ "$actual" = "$expected" ]; then
        pass "$label (HTTP $actual)"
    else
        fail "$label" "expected HTTP $expected, got $actual"
    fi
}

echo "==========================================="
echo " QuantaCenter API Smoke Test"
echo "==========================================="

# ------------------------------------------------------------------
echo ""
echo "--- 1. Unauthenticated access should be rejected ---"
CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/users")
check_status "GET /users without token" "401" "$CODE"

CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/hosts")
check_status "GET /hosts without token" "401" "$CODE"

CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/vms")
check_status "GET /vms without token" "401" "$CODE"

# ------------------------------------------------------------------
echo ""
echo "--- 2. Login as admin ---"
LOGIN=$(curl -s "$BASE/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\"}")
TOKEN=$(echo "$LOGIN" | jq -r '.token // empty')
if [ -n "$TOKEN" ]; then
    pass "Login succeeded — got JWT token"
else
    fail "Login" "$(echo "$LOGIN" | jq -r '.error // "no token"')"
    echo "Cannot continue without a token. Exiting."
    exit 1
fi
AUTH="Authorization: Bearer $TOKEN"

# ------------------------------------------------------------------
echo ""
echo "--- 3. Whoami ---"
WHOAMI=$(curl -s "$BASE/auth/whoami" -H "$AUTH")
ROLE=$(echo "$WHOAMI" | jq -r '.role')
USERNAME=$(echo "$WHOAMI" | jq -r '.username')
if [ "$ROLE" = "admin" ] && [ "$USERNAME" = "admin" ]; then
    pass "Whoami: role=$ROLE, username=$USERNAME"
else
    fail "Whoami" "got role=$ROLE, username=$USERNAME"
fi

# ------------------------------------------------------------------
echo ""
echo "--- 4. List resources (authenticated) ---"
for endpoint in users hosts vms projects webhooks; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/$endpoint" -H "$AUTH")
    check_status "GET /$endpoint" "200" "$CODE"
done

# ------------------------------------------------------------------
echo ""
echo "--- 5. Create operator user ---"
CREATE_USER=$(curl -s -w "\n%{http_code}" "$BASE/users" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"username":"operator1","password":"Oper1234!","role":"operator"}')
USER_CODE=$(echo "$CREATE_USER" | tail -1)
check_status "POST /users (create operator1)" "201" "$USER_CODE"

# ------------------------------------------------------------------
echo ""
echo "--- 6. Login as operator + test RBAC ---"
OP_LOGIN=$(curl -s "$BASE/auth/login" \
    -H "Content-Type: application/json" \
    -d '{"username":"operator1","password":"Oper1234!"}')
OP_TOKEN=$(echo "$OP_LOGIN" | jq -r '.token // empty')
if [ -n "$OP_TOKEN" ]; then
    pass "Operator login succeeded"
else
    fail "Operator login" "$(echo "$OP_LOGIN" | jq -r '.error // "no token"')"
fi
OP_AUTH="Authorization: Bearer $OP_TOKEN"

# Operator CAN read VMs
CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/vms" -H "$OP_AUTH")
check_status "Operator GET /vms (should 200)" "200" "$CODE"

# Operator CANNOT read users (admin-only, per-handler check)
CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/users" -H "$OP_AUTH")
check_status "Operator GET /users (should 403)" "403" "$CODE"

# Operator CANNOT write HA config (admin-only writes)
CODE=$(curl -s -o /dev/null -w "%{http_code}" -X PUT "$BASE/ha/vms/fake-vm" \
    -H "$OP_AUTH" -H "Content-Type: application/json" -d '{"ha_enabled":true}')
check_status "Operator PUT /ha/vms (should 403)" "403" "$CODE"

# ------------------------------------------------------------------
echo ""
echo "--- 7. Create webhook ---"
WH_RESP=$(curl -s -w "\n%{http_code}" "$BASE/webhooks" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"test-hook","url":"https://httpbin.org/post","secret":"my-secret","events":["*"]}')
WH_CODE=$(echo "$WH_RESP" | tail -1)
check_status "POST /webhooks (create)" "201" "$WH_CODE"

WHID=$(curl -s "$BASE/webhooks" -H "$AUTH" | jq -r '.[0].id // empty')
if [ -n "$WHID" ]; then
    pass "Webhook ID: $WHID"

    # Test delivery
    TEST_RESP=$(curl -s -w "\n%{http_code}" -X POST "$BASE/webhooks/$WHID/test" -H "$AUTH")
    TEST_CODE=$(echo "$TEST_RESP" | tail -1)
    check_status "POST /webhooks/$WHID/test" "200" "$TEST_CODE"

    # List deliveries
    CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/webhooks/$WHID/deliveries" -H "$AUTH")
    check_status "GET /webhooks/$WHID/deliveries" "200" "$CODE"
else
    fail "Webhook" "no webhook ID found"
fi

# ------------------------------------------------------------------
echo ""
echo "--- 8. Notification channel ---"
CH_RESP=$(curl -s -w "\n%{http_code}" "$BASE/notifications/channels" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"ops-slack","channel_type":"slack","config":"{\"webhook_url\":\"https://hooks.slack.com/test\"}"}')
CH_CODE=$(echo "$CH_RESP" | tail -1)
check_status "POST /notifications/channels" "201" "$CH_CODE"

# ------------------------------------------------------------------
echo ""
echo "--- 9. Audit log ---"
AUDIT=$(curl -s "$BASE/audit?limit=5" -H "$AUTH")
AUDIT_COUNT=$(echo "$AUDIT" | jq '.total // 0')
if [ "$AUDIT_COUNT" -gt 0 ]; then
    pass "Audit log has $AUDIT_COUNT entries"
else
    fail "Audit log" "no entries found"
fi

# ------------------------------------------------------------------
echo ""
echo "--- 10. Rate limiting ---"
RATE_LIMITED=false
for i in $(seq 1 400); do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/hosts" -H "$AUTH")
    if [ "$CODE" = "429" ]; then
        pass "Rate limited at request $i (HTTP 429)"
        RATE_LIMITED=true
        break
    fi
done
if [ "$RATE_LIMITED" = "false" ]; then
    fail "Rate limiting" "sent 400 requests without getting 429"
fi

# ------------------------------------------------------------------
echo ""
echo "==========================================="
echo " Results: $PASS_COUNT passed, $FAIL_COUNT failed"
echo "==========================================="
[ "$FAIL_COUNT" -eq 0 ] && exit 0 || exit 1
