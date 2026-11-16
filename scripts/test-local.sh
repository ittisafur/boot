#!/usr/bin/env bash
# Local test of the OTP gate against `wrangler dev --local`. Test-only values; no Cloudflare access.
set -u
cd "$(dirname "$0")/.."

PORT=8799
URL="http://127.0.0.1:$PORT"
TEST_TOKEN="test-bearer-token-0123456789abcdef0123456789"
TEST_SEED="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
STATE="$(mktemp -d)"

printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\n' "$TEST_TOKEN" "$TEST_SEED" > .dev.vars

if [ -x node_modules/.bin/wrangler ]; then WR=(node_modules/.bin/wrangler); else WR=(npx --yes wrangler); fi
"${WR[@]}" dev --local --port "$PORT" --persist-to "$STATE" >"$STATE/wrangler.log" 2>&1 &
WPID=$!
cleanup() { kill "$WPID" 2>/dev/null; wait "$WPID" 2>/dev/null; pkill -P "$WPID" 2>/dev/null; rm -rf "$STATE" .dev.vars; }
trap cleanup EXIT

for _ in $(seq 60); do curl -s -o /dev/null "$URL/" && break; sleep 1; done

fail=0
check() { # name want got
  if [ "$2" = "$3" ]; then echo "PASS $1 ($3)"; else echo "FAIL $1 (want $2, got $3)"; fail=1; fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
otp() { node scripts/totp.mjs "$TEST_SEED"; }

check "PUT bootstrap.sh bearer" 201 "$(code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'echo hi' "$URL/bootstrap.sh")"
check "PUT secrets.age bearer (seed)" 201 "$(code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'fakebundle' "$URL/secrets.age")"
check "PUT secrets.age no bearer" 401 "$(code -X PUT --data-binary x "$URL/secrets.age")"
check "GET /bootstrap.sh public" 200 "$(code "$URL/bootstrap.sh")"

body="$(curl -s "$URL/secrets.age")"; check "no code body" "code required" "$body"
check "no code" 401 "$(code "$URL/secrets.age")"
check "bad code" 401 "$(code -H 'X-Boot-OTP: 000000' "$URL/secrets.age")"
body="$(curl -s -H 'X-Boot-OTP: 000001' "$URL/secrets.age")"; check "bad code body" "invalid code" "$body"

C="$(otp)"
check "valid code" 200 "$(code -H "X-Boot-OTP: $C" "$URL/secrets.age")"
check "replayed code" 401 "$(code -H "X-Boot-OTP: $C" "$URL/secrets.age")"

A=(-H "CF-Connecting-IP: 203.0.113.10")
B=(-H "CF-Connecting-IP: 203.0.113.20")
for i in $(seq 5); do code "${A[@]}" -H "X-Boot-OTP: 00000$((i % 10))" "$URL/secrets.age" >/dev/null; done
check "IP-A locked after 5 bad codes" 429 "$(code "${A[@]}" -H 'X-Boot-OTP: 000000' "$URL/secrets.age")"
ra="$(curl -s -D - -o /dev/null "${A[@]}" -H 'X-Boot-OTP: 000000' "$URL/secrets.age" | tr -d '\r' | grep -i '^retry-after:' | awk '{print $2}')"
check "Retry-After present" yes "$([ -n "$ra" ] && echo yes || echo no)"
check "IP-A valid code while IP-locked" 429 "$(code "${A[@]}" -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=1 otp)" "$URL/secrets.age")"
check "IP-B valid code still succeeds" 200 "$(code "${B[@]}" -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=1 otp)" "$URL/secrets.age")"
check "bearer GET while IP-A locked" 200 "$(code "${A[@]}" -H "Authorization: Bearer $TEST_TOKEN" "$URL/secrets.age")"
check "GET /bootstrap.sh while IP-A locked" 200 "$(code "${A[@]}" "$URL/bootstrap.sh")"

[ "$fail" = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit "$fail"
