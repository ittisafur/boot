#!/usr/bin/env bash
# Local test of the OTP gate against `wrangler dev --local`. Test-only values; no Cloudflare access.
set -u
cd "$(dirname "$0")/.."

PORT=8799
URL="http://127.0.0.1:$PORT"
TEST_TOKEN="test-bearer-token-0123456789abcdef0123456789"
TEST_SEED="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\n' "$TEST_TOKEN" "$TEST_SEED" > .dev.vars

if [ -x node_modules/.bin/wrangler ]; then WR=(node_modules/.bin/wrangler); else WR=(npx --yes wrangler); fi
WPID=""
# Each scenario gets its own fresh persisted state (scratch dirs from mktemp are left behind on purpose).
start_server() {
  STATE="$(mktemp -d)"
  "${WR[@]}" dev --local --port "$PORT" --persist-to "$STATE" >"$STATE/wrangler.log" 2>&1 &
  WPID=$!
  for _ in $(seq 60); do curl -s -o /dev/null "$URL/" && break; sleep 1; done
}
stop_server() {
  [ -n "$WPID" ] || return 0
  pkill -P "$WPID" 2>/dev/null; kill "$WPID" 2>/dev/null; wait "$WPID" 2>/dev/null
  for _ in $(seq 20); do curl -s -o /dev/null "$URL/" || break; sleep 0.5; done
  WPID=""
}
cleanup() { stop_server; rm -f .dev.vars; }
trap cleanup EXIT

fail=0
check() { # name want got
  if [ "$2" = "$3" ]; then echo "PASS $1 ($3)"; else echo "FAIL $1 (want $2, got $3)"; fail=1; fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
otp() { node scripts/totp.mjs "$TEST_SEED"; }
seed_server() {
  code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'echo hi' "$URL/bootstrap.sh" >/dev/null
  code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'fakebundle' "$URL/secrets.age" >/dev/null
}

echo "== clientKey unit assertions =="
ck="$(node --experimental-strip-types scripts/test-clientkey.mjs 2>&1 | grep -v -e Warning -e 'node --trace-warnings')"
echo "$ck" | grep -c '^PASS' | sed 's/^/clientKey PASS count: /'
if echo "$ck" | grep -q '^FAIL'; then echo "$ck" | grep '^FAIL'; fail=1; fi

echo "== scenario 1: per-IP and per-/64 lockout =="
start_server

check "PUT bootstrap.sh bearer" 201 "$(code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'echo hi' "$URL/bootstrap.sh")"
check "PUT secrets.age bearer (seed)" 201 "$(code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'fakebundle' "$URL/secrets.age")"
check "PUT secrets.age no bearer" 401 "$(code -X PUT --data-binary x "$URL/secrets.age")"
check "GET /bootstrap.sh public" 200 "$(code "$URL/bootstrap.sh")"

body="$(curl -s "$URL/secrets.age")"; check "no code body" "code required" "$body"
check "no code" 401 "$(code "$URL/secrets.age")"
check "bad code" 401 "$(code -H 'X-Boot-OTP: 000000' "$URL/secrets.age")"
body="$(curl -s -H 'X-Boot-OTP: 000001' "$URL/secrets.age")"; check "bad code body" "invalid code" "$body"

# valid codes must use strictly increasing time-steps and only -1/0 are accepted: -1 here, 0 for IP-B (the other /64 gets a fresh state in scenario 1b)
C="$(TOTP_STEP_OFFSET=-1 otp)"
check "valid code" 200 "$(code -H "X-Boot-OTP: $C" "$URL/secrets.age")"
check "replayed code" 401 "$(code -H "X-Boot-OTP: $C" "$URL/secrets.age")"

A=(-H "CF-Connecting-IP: 203.0.113.10")
B=(-H "CF-Connecting-IP: 203.0.113.20")
for i in $(seq 5); do code "${A[@]}" -H "X-Boot-OTP: 00000$((i % 10))" "$URL/secrets.age" >/dev/null; done
check "IP-A locked after 5 bad codes" 429 "$(code "${A[@]}" -H 'X-Boot-OTP: 000000' "$URL/secrets.age")"
ra="$(curl -s -D - -o /dev/null "${A[@]}" -H 'X-Boot-OTP: 000000' "$URL/secrets.age" | tr -d '\r' | grep -i '^retry-after:' | awk '{print $2}')"
check "Retry-After present" yes "$([ -n "$ra" ] && echo yes || echo no)"
check "IP-A valid code while IP-locked" 429 "$(code "${A[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
check "IP-B valid code still succeeds" 200 "$(code "${B[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
check "bearer GET while IP-A locked" 200 "$(code "${A[@]}" -H "Authorization: Bearer $TEST_TOKEN" "$URL/secrets.age")"
check "GET /bootstrap.sh while IP-A locked" 200 "$(code "${A[@]}" "$URL/bootstrap.sh")"

# same /64: failures from ::1 count against ::2; a different /64 is unaffected
P1=(-H "CF-Connecting-IP: 2001:db8:aaaa:1::1")
P2=(-H "CF-Connecting-IP: 2001:db8:aaaa:1:ffff::2")
P3=(-H "CF-Connecting-IP: 2001:db8:bbbb:1::1")
for i in $(seq 5); do code "${P1[@]}" -H "X-Boot-OTP: 00000$((i % 10))" "$URL/secrets.age" >/dev/null; done
check "same /64: other address locked (valid code)" 429 "$(code "${P2[@]}" -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=1 otp)" "$URL/secrets.age")"
check "same /64: first address locked too" 429 "$(code "${P1[@]}" -H 'X-Boot-OTP: 000000' "$URL/secrets.age")"
check "bearer GET while /64 locked" 200 "$(code "${P1[@]}" -H "Authorization: Bearer $TEST_TOKEN" "$URL/secrets.age")"
stop_server

echo "== scenario 1b: different /64 unaffected by a locked /64 (fresh state) =="
start_server
seed_server
for i in $(seq 5); do code "${P1[@]}" -H "X-Boot-OTP: 00000$((i % 10))" "$URL/secrets.age" >/dev/null; done
check "1b: /64 locked" 429 "$(code "${P2[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
check "different /64 valid code still succeeds" 200 "$(code "${P3[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
stop_server

echo "== scenario 1c: freshness window is exactly steps -1 and 0 (fresh state) =="
start_server
seed_server
check "step now+1 (future) rejected" 401 "$(code -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=1 otp)" "$URL/secrets.age")"
body="$(curl -s -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=1 otp)" "$URL/secrets.age")"; check "step now+1 body" "invalid code" "$body"
check "step now-2 rejected" 401 "$(code -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=-2 otp)" "$URL/secrets.age")"
body="$(curl -s -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=-2 otp)" "$URL/secrets.age")"; check "step now-2 body" "invalid code" "$body"
check "step now-1 accepted on fresh state" 200 "$(code -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=-1 otp)" "$URL/secrets.age")"
check "step now accepted after now-1" 200 "$(code -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
check "step now-1 replay rejected" 401 "$(code -H "X-Boot-OTP: $(TOTP_STEP_OFFSET=-1 otp)" "$URL/secrets.age")"
stop_server

echo "== scenario 2: global hourly cap (fresh state) =="
start_server
seed_server
for i in $(seq 20); do code -H "CF-Connecting-IP: 198.51.100.$i" -H 'X-Boot-OTP: 000000' "$URL/secrets.age" >/dev/null; done
check "global hourly cap: valid code from brand-new IP" 429 "$(code -H 'CF-Connecting-IP: 192.0.2.99' -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
ra="$(curl -s -D - -o /dev/null -H 'CF-Connecting-IP: 192.0.2.98' -H "X-Boot-OTP: $(otp)" "$URL/secrets.age" | tr -d '\r' | grep -i '^retry-after:' | awk '{print $2}')"
check "global lock Retry-After within the hour" yes "$([ -n "$ra" ] && [ "$ra" -le 3600 ] && [ "$ra" -gt 0 ] && echo yes || echo no)"
check "bearer GET while globally locked" 200 "$(code -H 'CF-Connecting-IP: 192.0.2.99' -H "Authorization: Bearer $TEST_TOKEN" "$URL/secrets.age")"
check "GET /bootstrap.sh while globally locked" 200 "$(code "$URL/bootstrap.sh")"
stop_server

echo "== scenario 3: status and unlock (fresh state) =="
start_server
seed_server
AUTH=(-H "Authorization: Bearer $TEST_TOKEN")
check "otp-status without bearer" 401 "$(code "$URL/otp-status")"
check "otp-unlock without bearer" 401 "$(code -X POST "$URL/otp-unlock")"
check "GET otp-unlock not allowed" 404 "$(code "${AUTH[@]}" "$URL/otp-unlock")"
check "otp-status with bearer" 200 "$(code "${AUTH[@]}" "$URL/otp-status")"
st="$(curl -s "${AUTH[@]}" "$URL/otp-status")"
check "status seedValid true" true "$(echo "$st" | node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync(0,"utf8")).seedValid))')"
leak=no
for o in -2 -1 0 1; do echo "$st" | grep -q "$(TOTP_STEP_OFFSET=$o otp)" && leak=yes; done
echo "$st" | grep -q "$TEST_SEED" && leak=yes
check "status windowSteps" "[-1,0]" "$(echo "$st" | node -e 'process.stdout.write(JSON.stringify(JSON.parse(require("fs").readFileSync(0,"utf8")).windowSteps))')"
check "status leaks no seed or valid code" no "$leak"
L=(-H "CF-Connecting-IP: 203.0.113.77")
for i in $(seq 5); do code "${L[@]}" -H "X-Boot-OTP: 00000$((i % 10))" "$URL/secrets.age" >/dev/null; done
check "locked client" 429 "$(code "${L[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
st="$(curl -s "${AUTH[@]}" "$URL/otp-status")"
check "status lockedClientCount>=1" true "$(echo "$st" | node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync(0,"utf8")).lockedClientCount>=1))')"
check "status has no client key" no "$(echo "$st" | grep -q '203.0.113.77' && echo yes || echo no)"
check "otp-unlock with bearer" 200 "$(code -X POST "${AUTH[@]}" "$URL/otp-unlock")"
check "valid code works after unlock" 200 "$(code "${L[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
stop_server

echo "NOTE: the 100-failures/24h cap is not exercised locally (needs 100 failures spread over >1 h of lock cycles)."
[ "$fail" = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit "$fail"
