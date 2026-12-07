#!/usr/bin/env bash
# Local test of the OTP gate against `wrangler dev --local`. Test-only values; no Cloudflare access.
set -u
cd "$(dirname "$0")/.."

PORT=8799
URL="http://127.0.0.1:$PORT"
TEST_TOKEN="test-bearer-token-0123456789abcdef0123456789"
TEST_SEED="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

TEST_PW="correct horse battery staple"
TEST_PW_HASH="$(printf '%s' "$TEST_PW" | node --experimental-strip-types scripts/web-password-hash.mjs 1000 2>/dev/null)"
printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\nWEB_PASSWORD_HASH=%s\n' "$TEST_TOKEN" "$TEST_SEED" "$TEST_PW_HASH" > .dev.vars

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
  code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'fakebundle' "$URL/secrets.age" >/dev/null
}

echo "== clientKey unit assertions =="
ck="$(node --experimental-strip-types ../../packages/otp/test/clientkey.test.mjs 2>&1 | grep -v -e Warning -e 'node --trace-warnings')"
echo "$ck" | grep -c '^PASS' | sed 's/^/clientKey PASS count: /'
if echo "$ck" | grep -q '^FAIL'; then echo "$ck" | grep '^FAIL'; fail=1; fi

echo "== scenario 1: per-IP and per-/64 lockout =="
start_server

check "PUT bootstrap.sh bearer refused (script is in the build)" 405 "$(code -X PUT -H "Authorization: Bearer $TEST_TOKEN" --data-binary 'echo hi' "$URL/bootstrap.sh")"
want_sha="$(sha256sum ../installer/bootstrap.sh | cut -d' ' -f1)"
check "GET / serves apps/installer/bootstrap.sh byte for byte" "$want_sha" "$(curl -s "$URL/" | sha256sum | cut -d' ' -f1)"
check "X-Bootstrap-SHA256 header matches the bytes" "$want_sha" "$(curl -s -D - -o /dev/null "$URL/bootstrap.sh" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-bootstrap-sha256"{print $2}')"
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

echo "== scenario 4: backup phrases (fresh state) =="
start_server
seed_server
AUTH=(-H "Authorization: Bearer $TEST_TOKEN")
PH1="alpha-bravo-charlie-delta-echo-foxtrot"
PH2="golf-hotel-india-juliet-kilo-lima"
PH3="mike-november-oscar-papa-quebec-romeo"
body_json() { node scripts/backup-hash.mjs json "$@"; }
BODY="$(body_json "$PH1" "$PH2" "$PH3")"
put_codes() { code -X PUT "$@" -H 'Content-Type: application/json' "$URL/otp-backup-codes"; }
check "PUT backup codes without bearer" 401 "$(put_codes --data "$BODY")"
check "PUT backup codes malformed JSON" 400 "$(put_codes "${AUTH[@]}" --data 'nope')"
check "PUT backup codes bad hash" 400 "$(put_codes "${AUTH[@]}" --data '{"codes":[{"salt":"00112233445566778899aabbccddeeff","hash":"zz"}]}')"
check "PUT backup codes not an array" 400 "$(put_codes "${AUTH[@]}" --data '{"codes":{}}')"
check "GET backup codes not allowed" 404 "$(code "${AUTH[@]}" "$URL/otp-backup-codes")"
check "PUT backup codes valid" 200 "$(put_codes "${AUTH[@]}" --data "$BODY")"
check "PUT backup codes count" '{"ok":true,"count":3}' "$(curl -s -X PUT "${AUTH[@]}" --data "$BODY" "$URL/otp-backup-codes")"
stj() { curl -s "${AUTH[@]}" "$URL/otp-status" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));process.stdout.write(String(j[process.argv[1]]))' "$1"; }
check "status total" 3 "$(stj backupCodesTotal)"
check "status remaining before use" 3 "$(stj backupCodesRemaining)"
check "phrase accepted once" 200 "$(code -H "X-Boot-OTP: $PH1" "$URL/secrets.age")"
check "phrase rejected when reused" 401 "$(code -H "X-Boot-OTP: $PH1" "$URL/secrets.age")"
body="$(curl -s -H "X-Boot-OTP: $PH1" "$URL/secrets.age")"; check "used phrase body" "invalid code" "$body"
check "status remaining after use" 2 "$(stj backupCodesRemaining)"
st="$(curl -s "${AUTH[@]}" "$URL/otp-status")"
leak=no
for w in "$PH1" "$PH2" alpha-bravo; do echo "$st" | grep -q "$w" && leak=yes; done
echo "$st" | grep -qiE '[0-9a-f]{32}' && leak=yes
check "status leaks no phrase/hash/salt" no "$leak"
check "unnormalised phrase matches" 200 "$(code -H "X-Boot-OTP:   Golf  Hotel_india-JULIET kilo__lima " "$URL/secrets.age")"
check "TOTP works alongside" 200 "$(code -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
check "malformed phrase rejected" 401 "$(code -H "X-Boot-OTP: only-three-words" "$URL/secrets.age")"
check "overlong header rejected" 401 "$(code -H "X-Boot-OTP: $(printf 'a%.0s' $(seq 120))" "$URL/secrets.age")"
check "bearer GET unaffected" 200 "$(code "${AUTH[@]}" "$URL/secrets.age")"
check "unlock keeps used codes used" 200 "$(code -X POST "${AUTH[@]}" "$URL/otp-unlock")"
check "used phrase still rejected after unlock" 401 "$(code -H "X-Boot-OTP: $PH1" "$URL/secrets.age")"
check "status remaining after unlock" 1 "$(stj backupCodesRemaining)"
stop_server

echo "== scenario 4b: wrong phrases share the per-/64 lock (fresh state) =="
start_server
seed_server
check "4b: PUT codes" 200 "$(put_codes "${AUTH[@]}" --data "$BODY")"
Q1=(-H "CF-Connecting-IP: 2001:db8:cccc:1::1")
Q2=(-H "CF-Connecting-IP: 2001:db8:cccc:1::2")
for i in $(seq 5); do code "${Q1[@]}" -H "X-Boot-OTP: wrong-phrase-number-$(printf 'x%.0s' $(seq $i))y-here-now" "$URL/secrets.age" >/dev/null; done
check "5 wrong phrases lock /64 for a valid TOTP" 429 "$(code "${Q2[@]}" -H "X-Boot-OTP: $(otp)" "$URL/secrets.age")"
check "5 wrong phrases lock /64 for a valid phrase" 429 "$(code "${Q2[@]}" -H "X-Boot-OTP: $PH2" "$URL/secrets.age")"
check "other client's valid phrase still works" 200 "$(code -H "CF-Connecting-IP: 192.0.2.5" -H "X-Boot-OTP: $PH3" "$URL/secrets.age")"
check "4b: bearer GET while locked" 200 "$(code "${Q1[@]}" "${AUTH[@]}" "$URL/secrets.age")"
stop_server

burst() { # ip header-fn-prefix: fires 40 parallel wrong guesses; prints "<n401> <n429> <other>"
  local ip="$1" kind="$2" d pids=""; d="$(mktemp -d)"
  for i in $(seq 40); do
    if [ "$kind" = phrase ]; then v="wrong-phrase-number-burst-w$(printf "\\$(printf '%03o' $((96 + i % 26 + 1)))")$(printf "\\$(printf '%03o' $((96 + i / 26 + 1)))")-here"; else v="$(printf '%06d' $((i + 100)))"; fi
    curl -s -o /dev/null -w '%{http_code}\n' -H "CF-Connecting-IP: $ip" -H "X-Boot-OTP: $v" "$URL/secrets.age" >"$d/$i" &
    pids="$pids $!"
  done
  wait $pids
  cat "$d"/* | sort | uniq -c | awk '{c[$2]=$1} END{printf "%d %d %d", c[401]+0, c[429]+0, 40-c[401]-c[429]}'
}
echo "== scenario 5: parallel guesses cannot beat the lockout (fresh state per burst) =="
for kind in phrase totp; do
  start_server
  seed_server
  check "5-$kind: PUT codes" 200 "$(put_codes "${AUTH[@]}" --data "$BODY")"
  read -r n401 n429 nother <<EOF2
$(burst 203.0.113.50 "$kind")
EOF2
  echo "INFO burst $kind: 401=$n401 429=$n429 other=$nother"
  check "5-$kind: at most 5 invalid under concurrency" yes "$([ "$n401" -le 5 ] && [ "$nother" = 0 ] && echo yes || echo no)"
  check "5-$kind: rest are 429" yes "$([ "$n429" -ge 35 ] && echo yes || echo no)"
  check "5-$kind: other client valid phrase still works" 200 "$(code -H "CF-Connecting-IP: 192.0.2.77" -H "X-Boot-OTP: $PH3" "$URL/secrets.age")"
  stop_server
done

echo "== scenario 6: sync status (fresh state) =="
start_server
seed_server
AUTH=(-H "Authorization: Bearer $TEST_TOKEN")
JSONH=(-H 'Content-Type: application/json')
REPORT='{"host":"laptop-1","at":"2026-11-17T10:00:00Z","lastPushTs":1763373600,"sets":{"learnings":{"lastRunTs":1763373000,"lastRc":0,"snapshots":3,"sizeBytes":12345}},"unpushedRepos":["~/dotfiles"],"client":"bak-test"}'
check "sync POST without bearer" 401 "$(code -X POST "${JSONH[@]}" --data "$REPORT" "$URL/sync/status")"
check "sync GET hosts without bearer" 401 "$(code "$URL/sync/hosts")"
check "sync GET hosts with OTP is not public" 401 "$(code -H "X-Boot-OTP: $(otp)" "$URL/sync/hosts")"
check "sync POST bad host" 400 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data '{"host":"../evil","at":"x","lastPushTs":null,"sets":{}}' "$URL/sync/status")"
check "sync POST bad tag" 400 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data '{"host":"h","at":"x","lastPushTs":null,"sets":{"nope":{"lastRunTs":null,"lastRc":0}}}' "$URL/sync/status")"
check "sync POST insane number" 400 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data '{"host":"h","at":"x","lastPushTs":-5,"sets":{}}' "$URL/sync/status")"
check "sync POST not JSON" 400 "$(code -X POST "${AUTH[@]}" --data 'nope' "$URL/sync/status")"
check "sync hosts empty before post" '{"hosts":[]}' "$(curl -s "${AUTH[@]}" "$URL/sync/hosts")"
check "sync POST valid" 200 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data "$REPORT" "$URL/sync/status")"
check "sync POST accepts set databases" 200 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data "${REPORT/\"learnings\"/\"databases\"}" "$URL/sync/status")"
check "sync POST accepts set downloads" 200 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data "${REPORT/\"learnings\"/\"downloads\"}" "$URL/sync/status")"
check "sync POST accepts set home" 200 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data "${REPORT/\"learnings\"/\"home\"}" "$URL/sync/status")"
check "sync POST ack ok" true "$(curl -s -X POST "${AUTH[@]}" "${JSONH[@]}" --data "$REPORT" "$URL/sync/status" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));process.stdout.write(String(j.ok&&typeof j.receivedAt==="string"))')"
check "sync GET hosts" 200 "$(code "${AUTH[@]}" "$URL/sync/hosts")"
check "sync GET hosts shows posted host" "laptop-1 bak-test yes" "$(curl -s "${AUTH[@]}" "$URL/sync/hosts" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));const h=j.hosts[0];process.stdout.write(h.host+" "+h.client+" "+(h.receivedAt?"yes":"no"))')"
check "sync oversize body" 413 "$(node -e 'process.stdout.write(JSON.stringify({host:"big",at:"x",lastPushTs:null,sets:{},client:"x".repeat(70000)}))' | code -X POST "${AUTH[@]}" "${JSONH[@]}" --data-binary @- "$URL/sync/status")"
check "sync oversize host not stored" 1 "$(curl -s "${AUTH[@]}" "$URL/sync/hosts" | node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync(0,"utf8")).hosts.length))')"
# the shared contract sample (packages/api-types/fixtures/sync-report.json; the Rust bak round-trips the same file)
FIXTURE=../../packages/api-types/fixtures/sync-report.json
check "sync POST contract fixture" 200 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data-binary @"$FIXTURE" "$URL/sync/status")"
check "sync contract fixture stored" "bak/3 9 3" "$(curl -s "${AUTH[@]}" "$URL/sync/hosts" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));const h=j.hosts.find(h=>h.host==="workstation-1");process.stdout.write([h.client,Object.keys(h.sets).length,h.unpushedRepos.length].join(" "))')"
check "sync POST accepts the history set" 200 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data '{"host":"laptop-1","at":"2026-11-17T10:00:00Z","lastPushTs":null,"sets":{"history":{"lastRunTs":1763373000,"lastRc":0,"snapshots":2,"sizeBytes":10485760}}}' "$URL/sync/status")"
check "sync history set is stored" 10485760 "$(curl -s "${AUTH[@]}" "$URL/sync/hosts" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));process.stdout.write(String(j.hosts.find(h=>h.host==="laptop-1").sets.history.sizeBytes))')"
stop_server

echo "== scenario 7: /web-login (fresh state) =="
start_server
seed_server
AUTH=(-H "Authorization: Bearer $TEST_TOKEN")
JSONH=(-H 'Content-Type: application/json')
wl() { # ip password code -> prints "<status>"
  curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" "${JSONH[@]}" -H "X-Web-Client-IP: $1" \
    --data "$(node -e 'process.stdout.write(JSON.stringify({password:process.argv[1],code:process.argv[2]}))' "$2" "$3")" "$URL/web-login"
}
PH1="alpha-bravo-charlie-delta-echo-foxtrot"
PH2="golf-hotel-india-juliet-kilo-lima"
check "7: PUT backup codes" 200 "$(code -X PUT "${AUTH[@]}" "${JSONH[@]}" --data "$(node scripts/backup-hash.mjs json "$PH1" "$PH2")" "$URL/otp-backup-codes")"
check "web-login without bearer" 401 "$(code -X POST "${JSONH[@]}" --data '{"password":"x","code":"000000"}' "$URL/web-login")"
check "web-login GET not allowed" 404 "$(code "${AUTH[@]}" "$URL/web-login")"
check "web-login malformed body" 400 "$(code -X POST "${AUTH[@]}" --data 'nope' "$URL/web-login")"
check "web-login wrong shape" 400 "$(code -X POST "${AUTH[@]}" "${JSONH[@]}" --data '{"password":1,"code":2}' "$URL/web-login")"
check "web-login wrong code, right password" 401 "$(wl 203.0.113.1 "$TEST_PW" 000000)"
body="$(curl -s -X POST "${AUTH[@]}" "${JSONH[@]}" -H 'X-Web-Client-IP: 203.0.113.1' --data "{\"password\":\"$TEST_PW\",\"code\":\"000001\"}" "$URL/web-login")"; check "web-login 401 body" '{"ok":false}' "$body"
check "web-login right code, wrong password" 401 "$(wl 203.0.113.2 "nope" "$(TOTP_STEP_OFFSET=-1 otp)")"
check "web-login wrong password did not burn the TOTP step" 200 "$(wl 203.0.113.2 "$TEST_PW" "$(TOTP_STEP_OFFSET=-1 otp)")"
body="$(curl -s -X POST "${AUTH[@]}" "${JSONH[@]}" -H 'X-Web-Client-IP: 203.0.113.2' --data "{\"password\":\"$TEST_PW\",\"code\":\"$(otp)\"}" "$URL/web-login")"; check "web-login 200 body" '{"ok":true}' "$body"
check "web-login TOTP replay" 401 "$(wl 203.0.113.2 "$TEST_PW" "$(otp)")"
check "web-login wrong password keeps phrase usable" 401 "$(wl 203.0.113.3 "nope" "$PH1")"
check "web-login phrase + password" 200 "$(wl 203.0.113.3 "$TEST_PW" "$PH1")"
check "web-login phrase single use" 401 "$(wl 203.0.113.3 "$TEST_PW" "$PH1")"
# wrong password with a valid code counts toward the per-client lock (5 failures); other clients are unaffected
for i in 1 2 3 4 5; do wl 203.0.113.9 "bad$i" "00000$i" >/dev/null; done
check "web-login client locked after 5 failures" 429 "$(wl 203.0.113.9 "$TEST_PW" "$PH2")"
ra="$(curl -s -D - -o /dev/null -X POST "${AUTH[@]}" "${JSONH[@]}" -H 'X-Web-Client-IP: 203.0.113.9' --data '{"password":"x","code":"000000"}' "$URL/web-login" | tr -d '\r' | grep -i '^retry-after:' | awk '{print $2}')"
check "web-login Retry-After present" yes "$([ -n "$ra" ] && echo yes || echo no)"
check "web-login other client unaffected" 200 "$(wl 203.0.113.10 "$TEST_PW" "$PH2")"
check "web-login does not trust CF-Connecting-IP" 429 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" "${JSONH[@]}" -H 'X-Web-Client-IP: 203.0.113.9' -H 'CF-Connecting-IP: 192.0.2.200' --data "{\"password\":\"$TEST_PW\",\"code\":\"$(otp)\"}" "$URL/web-login")"
stop_server

echo "== scenario 7b: unset/malformed WEB_PASSWORD_HASH fails closed =="
printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\nWEB_PASSWORD_HASH=%s\n' "$TEST_TOKEN" "$TEST_SEED" "pbkdf2-sha256\$999999999\$AAAA\$BBBB" > .dev.vars
start_server
seed_server
check "malformed hash rejects a valid code" 401 "$(wl 203.0.113.1 "$TEST_PW" "$(otp)")"
stop_server
printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\n' "$TEST_TOKEN" "$TEST_SEED" > .dev.vars
start_server
seed_server
check "unset hash rejects a valid code" 401 "$(wl 203.0.113.1 "$TEST_PW" "$(otp)")"
stop_server

echo "== scenario 8: WEB_TOKEN is scoped to the web routes =="
WT="web-scoped-token-0123456789abcdef0123456789"
printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\nWEB_TOKEN=%s\n' "$TEST_TOKEN" "$TEST_SEED" "$WT" > .dev.vars
start_server
check "web token: GET /sync/hosts" 200 "$(code -H "Authorization: Bearer $WT" "$URL/sync/hosts")"
check "web token: GET /otp-status" 200 "$(code -H "Authorization: Bearer $WT" "$URL/otp-status")"
check "web token: PUT secrets.age denied" 401 "$(code -X PUT -H "Authorization: Bearer $WT" --data-binary x "$URL/secrets.age")"
check "web token: PUT bootstrap.sh denied" 401 "$(code -X PUT -H "Authorization: Bearer $WT" --data-binary x "$URL/bootstrap.sh")"
check "web token: PUT backup codes denied" 401 "$(code -X PUT -H "Authorization: Bearer $WT" --data-binary '{}' "$URL/otp-backup-codes")"
check "web token: POST sync/status denied" 401 "$(code -X POST -H "Authorization: Bearer $WT" --data-binary '{}' "$URL/sync/status")"
check "web token: GET /state denied" 401 "$(code -H "Authorization: Bearer $WT" "$URL/state/m/k")"
check "web token: POST /otp-unlock denied" 401 "$(code -X POST -H "Authorization: Bearer $WT" "$URL/otp-unlock")"
check "full token still works" 200 "$(code -H "Authorization: Bearer $TEST_TOKEN" "$URL/sync/hosts")"
stop_server

echo "== scenario 9: browse index (fresh state) =="
printf 'BOOT_TOKEN=%s\nTOTP_SECRET=%s\nWEB_TOKEN=%s\n' "$TEST_TOKEN" "$TEST_SEED" "$WT" > .dev.vars
start_server
AUTH=(-H "Authorization: Bearer $TEST_TOKEN")
WAUTH=(-H "Authorization: Bearer $WT")
JSONH=(-H 'Content-Type: application/json')
jf() { node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));process.stdout.write(String(eval("j."+process.argv[1])))' "$1"; }
K="tabs/laptop-1/2026-11-22/10.json.age"
check "9: PUT browse no token" 401 "$(code -X PUT --data-binary abcdefghij "$URL/browse/$K")"
check "9: PUT browse full bearer" 201 "$(code -X PUT "${AUTH[@]}" --data-binary abcdefghij "$URL/browse/$K")"
check "9: PUT response" "true $K 10" "$(curl -s -X PUT "${AUTH[@]}" --data-binary abcdefghij "$URL/browse/$K" | node -e 'const j=JSON.parse(require("fs").readFileSync(0,"utf8"));process.stdout.write([j.ok,j.key,j.size].join(" "))')"
check "9: PUT second key" 201 "$(code -X PUT "${AUTH[@]}" --data-binary zzz "$URL/browse/tabs/laptop-1/2026-11-22/11.json.age")"
check "9: PUT other prefix" 201 "$(code -X PUT "${AUTH[@]}" --data-binary q "$URL/browse/other/x.age")"
check "9: PUT empty body" 400 "$(code -X PUT "${AUTH[@]}" --data-binary '' "$URL/browse/empty.age")"
check "9: GET full bearer" abcdefghij "$(curl -s "${AUTH[@]}" "$URL/browse/$K")"
check "9: GET web token" abcdefghij "$(curl -s "${WAUTH[@]}" "$URL/browse/$K")"
hd="$(curl -s -D - -o /dev/null "${WAUTH[@]}" "$URL/browse/$K" | tr -d '\r')"
check "9: GET content-type" yes "$(echo "$hd" | grep -qi '^content-type: application/octet-stream' && echo yes || echo no)"
check "9: GET cache-control" yes "$(echo "$hd" | grep -qi '^cache-control: private, no-store' && echo yes || echo no)"
check "9: GET missing" 404 "$(code "${AUTH[@]}" "$URL/browse/nope.age")"
check "9: GET no token" 401 "$(code "$URL/browse/$K")"
check "9: GET wrong token" 401 "$(code -H 'Authorization: Bearer wrong-wrong-wrong-wrong' "$URL/browse/$K")"
# Range
check "9: Range a-b status" 206 "$(code "${AUTH[@]}" -H 'Range: bytes=2-5' "$URL/browse/$K")"
check "9: Range a-b body" cdef "$(curl -s "${WAUTH[@]}" -H 'Range: bytes=2-5' "$URL/browse/$K")"
check "9: Content-Range" "content-range: bytes 2-5/10" "$(curl -s -D - -o /dev/null "${AUTH[@]}" -H 'Range: bytes=2-5' "$URL/browse/$K" | tr -d '\r' | grep -i '^content-range' | tr 'A-Z' 'a-z')"
check "9: Range open-ended body" hij "$(curl -s "${AUTH[@]}" -H 'Range: bytes=7-' "$URL/browse/$K")"
check "9: Range suffix body" ij "$(curl -s "${AUTH[@]}" -H 'Range: bytes=-2' "$URL/browse/$K")"
check "9: Range clamped end" ij "$(curl -s "${AUTH[@]}" -H 'Range: bytes=8-999' "$URL/browse/$K")"
check "9: Range unsatisfiable" 416 "$(code "${AUTH[@]}" -H 'Range: bytes=50-60' "$URL/browse/$K")"
check "9: Range on missing" 404 "$(code "${AUTH[@]}" -H 'Range: bytes=0-1' "$URL/browse/nope.age")"
# list
check "9: list no token" 401 "$(code "$URL/browse")"
check "9: list web token" 200 "$(code "${WAUTH[@]}" "$URL/browse")"
check "9: list all count" 3 "$(curl -s "${AUTH[@]}" "$URL/browse" | jf 'objects.length')"
check "9: list prefix count" 2 "$(curl -s "${WAUTH[@]}" "$URL/browse?prefix=tabs/laptop-1/" | jf 'objects.length')"
check "9: list item shape" "$K 10 string" "$(curl -s "${AUTH[@]}" "$URL/browse?prefix=tabs/laptop-1/2026-11-22/10" | node -e 'const o=JSON.parse(require("fs").readFileSync(0,"utf8")).objects[0];process.stdout.write([o.key,o.size,typeof o.uploaded].join(" "))')"
check "9: list not truncated" false "$(curl -s "${AUTH[@]}" "$URL/browse" | jf 'truncated')"
check "9: list limit=1 truncated" true "$(curl -s "${AUTH[@]}" "$URL/browse?limit=1" | jf 'truncated')"
cur="$(curl -s "${AUTH[@]}" "$URL/browse?limit=2" | jf 'cursor')"
check "9: list cursor page 2 count" 1 "$(curl -s "${AUTH[@]}" "$URL/browse?limit=2&cursor=$cur" | jf 'objects.length')"
check "9: list bad limit" 400 "$(code "${AUTH[@]}" "$URL/browse?limit=abc")"
check "9: list bad prefix .." 400 "$(code "${AUTH[@]}" "$URL/browse?prefix=a/../b")"
check "9: list bad prefix charset" 400 "$(code "${AUTH[@]}" "$URL/browse?prefix=a%20b")"
check "9: list HEAD no token" 401 "$(code -I "$URL/browse")"
# web token cannot write
check "9: web token PUT denied" 401 "$(code -X PUT "${WAUTH[@]}" --data-binary x "$URL/browse/w.age")"
check "9: web token DELETE denied" 401 "$(code -X DELETE "${WAUTH[@]}" "$URL/browse/$K")"
check "9: web token HEAD denied" 401 "$(code -I "${WAUTH[@]}" "$URL/browse/$K")"
check "9: web token POST denied" 401 "$(code -X POST "${WAUTH[@]}" "$URL/browse")"
check "9: web token PUT did not write" 404 "$(code "${AUTH[@]}" "$URL/browse/w.age")"
check "9: web token still blocked on /state" 401 "$(code "${WAUTH[@]}" "$URL/state/m/k")"
# no token: everything incl. HEAD/OPTIONS
check "9: no token DELETE" 401 "$(code -X DELETE "$URL/browse/$K")"
check "9: no token HEAD key" 401 "$(code -I "$URL/browse/$K")"
check "9: no token OPTIONS" 401 "$(code -X OPTIONS "$URL/browse/$K")"
check "9: no token OPTIONS list" 401 "$(code -X OPTIONS "$URL/browse")"
check "9: no token POST" 401 "$(code -X POST "$URL/browse/$K")"
check "9: object survived denied DELETE" abcdefghij "$(curl -s "${AUTH[@]}" "$URL/browse/$K")"
# invalid keys
check "9: literal dot-segment is normalised by the URL parser, never reaches the key" "b" "$(curl -s -X PUT "${AUTH[@]}" --data-binary x --path-as-is "$URL/browse/a/../b" | jf 'key')"
check "9: PUT key a..b" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a..b")"
check "9: PUT key with //" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a//b")"
check "9: PUT key %2e%2e%2f" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/%2e%2e%2fsecrets.age")"
check "9: PUT key a%2f%2fb" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a%2f%2fb")"
check "9: PUT key leading %2f" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/%2fetc")"
check "9: PUT key trailing /" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a/")"
check "9: PUT empty key" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/")"
check "9: PUT key bad chars (space)" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a%20b")"
check "9: PUT key bad chars (%00)" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a%00b")"
check "9: PUT key bad chars (backslash)" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a%5Cb")"
check "9: PUT key bad percent" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/a%zz")"
check "9: PUT key 200 chars ok" 201 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/$(printf 'a%.0s' $(seq 200))")"
check "9: PUT key 201 chars" 400 "$(code -X PUT "${AUTH[@]}" --data-binary x "$URL/browse/$(printf 'a%.0s' $(seq 201))")"
check "9: GET key with .." 400 "$(code "${AUTH[@]}" "$URL/browse/a%2f..%2fb")"
check "9: GET bad key web token" 400 "$(code "${WAUTH[@]}" "$URL/browse/a%2f..%2fb")"
check "9: DELETE bad key" 400 "$(code -X DELETE "${AUTH[@]}" "$URL/browse/a%2f..%2fb")"
# oversize (BROWSE_MAX_BYTES = 16 MiB)
BIG="$(mktemp)"; head -c $((16*1024*1024 + 1)) /dev/zero > "$BIG"
check "9: PUT oversize (Content-Length)" 413 "$(code -X PUT "${AUTH[@]}" --data-binary @"$BIG" "$URL/browse/big.age")"
check "9: PUT oversize (chunked)" 413 "$(code -X PUT "${AUTH[@]}" -H 'Transfer-Encoding: chunked' --data-binary @"$BIG" "$URL/browse/big.age")"
check "9: oversize not stored" 404 "$(code "${AUTH[@]}" "$URL/browse/big.age")"
head -c $((16*1024*1024)) /dev/zero > "$BIG"
check "9: PUT exactly max ok" 201 "$(code -X PUT "${AUTH[@]}" --data-binary @"$BIG" "$URL/browse/max.age")"
rm -f "$BIG"
# delete
check "9: DELETE full bearer" 200 "$(code -X DELETE "${AUTH[@]}" "$URL/browse/$K")"
check "9: DELETE body" '{"ok":true}' "$(curl -s -X DELETE "${AUTH[@]}" "$URL/browse/$K")"
check "9: GET after DELETE" 404 "$(code "${AUTH[@]}" "$URL/browse/$K")"
# remote status on /sync/status
RBASE='"host":"h1","at":"2026-11-22T10:00:00Z","lastPushTs":null,"sets":{}'
post_sync() { code -X POST "${AUTH[@]}" "${JSONH[@]}" --data "{$RBASE$1}" "$URL/sync/status"; }
check "9: sync without remote still accepted" 200 "$(post_sync '')"
check "9: sync remote valid" 200 "$(post_sync ',"remote":{"storedBytes":123,"budgetBytes":10000000000,"measuredTs":1763800000}')"
check "9: sync remote stored+returned" "123 10000000000 1763800000" "$(curl -s "${AUTH[@]}" "$URL/sync/hosts" | node -e 'const r=JSON.parse(require("fs").readFileSync(0,"utf8")).hosts[0].remote;process.stdout.write([r.storedBytes,r.budgetBytes,r.measuredTs].join(" "))')"
check "9: sync remote missing field" 400 "$(post_sync ',"remote":{"storedBytes":1,"budgetBytes":2}')"
check "9: sync remote negative" 400 "$(post_sync ',"remote":{"storedBytes":-1,"budgetBytes":2,"measuredTs":3}')"
check "9: sync remote string" 400 "$(post_sync ',"remote":{"storedBytes":"1","budgetBytes":2,"measuredTs":3}')"
check "9: sync remote not object" 400 "$(post_sync ',"remote":5')"
check "9: sync remote null" 400 "$(post_sync ',"remote":null')"
stop_server

echo "NOTE: the 100-failures/24h cap is not exercised locally (needs 100 failures spread over >1 h of lock cycles)."
[ "$fail" = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit "$fail"
