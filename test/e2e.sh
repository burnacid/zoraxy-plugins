#!/usr/bin/env bash
# End-to-end tests for mtlsgw. Runs inside the "tester" container
# (docker compose exec tester bash /work/e2e.sh). Configures Zoraxy and the
# plugin purely through their HTTP APIs, then checks behaviour with curl.
set -uo pipefail
cd /work

Z=http://zoraxy:8000
PID=com.github.burnacid.mtlsgw
PUI="$Z/plugin.ui/$PID/api"
JAR=/tmp/zoraxy.jar
PKI=runtime/pki
OUT=/tmp/e2e
mkdir -p "$OUT"
rm -f "$JAR"

PASS=0; FAIL=0
pass() { echo "  PASS  $1"; PASS=$((PASS+1)); }
fail() { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
expect() { # name want got
  if [ "$2" = "$3" ]; then pass "$1 ($3)"; else fail "$1: want $2, got $3"; fi
}
die() { echo "FATAL: $*"; exit 2; }

# ---------- helpers ----------
wait_for() { # url seconds
  for _ in $(seq 1 "$2"); do curl -s -o /dev/null "$1" && return 0; sleep 1; done; return 1
}
TOKEN=""
csrf() {
  TOKEN=$(curl -s -c "$JAR" -b "$JAR" "$Z/" | grep -o 'zoraxy.csrf.Token" content="[^"]*' | sed 's/.*content="//')
  [ -n "$TOKEN" ] || die "no CSRF token"
}
zpost() { # path, then --data-urlencode args
  local p=$1; shift
  curl -s -c "$JAR" -b "$JAR" -H "X-CSRF-Token: $TOKEN" -X POST "$Z$p" "$@"
}
zget() { curl -s -c "$JAR" -b "$JAR" "$Z$1"; }
ppost() { # plugin UI api via Zoraxy's /plugin.ui proxy: path json
  curl -s -c "$JAR" -b "$JAR" -H "X-CSRF-Token: $TOKEN" -H 'Content-Type: application/json' -X POST "$PUI/$1" -d "$2"
}
pget() { curl -s -c "$JAR" -b "$JAR" "$PUI/$1"; }
ok_or_die() { # what response
  echo "$2" | grep -qi '"error"' && die "$1 failed: $2"
  return 0
}

ZIP=$(getent hosts zoraxy | awk '{print $1}')
[ -n "$ZIP" ] || die "cannot resolve zoraxy"

# hit host:port on the zoraxy container with optional client cert
#   req <host> <port> <certname|-> [extra curl args...]  -> prints status code
req() {
  local host=$1 port=$2 cert=$3; shift 3
  local c=()
  [ "$cert" != "-" ] && c=(--cert "$cert.pem" --key "$cert.key")
  curl -sk -o "$OUT/body" -w '%{http_code}' --max-time 10 \
    --resolve "$host:$port:$ZIP" "${c[@]}" "$@" "https://$host:$port/" || true
}
body_has() { grep -q "$1" "$OUT/body"; }

echo "== waiting for Zoraxy"
wait_for "$Z/" 90 || die "Zoraxy admin not reachable"
csrf

echo "== configuring Zoraxy"
ok_or_die setIncoming "$(zpost /api/proxy/setIncoming --data-urlencode incoming=443)"
ok_or_die tls        "$(zpost /api/cert/tls --data-urlencode set=true)"

# access rule that only allows the gateway (loopback) - hardening for hard.test
if ! zget /api/access/list | jq -e '.[] | select(.Name=="gateway-only")' >/dev/null; then
  ok_or_die access-create "$(zpost /api/access/create --data-urlencode name=gateway-only --data-urlencode desc='mTLS gateway only')"
fi
RULE=$(zget /api/access/list | jq -r '.[] | select(.Name=="gateway-only") | .ID')
[ -n "$RULE" ] || die "access rule not found"
ok_or_die wl-add    "$(zpost /api/whitelist/ip/add --data-urlencode id="$RULE" --data-urlencode ip=127.0.0.1 --data-urlencode comment=mtlsgw)"
ok_or_die wl-enable "$(zpost /api/whitelist/enable --data-urlencode id="$RULE" --data-urlencode enable=true)"

addrule() { # host tags access
  zpost /api/proxy/del --data-urlencode ep="$1" >/dev/null
  ok_or_die "add $1" "$(zpost /api/proxy/add --data-urlencode type=host --data-urlencode rootname="$1" \
    --data-urlencode ep=whoami:80 --data-urlencode tls=false --data-urlencode tags="$2" \
    --data-urlencode access="$3" --data-urlencode enableUpgradeForwarding=true)"
}
addrule app.test  mtls default
addrule ext.test  mtls default
addrule hard.test mtls "$RULE"
addrule open.test ""   default

echo "== enabling plugin"
for _ in $(seq 1 30); do
  zget /api/plugins/list | jq -e --arg id "$PID" '.[] | select(.Spec.id==$id)' >/dev/null && break; sleep 1
done
zget /api/plugins/list | jq -e --arg id "$PID" '.[] | select(.Spec.id==$id)' >/dev/null || die "plugin not loaded by Zoraxy"
ok_or_die enable "$(zpost /api/plugins/enable --data-urlencode plugin_id=$PID)"
zpost /api/plugins/groups/add --data-urlencode tag=mtls --data-urlencode plugin_id=$PID >/dev/null
for _ in $(seq 1 30); do pget status | jq -e .running >/dev/null 2>&1 && break; sleep 1; done
pget status | jq -e '.running == true' >/dev/null || die "plugin UI/API not reachable through Zoraxy: $(pget status)"

echo "== configuring plugin (through /plugin.ui proxy)"
ppost settings '{"listen_addr":":8443","upstream":"https://127.0.0.1:443","upstream_insecure":true,"certs_dir":"/opt/zoraxy/config/conf/certs"}' >/dev/null
CA=$(pget cas | jq -r '.[] | select(.name=="E2E CA") | .id')
if [ -z "$CA" ]; then
  ok_or_die gen-ca "$(ppost ca/generate '{"name":"E2E CA"}')"
  CA=$(pget cas | jq -r '.[] | select(.name=="E2E CA") | .id')
fi
EXT=$(pget cas | jq -r '.[] | select(.name=="External CA") | .id')
if [ -z "$EXT" ]; then
  ok_or_die import-ca "$(ppost ca/import "$(jq -n --rawfile p $PKI/ext-ca.pem '{name:"External CA",pem:$p}')")"
  EXT=$(pget cas | jq -r '.[] | select(.name=="External CA") | .id')
fi
for h in app.test hard.test; do
  ppost policy/save "$(jq -n --arg h $h --arg ca "$CA" '{original_host:$h,policy:{host:$h,ca_ids:[$ca]}}')" >/dev/null
done
ppost policy/save "$(jq -n --arg ca "$EXT" '{original_host:"ext.test",policy:{host:"ext.test",ca_ids:[$ca],allow_ou:["ops"]}}')" >/dev/null
pget policies | jq -e 'length >= 3' >/dev/null || die "policies not saved: $(pget policies)"

# issue a client cert and convert it for curl
ISSUE=$(ppost client/issue "$(jq -n --arg ca "$CA" '{ca_id:$ca,cn:"alice",email:"alice@example.test",days:5,password:"e2e-pass"}')")
ok_or_die issue "$ISSUE"
echo "$ISSUE" | jq -r .p12 | base64 -d > "$OUT/alice.p12"
openssl pkcs12 -in "$OUT/alice.p12" -passin pass:e2e-pass -clcerts -nokeys -out "$OUT/alice.pem" 2>/dev/null
openssl pkcs12 -in "$OUT/alice.p12" -passin pass:e2e-pass -nocerts -nodes -out "$OUT/alice.key" 2>/dev/null
ALICE_FP=$(echo "$ISSUE" | jq -r .issued.fingerprint)
# clear any revocation from a previous run
ppost unrevoke "{\"fingerprint\":\"$ALICE_FP\"}" >/dev/null
sleep 1

echo "== tests"
expect "1  gateway, no client cert -> 403"              403 "$(req app.test 8443 -)"
body_has "Client certificate required" && pass "1b gateway shows friendly page" || fail "1b gateway page"
expect "2  gateway, valid cert -> whoami"              200 "$(req app.test 8443 $OUT/alice)"
body_has "X-Mtls-Subject: CN=alice" && pass "2b upstream receives X-Mtls-Subject" || fail "2b identity header missing"
body_has "X-Mtls-Email: alice@example.test" && pass "2c upstream receives X-Mtls-Email" || fail "2c email header missing"
expect "3a gateway, rogue CA cert -> 403"              403 "$(req app.test 8443 $PKI/rogue-client)"
expect "3b gateway, ext CA cert on app.test -> 403"    403 "$(req app.test 8443 $PKI/ext-client)"
expect "3c gateway, ext CA cert on ext.test -> 200"    200 "$(req ext.test 8443 $PKI/ext-client)"
expect "3d gateway, host without policy -> 403"        403 "$(req open.test 8443 $OUT/alice)"
expect "4  direct :443 to tagged host -> 403"          403 "$(req app.test 443 -)"
body_has "8443" && pass "4b deny page links to gateway" || fail "4b deny page has no gateway link"
expect "5  direct :443 with forged X-Mtls headers"     403 "$(req app.test 443 - -H "X-Mtls-Fp: $ALICE_FP" -H "X-Mtls-Ts: $(date +%s)" -H "X-Mtls-Sig: $(printf 'ab%.0s' $(seq 32))")"
expect "6  direct :443 to untagged host -> 200"        200 "$(req open.test 443 -)"
expect "6b direct :443 to hardened host -> 403"        403 "$(req hard.test 443 -)"
expect "6c gateway to hardened host -> 200"            200 "$(req hard.test 8443 $OUT/alice)"

WS=(-H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" --http1.1)
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 --resolve "app.test:8443:$ZIP" --cert $OUT/alice.pem --key $OUT/alice.key "${WS[@]}" https://app.test:8443/echo || true)
expect "9  websocket upgrade through gateway"          101 "$code"

ok_or_die revoke "$(ppost revoke "{\"fingerprint\":\"$ALICE_FP\",\"note\":\"e2e\"}")"
expect "7  revoked cert -> 403"                        403 "$(req app.test 8443 $OUT/alice)"
ppost unrevoke "{\"fingerprint\":\"$ALICE_FP\"}" >/dev/null
expect "7b restored cert -> 200"                       200 "$(req app.test 8443 $OUT/alice)"

echo "== plugin stopped (fail-open check)"
zpost /api/plugins/disable --data-urlencode plugin_id=$PID >/dev/null
sleep 2
expect "8a gateway down -> connection fails"           000 "$(req app.test 8443 $OUT/alice)"
expect "8b hardened host still blocked by whitelist"   403 "$(req hard.test 443 -)"
code=$(req app.test 443 -)
if [ "$code" = "200" ]; then
  echo "  INFO  8c non-hardened tagged host is reachable while the plugin is stopped (Zoraxy fails open) -> use the whitelist hardening"
else
  echo "  INFO  8c non-hardened tagged host returned $code while plugin stopped"
fi
zpost /api/plugins/enable --data-urlencode plugin_id=$PID >/dev/null
for _ in $(seq 1 20); do [ "$(req app.test 8443 $OUT/alice)" = "200" ] && break; sleep 1; done
expect "8d plugin re-enabled -> gateway works again"   200 "$(req app.test 8443 $OUT/alice)"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
