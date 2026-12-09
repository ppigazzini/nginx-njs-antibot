#!/usr/bin/env bash
#
# Serve examples/nginx.conf.example under a real nginx and drive the module
# through njs, which is the only place it runs outside node.
#
# Usage:
#   ./test/nginx/check.sh                 dist/antibot.js, port 8443
#   ./test/nginx/check.sh dist/antibot.js 8443
#   NJS_ENGINE=njs ./test/nginx/check.sh  under js_engine njs
#
# NJS_ENGINE, njs or qjs, replaces the example's js_engine; unset, the
# example's qjs runs. The lane fails unless status() names the engine asked
# for. NGINX_MODULES names a directory holding
# ngx_http_js_module.so ahead of the usual ones.
#
# Needs nginx with ngx_http_js_module, openssl, python3 and node. The module,
# a certificate and a config are written under a temporary prefix and removed
# on exit; nothing outside it is touched.
set -euo pipefail

readonly MODULE=${1:-dist/antibot.js}
readonly PORT=${2:-8443}
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
readonly ROOT
readonly URL=https://localhost:$PORT
readonly NJS_ENGINE=${NJS_ENGINE:-}
case "$NJS_ENGINE" in
    "") engine_sed=() ;;
    njs | qjs) engine_sed=(-e "s|^    js_engine qjs;|    js_engine $NJS_ENGINE;|") ;;
    *) echo "NJS_ENGINE is '$NJS_ENGINE', not njs or qjs" >&2; exit 2 ;;
esac

cd "$ROOT"
[ -f "$MODULE" ] || { echo "$MODULE not found; run ./build.sh first" >&2; exit 2; }
for tool in nginx openssl python3 node curl; do
    command -v "$tool" >/dev/null || { echo "$tool not found" >&2; exit 2; }
done

TMP=$(mktemp -d)
readonly TMP
nginx_pid=""
backend_pid=""
cleanup() {
    if [ -n "$nginx_pid" ]; then
        nginx -c "$TMP/nginx.conf" -p "$TMP" -s quit 2>/dev/null || true
    fi
    if [ -n "$backend_pid" ]; then
        kill "$backend_pid" 2>/dev/null || true
    fi
    sleep 0.3
    rm -rf "$TMP"
}
trap cleanup EXIT

# The temporary prefix goes on exit, so anything worth reading afterwards is
# printed here.
fail() {
    echo "FAIL: $*" >&2
    if [ -s "$TMP/logs/error.log" ]; then
        echo "--- last 40 lines of the nginx error log ---" >&2
        tail -40 "$TMP/logs/error.log" >&2
    fi
    exit 1
}
ok()   { echo "  ok: $*"; }

# ---------------------------------------------------------------- the server

echo "== preparing a prefix under $TMP =="
mkdir -p "$TMP/njs" "$TMP/logs" "$TMP/backend/api" "$TMP/backend/.well-known"
install -m 644 "$MODULE" "$TMP/njs/antibot.js"
echo backend-ok   > "$TMP/backend/api/index.html"
echo backend-root > "$TMP/backend/index.html"
echo backend-robots > "$TMP/backend/robots.txt"
echo backend-security > "$TMP/backend/.well-known/security.txt"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -keyout "$TMP/localhost.key" -out "$TMP/localhost.crt" 2>"$TMP/openssl.log" \
    || { cat "$TMP/openssl.log" >&2; fail "could not make a certificate"; }

# Every path nginx writes to moves under the prefix, so the script needs no
# privilege: the compiled-in defaults are under /var and root owns them. The
# module path comes from the njs directory this run created, the listener
# from $PORT, and the policy from the example
# with its comment removed, so the header a deployment is told to set is the
# one every assertion below runs under. The challenge line is written at info,
# which nginx drops by default and this script grades.
# Searched rather than piped: find returns non-zero for a directory that is
# not there, and pipefail would turn that into a silent exit.
module_so=""
for dir in ${NGINX_MODULES:-} /usr/lib/nginx/modules /usr/lib64/nginx/modules \
           /usr/local/nginx/modules /usr/share/nginx/modules; do
    if [ -f "$dir/ngx_http_js_module.so" ]; then
        module_so=$dir/ngx_http_js_module.so
        break
    fi
done
[ -n "$module_so" ] || fail "ngx_http_js_module.so not found"
echo "  module: $module_so"
nginx -v 2>&1 | sed 's/^/  /'

# Two workers, so a counter or a once-only warning that held per worker
# rather than in the shared zone would show. X-Real-IP from this host sets the
# client address, so a check can send one from any address.
sed -e "s|^load_module .*|load_module $module_so;|" \
    -e "/^load_module/a error_log $TMP/logs/error.log info;" \
    -e "/^load_module/a worker_processes 2;" \
    -e "/^load_module/a pid $TMP/nginx.pid;" \
    -e "s|^            # add_header Content-Security-Policy|            add_header Content-Security-Policy|" \
    -e "/^http {/a \\    access_log            $TMP/logs/access.log;" \
    -e "/^http {/a \\    client_body_temp_path $TMP/body;" \
    -e "/^http {/a \\    proxy_temp_path       $TMP/proxy;" \
    -e "/^http {/a \\    fastcgi_temp_path     $TMP/fastcgi;" \
    -e "/^http {/a \\    uwsgi_temp_path       $TMP/uwsgi;" \
    -e "/^http {/a \\    scgi_temp_path        $TMP/scgi;" \
    "${engine_sed[@]}" \
    -e "/^        server_name /a \\        add_header X-Server-Block on always;" \
    -e "s|listen              443 ssl;|listen              $PORT ssl;|" \
    -e "s|# set_real_ip_from 10.0.0.0/8;|set_real_ip_from 127.0.0.1;|" \
    -e "s|# real_ip_header   X-Forwarded-For;|real_ip_header   X-Real-IP;|" \
    -e "s|/etc/letsencrypt/live/SERVER_NAME/fullchain.pem|$TMP/localhost.crt|" \
    -e "s|/etc/letsencrypt/live/SERVER_NAME/privkey.pem|$TMP/localhost.key|" \
    -e "s|/etc/nginx/njs/|$TMP/njs/|" \
    -e "s|SERVER_NAME|localhost|" \
    examples/nginx.conf.example > "$TMP/nginx.conf"

# http.server maps the URL onto the filesystem and nginx passes /api/ through
# unchanged, so the path has to exist.
python3 -m http.server 8080 --bind 127.0.0.1 --directory "$TMP/backend" \
    > "$TMP/backend.log" 2>&1 &
backend_pid=$!

secret() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

start_nginx() {
    env ANTIBOT_SECRET="$(secret)" "$@" nginx -c "$TMP/nginx.conf" -p "$TMP"
    nginx_pid=1
    local _
    for _ in $(seq 40); do
        curl -ksf "$URL/" -o /dev/null && return 0
        sleep 0.25
    done
    fail "nginx did not answer on $PORT"
}
stop_nginx() { nginx -c "$TMP/nginx.conf" -p "$TMP" -s quit 2>/dev/null || true; sleep 0.3; }

echo "== nginx -t =="
env ANTIBOT_SECRET="$(secret)" nginx -t -c "$TMP/nginx.conf" -p "$TMP"

echo "== serving $MODULE on $PORT =="
start_nginx

# ------------------------------------------------------------- the assertions

echo "== the engine =="

engine=$(curl -ks "$URL/__antibot_status" | sed -n 's/^engine //p')
case "${NJS_ENGINE:-qjs}" in
    njs) want=njs ;;
    qjs) want=QuickJS ;;
esac
[ "${engine%% *}" = "$want" ] || fail "status names the engine '$engine', not $want"
ok "the module runs under $engine"

echo "== the gate =="

body=$(curl -ks "$URL/")
grep -q 'Verifying you are not a bot' <<<"$body" \
    || { echo "$body" | head -20; fail "a gated route did not return the challenge page"; }
ok "a gated route is answered with the challenge page"

code=$(curl -ks -o /dev/null -w '%{http_code}' "$URL/")
[ "$code" = "200" ] || fail "a challenged request answered $code, not 200"
ok "a challenged request answers 200"

headers=$(curl -ksI "$URL/")
grep -qi '^x-content-type-options: *nosniff' <<<"$headers" \
    || { echo "$headers"; fail "nosniff missing"; }
grep -qi '^cache-control: *no-store' <<<"$headers" || fail "no-store missing"
ok "nosniff and no-store present"

csp=$(echo "$headers" | tr -d '\r' | sed -n 's/^[Cc]ontent-[Ss]ecurity-[Pp]olicy: //p')
[ -n "$csp" ] || { echo "$headers"; fail "no policy on the challenge response"; }
for token in "'unsafe-inline'" "'unsafe-eval'" "'wasm-unsafe-eval'" "worker-src blob:" \
             "connect-src 'self'"; do
    case $csp in
        *"$token"*) ;;
        *) fail "the policy lacks $token: $csp" ;;
    esac
done
ok "the documented policy is served: $csp"
# The lane's copy sets a header in the server block. add_header_inherit merge
# keeps it beside the location's policy, where it would otherwise be dropped.
grep -qi '^x-server-block: *on' <<<"$headers" \
    || { echo "$headers"; fail "the challenge drops the server block's headers"; }
ok "the challenge keeps the server block's headers"

echo "== the page =="

grep -q 'WebAssembly.compile' <<<"$body" || fail "no wasm solver in the page"
grep -q 'function jsSolver' <<<"$body"   || fail "no JS solver in the page"
ok "the page carries both solvers"

wasm=$(dirname "$MODULE")/pow_solver.wasm
if [ -f "$wasm" ]; then
    b64=$(base64 < "$wasm" | tr -d '\n')
    grep -qF "$b64" <<<"$body" || fail "the page does not carry the built wasm"
    ok "the page carries the compiled solver"
fi

echo "== settings from the environment =="

# The artifact is not edited to deploy. Restarted with a difficulty no source
# constant carries, so the page can only be showing the environment.
stop_nginx
start_nginx ANTIBOT_POW_BITS=8 ANTIBOT_SITE_NAME='CI & Co'
page=$(curl -ks "$URL/")
grep -q ',bits=8;' <<<"$page" \
    || { echo "$page" | grep -o 'bits=[0-9]*' | head -1; fail "ANTIBOT_POW_BITS did not reach the page"; }
grep -q '<h1>CI &amp; Co</h1>' <<<"$page" \
    || { echo "$page" | grep -o '<h1>.*</h1>' | head -1; fail "ANTIBOT_SITE_NAME did not reach the page escaped"; }
ok "bits=8 and the escaped site name came from the environment"
stop_nginx
start_nginx

echo "== a translation prefix =="

# An operator whose translator maps the IPv4 address space into its own prefix
# lists it, and an address under it is the IPv4 client it embeds. Without the
# setting, both addresses below are one /64.
challenge_from() {
    curl -ks -H "X-Real-IP: $1" "$URL/" | grep -o 'var challenge="[0-9a-f]*"'
}
one=$(challenge_from 2001:db8:64::c633:6409)
[ -n "$one" ] || fail "no challenge served to an address from X-Real-IP"
[ "$one" = "$(challenge_from 2001:db8:64::102:304)" ] \
    || fail "without a translation prefix, one /64 was given two identities"
stop_nginx
start_nginx ANTIBOT_TRANSLATION_PREFIX=2001:db8:64::/96
one=$(challenge_from 2001:db8:64::c633:6409)
[ "$one" = "$(challenge_from 198.51.100.9)" ] \
    || fail "2001:db8:64::c633:6409 under 2001:db8:64::/96 is not 198.51.100.9"
[ "$one" != "$(challenge_from 2001:db8:64::102:304)" ] \
    || fail "two IPv4 clients under 2001:db8:64::/96 share an identity"
ok "an address under ANTIBOT_TRANSLATION_PREFIX is the IPv4 client it embeds"
stop_nginx
start_nginx

echo "== the error log =="

curl -ks "$URL/a%0Aantibot:%20forged" -o /dev/null
count=$(grep -c 'antibot: challenge served to' "$TMP/logs/error.log" || true)
if [ "$count" -eq 0 ]; then
    fail "no challenge line in the error log at info level"
fi
if grep -q '^antibot:' "$TMP/logs/error.log"; then
    grep -n '^antibot:' "$TMP/logs/error.log"
    fail "a line in the error log begins with antibot:, so one was forged"
fi
# The line names $request_uri, what the client sent, and not the internal
# location error_page redirected the request to.
grep -o 'antibot: challenge served to .*' "$TMP/logs/error.log" | tail -1 || true
grep -qF 'uri=/a%0Aantibot:%20forged' "$TMP/logs/error.log" \
    || fail "the challenge line does not name the URI the client requested"
if grep -q 'uri=/__antibot_challenge' "$TMP/logs/error.log"; then
    fail "the challenge line names the internal location"
fi
ok "$count challenge lines, none forged, each naming the requested URI"

# curl percent-encodes a byte outside ASCII, and nginx passes a %0A through
# as three characters, so neither request above puts a raw byte in front of
# log_field(). This one sends the request line by hand. nginx refuses a
# control character in it, and passes the two bytes of U+00E9 as they are.
node -e '
const tls = require("node:tls");
const s = tls.connect({ host: "127.0.0.1", port: Number(process.argv[1]),
                        servername: "localhost", rejectUnauthorized: false }, () => {
    s.end(Buffer.concat([Buffer.from("GET /b/"), Buffer.from([0xc3, 0xa9]),
        Buffer.from(" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")]));
});
s.on("data", () => {});
s.on("error", (e) => { console.error(e.message); process.exit(1); });
' "$PORT" || fail "the request with a raw byte was not sent"
line=$(grep -a -o 'antibot: challenge served to [^,]* uri=/b/[^,]*' "$TMP/logs/error.log" | tail -1 || true)
[ -n "$line" ] || fail "no challenge line for the request with a raw byte"
if printf '%s' "$line" | LC_ALL=C grep -q '[^ -~]'; then
    fail "the challenge line carries a byte outside printable ASCII: $line"
fi
case $line in
    *'uri=/b/\x'*|*'uri=/b/\u'*) ;;
    *) fail "the challenge line does not encode the raw byte: $line" ;;
esac
ok "a raw byte in the URI reaches the log encoded: ${line##* }"

# njs 1.0.2 gives the module U+1F600 as a character, which the njs engine
# holds as one and QuickJS as two; both log the pair. njs 0.8.2 gives it the
# four bytes of its UTF-8, each logged as \xNN. curl percent-encodes a byte
# above 0x7f in a URL, so the bytes go in a request target, sent as given.
curl -ks --request-target "/$(printf '\xf0\x9f\x98\x80')" "$URL/" -o /dev/null
logged=$(grep -o 'uri=/[^ ]*$' "$TMP/logs/error.log" | tail -1)
case $logged in
    'uri=/\ud83d\ude00' | 'uri=/\xf0\x9f\x98\x80') ;;
    *) fail "U+1F600 in a URI was logged as '$logged'" ;;
esac
ok "U+1F600 in a URI is logged as ${logged#uri=/}"

echo "== the accept path =="

# Everything above drives check() down its reject branch.
ua='antibot-ci/1.0'
curl -ks -A "$ua" "$URL/" > "$TMP/page.html"
node test/solve-page.mjs < "$TMP/page.html" > "$TMP/solved"
cookie=$(sed -n 1p "$TMP/solved")
report=$(sed -n 2p "$TMP/solved")
echo "  solved $cookie"
body=$(curl -ks -A "$ua" -H "Cookie: $cookie" "$URL/")
[ "$body" = "backend-root" ] || { echo "$body" | head -20; fail "the solved cookie was not accepted"; }
ok "a solved cookie reaches the backend"

body=$(curl -ks -A 'a-different-agent/1.0' -H "Cookie: $cookie" "$URL/")
grep -q 'Verifying you are not a bot' <<<"$body" \
    || { echo "$body" | head -20; fail "the cookie was accepted for another identity"; }
ok "the cookie does not travel to another identity"

echo "== the solve report =="

# The page sends this with the cookie it has just stored. The location is
# gated, so a client without the cookie is refused before report() runs.
case $report in
    /__antibot_report\?solver=wasm\&ms=[1-9]*) ;;
    *) fail "the page reported '$report'" ;;
esac
code=$(curl -ks -o /dev/null -w '%{http_code}' -X POST -A "$ua" -H "Cookie: $cookie" "$URL$report")
[ "$code" = "204" ] || fail "a report with the solved cookie answered $code"
code=$(curl -ks -o /dev/null -w '%{http_code}' -X POST -A "$ua" "$URL$report")
[ "$code" = "401" ] || fail "a report without a cookie answered $code"
code=$(curl -ks -o /dev/null -w '%{http_code}' -X POST -A "$ua" -H "Cookie: $cookie" \
         "$URL/__antibot_report?solver=gpu&ms=1")
[ "$code" = "400" ] || fail "a malformed report answered $code"
# report() reads $arg_ms, the argument as sent, so %0A reaches it as three
# characters, none of them a newline.
code=$(curl -ks -o /dev/null -w '%{http_code}' -X POST -A "$ua" -H "Cookie: $cookie" \
         "$URL/__antibot_report?solver=wasm&ms=123%0A")
[ "$code" = "400" ] || fail "a wait ending in a newline answered $code"
grep -q 'antibot: solved by .* solver=wasm ms=' "$TMP/logs/error.log" \
    || fail "the report was not logged"
ok "$report taken with the cookie, refused without it, malformed and ms=123%0A refused"
echo "== cookie handling under njs =="

# Duplicates, an empty value and a malformed value are covered under node.
# This runs them through njs, including nginx's merging of repeated Cookie
# headers, which nothing else exercises.
with() { curl -ks -A "$ua" "$@" "$URL/"; }
name=${cookie%%=*}
body=$(with -H "Cookie: $name=0.0; $cookie")
[ "$body" = "backend-root" ] || fail "a junk duplicate masked the valid cookie"
body=$(with -H "Cookie: $name=0.0" -H "Cookie: $cookie")
[ "$body" = "backend-root" ] || fail "a second Cookie header masked the valid cookie"
for value in '' 'notaslot.notanonce' '0.0'; do
    body=$(with -H "Cookie: $name=$value")
    grep -q 'Verifying you are not a bot' <<<"$body" \
        || fail "cookie value '$value' was not challenged"
done
ok "duplicate, repeated header, empty and malformed all handled"

echo "== routes =="

# A POST without a cookie is answered with the challenge page and its body
# never reaches the backend. Asserted so the behaviour is recorded rather than
# discovered.
body=$(curl -ks -X POST -d 'field=value' "$URL/")
grep -q 'Verifying you are not a bot' <<<"$body" \
    || { echo "$body" | head -20; fail "a gated POST was not challenged"; }
if grep -q 'backend-root' <<<"$body"; then
    fail "a gated POST reached the backend"
fi
ok "a gated POST is challenged and loses its body"

body=$(curl -ks "$URL/api/")
[ "$body" = "backend-ok" ] || { echo "$body" | head -20; fail "/api/ did not reach the backend"; }
ok "a non-browser route is not gated"

for path in robots.txt .well-known/security.txt; do
    want=backend-$(basename "$path" .txt)
    body=$(curl -ks "$URL/$path")
    [ "$body" = "$want" ] || { echo "$body" | head -5; fail "/$path did not reach the backend"; }
done
ok "/robots.txt and /.well-known/ are not gated"

echo "== counters =="

# Read after everything above, so the numbers are the ones this run caused.
# The zone is shared across workers, so which one answers does not matter.
counters=$(curl -ks "$URL/__antibot_status")
while IFS= read -r line; do echo "  $line"; done <<< "$counters"
get_count() { echo "$counters" | awk -v k="$1" '$1 == k { print $2 }'; }
for key in challenges accepted rejected misconfigured solved_wasm solved_js solved_slow; do
    value=$(get_count "$key")
    case $value in
        ''|*[!0-9]*) fail "the counter $key is not a number: '$value'" ;;
    esac
done
[ "$(get_count challenges)" -gt 0 ] || fail "no challenge was counted"
[ "$(get_count accepted)" -gt 0 ]   || fail "no acceptance was counted"
[ "$(get_count rejected)" -gt 0 ]   || fail "no rejection was counted"
[ "$(get_count misconfigured)" -eq 0 ] || fail "a request found no usable secret"
[ "$(get_count solved_wasm)" -eq 1 ] || fail "one report was counted as $(get_count solved_wasm)"
[ "$(get_count bits)" -eq 22 ] || fail "the counters report bits=$(get_count bits)"
[ "$(get_count window)" -eq 21600 ] || fail "the counters report window=$(get_count window)"
case $counters in
    *"zone antibot"*) ;;
    *) fail "the shared zone is not in use: $counters" ;;
esac
ok "the counters match what this run caused"

echo "== a reload =="

# nginx passes a variable the master inherited when it started, and a reload
# does not change the master's environment. The module reads its settings when
# the configuration is loaded, so a reload signalled from an environment with
# another secret keeps the old one, and rotating the secret takes a stop and a
# start. The shared zone outlives the reload, and the counters with it. Both
# hold under njs 0.8.2 and 0.9.4.
probe() { curl -ks -A probe/1 "$URL/" | grep -o 'var challenge="[0-9a-f]*"'; }
reload() {
    local before
    before=$(pgrep -P "$(cat "$TMP/nginx.pid")" | sort | tr '\n' ' ')
    env "$@" nginx -c "$TMP/nginx.conf" -p "$TMP" -s reload
    local _
    for _ in $(seq 40); do
        sleep 0.25
        [ "$(pgrep -P "$(cat "$TMP/nginx.pid")" | sort | tr '\n' ' ')" != "$before" ] && return 0
    done
    fail "the reload replaced no worker"
}
before=$(probe)
challenges=$(get_count challenges)
reload ANTIBOT_SECRET="$(secret)"
[ "$(probe)" = "$before" ] || fail "a reload changed the secret"
ok "a reload keeps the secret the master started with"
counters=$(curl -ks "$URL/__antibot_status")
[ "$(get_count challenges)" -gt "$challenges" ] \
    || fail "the counters read $(get_count challenges) after the reload, $challenges before it"
ok "the counters survive a reload: $challenges challenges before, $(get_count challenges) after"

echo "== a configuration warning is written once =="

# Last, because restarting nginx makes a new shared zone and the counters
# above are read from the one this run filled.

# njs clones a VM per request, so a warning held in a module variable is
# written again on every request. The shared zone is what records that one
# was already written.
stop_nginx
: > "$TMP/logs/error.log"
start_nginx ANTIBOT_POW_BITS=999
for _ in $(seq 8); do curl -ks "$URL/" -o /dev/null; done
warned=$(grep -c 'POW_BITS=999' "$TMP/logs/error.log" || true)
[ "$warned" -eq 1 ] || fail "eight requests wrote $warned warnings for one setting, expected 1"
ok "one warning for POW_BITS=999 across eight requests"

# The zone outlives a reload, so the record that one load wrote its
# warnings must not silence the next, which may bring a new bad value: here a
# module whose source constant is invalid.
sed 's/^const WINDOW_SIZE = .*;$/const WINDOW_SIZE = 0;/' "$MODULE" > "$TMP/njs/antibot.js"
grep -q '^const WINDOW_SIZE = 0;$' "$TMP/njs/antibot.js" \
    || fail "the WINDOW_SIZE declaration was not rewritten"
reload
for _ in $(seq 8); do curl -ks "$URL/" -o /dev/null; done
window_warned=$(grep -c 'WINDOW_SIZE=0 is not' "$TMP/logs/error.log" || true)
warned=$(grep -c 'POW_BITS=999' "$TMP/logs/error.log" || true)
if [ "$window_warned" -ne 1 ] || [ "$warned" -ne 2 ]; then
    fail "after a reload onto a bad constant, eight requests wrote $window_warned" \
         "WINDOW_SIZE warnings and $warned POW_BITS warnings in all, expected 1 and 2"
fi
ok "a reload writes its own warnings once: WINDOW_SIZE=0 once, POW_BITS=999 again"
install -m 644 "$MODULE" "$TMP/njs/antibot.js"

# A load with no warnings removes the digest, so a bad constant that a later
# reload brings back is written again.
stop_nginx
: > "$TMP/logs/error.log"
start_nginx
for module in bad clean bad; do
    if [ "$module" = bad ]; then
        sed 's/^const WINDOW_SIZE = .*;$/const WINDOW_SIZE = 0;/' "$MODULE" > "$TMP/njs/antibot.js"
    else
        install -m 644 "$MODULE" "$TMP/njs/antibot.js"
    fi
    reload
    for _ in $(seq 8); do curl -ks "$URL/" -o /dev/null; done
done
window_warned=$(grep -c 'WINDOW_SIZE=0 is not' "$TMP/logs/error.log" || true)
[ "$window_warned" -eq 2 ] \
    || fail "a bad constant, a clean module, then the bad constant wrote $window_warned warnings, expected 2"
ok "a bad constant brought back after a clean load is written again"
install -m 644 "$MODULE" "$TMP/njs/antibot.js"

echo "== a value ending in a newline =="

# njs compiles a RegExp with PCRE2, where $ also matches before a final
# newline, so only this lane shows such a value refused. A ConfigMap written
# with a | block ends a value that way. Inserted into the page, it would end
# the script's string literal and break the page for every visitor.
stop_nginx
: > "$TMP/logs/error.log"
start_nginx ANTIBOT_COOKIE_NAME=$'__Host-nl\n' ANTIBOT_REPORT_PATH=$'/nl\n' \
    ANTIBOT_TRANSLATION_PREFIX=$'2001:db8:64::/96\n' ANTIBOT_POW_BITS=$'22\nantibot: forged'
curl -ks "$URL/" > "$TMP/nl.html"
sed -n '/^<script>$/,/^<\/script>$/p' "$TMP/nl.html" | sed '1d;$d' > "$TMP/nl.js"
[ -s "$TMP/nl.js" ] || fail "no inline script found in the page"
node --check "$TMP/nl.js" || fail "a setting ending in a newline broke the page script"
if grep -q '__Host-nl\|"/nl' "$TMP/nl.html"; then
    fail "a setting ending in a newline reached the page"
fi
for setting in ANTIBOT_COOKIE_NAME=__Host-nl ANTIBOT_REPORT_PATH=/nl \
               ANTIBOT_TRANSLATION_PREFIX=2001:db8:64::/96; do
    grep -qF "$setting\\x0a is not" "$TMP/logs/error.log" \
        || fail "$setting followed by a newline was not reported encoded"
done
ok "a cookie name, a report path and a translation prefix ending in a newline fell back and were reported"

# A rejected value is encoded like a URI, so a newline inside it cannot start
# a line that reads as the module's.
if grep -q '^antibot: forged' "$TMP/logs/error.log"; then
    fail "a setting with a newline inside it wrote a line of its own"
fi
grep -qF 'ANTIBOT_POW_BITS=22\x0aantibot: forged is not' "$TMP/logs/error.log" \
    || fail "a setting with a newline inside it was not reported encoded"
ok "a setting with a newline inside it is reported on one line"

echo "== the cost of a request =="

# Worker CPU per request on each path, less a location that proxies without
# njs. The regular expression split of the page template at the module's top
# level cost 8.7 to 25 ms a request under the njs engine and nothing in node,
# where the suites run; the ceiling is a tenth of that and about ten times
# what each lane measures. A fresh nginx, so the counters above are unmoved.
readonly COST_CEILING_US=2000
stop_nginx
start_nginx ANTIBOT_POW_BITS=8
curl -ks -A "$ua" "$URL/" > "$TMP/cost-page.html"
cost_cookie=$(node test/solve-page.mjs < "$TMP/cost-page.html" | sed -n 1p)
node test/nginx/request-cost.mjs "$URL" "$TMP/nginx.pid" "$cost_cookie" "$ua" > "$TMP/cost" \
    || fail "the cost of a request could not be measured"
sed 's/^/  /' "$TMP/cost"
baseline=$(sed -n 's/^baseline //p' "$TMP/cost")
for path in cookie nocookie; do
    cost=$(( $(sed -n "s/^$path //p" "$TMP/cost") - baseline ))
    [ "$cost" -le "$COST_CEILING_US" ] \
        || fail "a request on the $path path costs $cost us of worker CPU over the baseline, above $COST_CEILING_US"
done
ok "a request costs at most $COST_CEILING_US us of worker CPU over the baseline"

echo
echo "all nginx checks passed"
