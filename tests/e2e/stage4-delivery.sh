#!/usr/bin/env bash
# Stage 4: delivery. Exit criterion: "an error in a test environment becomes a PR with the trace and
# the causing commit". A small node shop exports OpenTelemetry (OTLP/HTTP JSON) the way any
# instrumented app does. Its history: good code, a docs commit, the commit that breaks /price for some
# quantities (its unit test still passes), then an unrelated feature. Deployed to a test environment,
# one request fails; adbox turns the error into a finding, blames the right commit (not HEAD), reverts
# it on a branch, checks the fix by replaying the request against the fixed code, and opens the PR.
# Real node, git, HTTP, OTLP; only `gh` is stubbed and `origin` is a local bare repository.
source "$(dirname "$0")/lib.sh"
for t in node curl jq; do command -v $t >/dev/null || { echo "needs $t"; exit 2; }; done
export PATH="$WORK/bin:$PATH"   # the gh stub

P=$WORK/shop; mkdir -p "$P/src" "$P/test"
cat > "$P/package.json" <<'J'
{ "name": "shop", "version": "1.0.0", "private": true, "scripts": { "test": "node --test" } }
J
cat > "$P/src/otel.js" <<'J'
// A minimal OTLP/HTTP JSON span exporter, configured by the standard OTEL_* variables.
const crypto = require('crypto');
const ep = process.env.OTEL_EXPORTER_OTLP_ENDPOINT;
const headers = { 'content-type': 'application/json' };
for (const kv of (process.env.OTEL_EXPORTER_OTLP_HEADERS || '').split(',').filter(Boolean)) {
  const i = kv.indexOf('='); headers[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
}
const attrs = [{ key: 'service.name', value: { stringValue: process.env.OTEL_SERVICE_NAME || 'shop' } }];
for (const kv of (process.env.OTEL_RESOURCE_ATTRIBUTES || '').split(',').filter(Boolean)) {
  const i = kv.indexOf('='); attrs.push({ key: kv.slice(0, i), value: { stringValue: kv.slice(i + 1) } });
}
const s = (k, v) => ({ key: k, value: { stringValue: String(v) } });
exports.span = (req, url, status, err) => {
  if (!ep) return;
  const now = String(BigInt(Date.now()) * 1000000n);
  const span = {
    traceId: crypto.randomBytes(16).toString('hex'), spanId: crypto.randomBytes(8).toString('hex'),
    name: `${req.method} ${url.pathname}`, kind: 2, startTimeUnixNano: now, endTimeUnixNano: now,
    attributes: [s('http.request.method', req.method), s('url.path', url.pathname), s('url.query', url.search.slice(1)),
      { key: 'http.response.status_code', value: { intValue: String(status) } }],
    status: { code: err ? 2 : 1 },
    events: err ? [{ name: 'exception', timeUnixNano: now,
      attributes: [s('exception.type', err.name), s('exception.message', err.message), s('exception.stacktrace', err.stack)] }] : [],
  };
  fetch(ep.replace(/\/$/, '') + '/v1/traces', { method: 'POST', headers,
    body: JSON.stringify({ resourceSpans: [{ resource: { attributes: attrs }, scopeSpans: [{ scope: { name: 'shop' }, spans: [span] }] }] }) })
    .catch(() => {});
};
J
cat > "$P/server.js" <<'J'
const http = require('http');
const { price } = require('./src/price');
const otel = require('./src/otel');
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/health') return res.end('ok');
  if (url.pathname === '/price') {
    try {
      const p = price(Number(url.searchParams.get('qty')));
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ price: p }));
      otel.span(req, url, 200);
    } catch (err) {
      res.statusCode = 500; res.end('internal error');
      otel.span(req, url, 500, err);
    }
    return;
  }
  res.statusCode = 404; res.end();
}).listen(Number(process.env.PORT), '127.0.0.1');
J
cat > "$P/src/price.js" <<'J'
const UNIT = 10;

function price(qty) {
  return qty * UNIT;
}
module.exports = { price };
J
cat > "$P/test/price.test.js" <<'J'
const test = require('node:test');
const assert = require('node:assert');
const { price } = require('../src/price');
test('two items', () => assert.strictEqual(price(2), 20));
J
git_repo "$P"
git init -q --bare "$WORK/shop.origin.git"
git -C "$P" remote add origin "$WORK/shop.origin.git"
printf '# shop\n' > "$P/README.md"; git -C "$P" add -A; git -C "$P" commit -qm "docs: readme"
GOOD=$(git -C "$P" rev-parse HEAD)
cat > "$P/src/price.js" <<'J'
const UNIT = 10;
const DISCOUNTS = { 1: { rate: 1 }, 2: { rate: 1 }, 10: { rate: 0.9 } };
function price(qty) {
  return qty * UNIT * DISCOUNTS[qty].rate;
}
module.exports = { price };
J
git -C "$P" commit -qam "pricing: volume discounts"
CAUSE=$(git -C "$P" rev-parse HEAD)
sed -i "s|  if (url.pathname === '/health') return res.end('ok');|  if (url.pathname === '/health') return res.end('ok');\n  if (url.pathname === '/version') return res.end('1.1');|" "$P/server.js"
git -C "$P" commit -qam "feat: /version endpoint"
HEAD_BAD=$(git -C "$P" rev-parse HEAD)
git -C "$P" push -q origin main

agent init --root "$P" >/dev/null
python3 - "$P/.adbox/config.toml" <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
s = re.sub(r'(?m)^\[test\]\n', '[test]\ncommand = ["node", "--test"]\n', s, count=1)
s = re.sub(r'(?m)^enabled = .*$', 'enabled = ["verification", "runtime"]', s, count=1)
s += '\n[delivery.envs.test]\nstart = ["node", "server.js"]\nready = "/health"\n'
open(p, "w").write(s)
PY
human approve --protected --root "$P"
git -C "$P" add -A && git -C "$P" commit -qm "adbox" && git -C "$P" push -q origin main
HEAD_BAD=$(git -C "$P" rev-parse HEAD)   # still broken: the adbox commit changes no code

section "4.0 OTLP intake on 127.0.0.1"
serve_start "$P"
assert "serve records its port for environments" '[ "$(jq -r .port "$P/.adbox/state/serve.json")" = "$PANEL_PORT" ]'
TOKEN=$(cat "$P/.adbox/state/ingest.token")
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/v1/traces" -H 'content-type: application/json' -d '{"resourceSpans":[]}')
assert "telemetry without the ingest token: 401 (HTTP $rc)" '[ "$rc" = 401 ]'
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/v1/traces" -H "authorization: Bearer $PANEL_TOKEN" -H 'content-type: application/json' -d '{"resourceSpans":[]}')
assert "the panel token is not an ingest token: 401" '[ "$rc" = 401 ]'
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/v1/traces" -H "authorization: Bearer $TOKEN" -H 'content-type: application/x-protobuf' --data-binary 'x')
assert "a body that is not protobuf is refused (400)" '[ "$rc" = 400 ]'
rc=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$PANEL/v1/traces" -H "authorization: Bearer $TOKEN" -H 'content-type: text/plain' --data-binary 'x')
assert "another content type is refused with a hint (415)" '[ "$rc" = 415 ]'

section "4.1 test environments: deploy, telemetry, rollback"
agent env-up --commit "$GOOD" --root "$P";     expect "deploy the good commit" 0
check "runs $GOOD with telemetry" ".commit == \"$GOOD\" and .telemetry == true"
URL=$(printf '%s' "$out" | jq -r .url)
assert "the good build answers /price?qty=3" '[ "$(curl -s "$URL/price?qty=3")" = "{\"price\":30}" ]'
OLD_URL=$URL
agent env-up --root "$P";                      expect "deploy HEAD" 0
check "runs HEAD ($HEAD_BAD)" ".commit == \"$HEAD_BAD\""
URL=$(printf '%s' "$out" | jq -r .url)
assert "the old deploy was stopped" '! curl -s -m 2 "$OLD_URL/health" >/dev/null'
code=$(curl -s -o /dev/null -w '%{http_code}' "$URL/price?qty=2")
assert "qty=2 still works on HEAD (that is why the unit test passed)" '[ "$code" = 200 ]'
code=$(curl -s -o /dev/null -w '%{http_code}' "$URL/price?qty=3")
assert "qty=3 fails on HEAD: HTTP $code" '[ "$code" = 500 ]'
for _ in $(seq 50); do ADBOX_AGENT=1 "$BIN" findings --module runtime --root "$P" | jq -e '.count >= 1' >/dev/null && break; sleep 0.1; done

section "4.2 the error is a finding with its trace and the causing commit"
agent findings --module runtime --root "$P"
check "one runtime finding" '.count == 1'
F=$(printf '%s' "$out" | jq '.findings[0]')
ID=$(printf '%s' "$F" | jq -r .id)
out=$F
check "TypeError at src/price.js:4" '.location.path == "src/price.js" and .location.line == 4 and (.title | test("TypeError"))'
check "the trace id and the failing request are kept" '(.data.event.trace_id | length) == 32 and .data.event.method == "GET" and .data.event.target == "/price?qty=3"'
check "the deployed commit is HEAD" ".data.event.commit == \"$HEAD_BAD\""
check "the causing commit is the discount change, not HEAD" ".data.cause.sha == \"$CAUSE\" and .data.cause.subject == \"pricing: volume discounts\""
check "the stack is kept" '.data.event.stacktrace | test("price.js:4")'
agent gate --root "$P";                        expect "the runtime error blocks the release gate" 1
check "blocking: runtime-error" '[.blocking[] | select(.module == "runtime")] | length == 1'
agent env-up --gate --root "$P";               expect "a gated deploy is refused while it is open" 1
check "says why" '.error | test("release gate")'

section "4.3 rollback"
agent env-rollback --root "$P";                expect "rollback" 0
check "back on the previous commit ($GOOD)" ".commit == \"$GOOD\" and .rolled_back_from == \"$HEAD_BAD\""
URL=$(printf '%s' "$out" | jq -r .url)
assert "qty=3 works again after the rollback" '[ "$(curl -s "$URL/price?qty=3")" = "{\"price\":30}" ]'
agent audit --tail 30 --root "$P"
check "deploys and the rollback journalled" '([.entries[] | select(.event == "env.deployed")] | length >= 3) and ([.entries[] | select(.event == "env.rollback")] | length == 1)'

section "4.4 exit criterion: the error becomes a PR with the trace and the causing commit"
agent fix --id "$ID" --dry-run --root "$P"
check "the plan reverts the causing commit" ".plan.steps[0].argv == [\"git\",\"revert\",\"--no-commit\",\"--no-edit\",\"$CAUSE\"] and .plan.files == [\"src/price.js\"]"
agent fix --id "$ID" --pr --root "$P";         expect "adbox fix --pr" 0
check "fixed on a branch, deterministically" '.status == "fixed" and .detail.mode == "deterministic" and .detail.tests.exit == 0'
check "verified by replaying the request against the fix" '.detail.verify.summary | test("HTTP 200, 0 matching")'
check "PR opened (stub gh)" '.pr.url | test("pull")'
BR=$(printf '%s' "$out" | jq -r .branch)
assert "the branch was pushed" 'git -C "$WORK/shop.origin.git" rev-parse --verify -q "refs/heads/$BR" >/dev/null'
TRACE=$(printf '%s' "$F" | jq -r .data.event.trace_id)
assert "the PR body has the trace id" 'grep -q "$TRACE" "$WORK/gh.log"'
assert "the PR body has the causing commit" 'grep -q "${CAUSE:0:12}" "$WORK/gh.log" && grep -q "pricing: volume discounts" "$WORK/gh.log"'
assert "the PR body has the failing request and the stack" 'grep -q "GET /price?qty=3" "$WORK/gh.log" && grep -q "price.js:4" "$WORK/gh.log"'
assert "the fix is the revert: DISCOUNTS gone on the branch" '! git -C "$P" show "$BR:src/price.js" | grep -q DISCOUNTS'
assert "the later feature survives on the branch" 'git -C "$P" show "$BR:server.js" | grep -q /version'
agent findings --module runtime --root "$P"
check "still open on main until merged and verified" '.findings[0].status == "open"'

section "4.5 merged: verify closes it, a redeploy is clean, a recurrence reopens it"
git -C "$P" merge -q --no-edit "$BR"
agent verify --id "$ID" --root "$P";           expect "verify on main closes it (replay clean, tests pass)" 0
check "closed through the ledger" '.verified[0].closed == true'
agent env-up --gate --root "$P";               expect "gated deploy of the fixed main" 0
URL=$(printf '%s' "$out" | jq -r .url)
code=$(curl -s -o /dev/null -w '%{http_code}' "$URL/price?qty=3")
assert "qty=3 works on the fixed deploy (HTTP $code)" '[ "$code" = 200 ]'
sleep 1
agent findings --module runtime --root "$P"
check "no new runtime finding" '.count == 0'
agent env-up --commit "$HEAD_BAD" --root "$P"; expect "redeploy the broken commit" 0
URL=$(printf '%s' "$out" | jq -r .url)
curl -s -o /dev/null "$URL/price?qty=3"
for _ in $(seq 50); do ADBOX_AGENT=1 "$BIN" findings --module runtime --root "$P" | jq -e '.count >= 1' >/dev/null && break; sleep 0.1; done
agent findings --module runtime --root "$P"
check "the same error reopens the same finding" ".count == 1 and .findings[0].id == \"$ID\""

section "4.6 logs, and errors without a request"
LOGS='{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"worker"}},{"key":"deployment.environment","value":{"stringValue":"test"}}]},"scopeLogs":[{"logRecords":[{"severityNumber":17,"body":{"stringValue":"job failed"},"attributes":[{"key":"exception.type","value":{"stringValue":"RangeError"}},{"key":"exception.stacktrace","value":{"stringValue":"RangeError: bad\n    at price (/somewhere/deploy/src/price.js:4:10)"}}]}]}]}]}'
out=$(curl -s -X POST "$PANEL/v1/logs" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$LOGS")
check "an ERROR log record is ingested" '.adbox.errors == 1 and (.adbox.findings | length) == 1'
LID=$(printf '%s' "$out" | jq -r '.adbox.findings[0]')
agent verify --id "$LID" --root "$P";          expect "no request to replay: verify refuses to pass it" 2
check "says so" '.error | test("no request to replay")'

section "4.7 environments stop cleanly"
PID=$(ADBOX_AGENT=1 "$BIN" env-status --root "$P" | jq -r '.environments[0].deploy.pid')
DIR=$(ADBOX_AGENT=1 "$BIN" env-status --root "$P" | jq -r '.environments[0].deploy.dir')
agent env-down --root "$P";                    expect "env down" 0
assert "the app process is gone" '! kill -0 "$PID" 2>/dev/null'
assert "its worktree is removed" '[ ! -d "$DIR" ]'
assert "no worktree left registered" '[ "$(git -C "$P" worktree list | wc -l)" = 1 ]'
serve_stop

summary "stage 4 (delivery)"
