#!/usr/bin/env bash
# Stage 5 (ecosystem). Exit criterion: a third-party module installs and updates without rebuilding
# the platform. The module is built outside the workspace (examples/wasm-todo, wasm32), published to a
# registry with a publisher key, installed, updated and removed while the adbox binary stays byte-identical.
source "$(dirname "$0")/lib.sh"
P=$WORK/eco
REG=$WORK/registry
export ADBOX_PUBLISHER_KEY=$WORK/publisher.key
mkdir -p "$P/src" "$P/test"
cat > "$P/package.json" <<'J'
{ "name": "eco", "version": "1.0.0", "private": true, "scripts": { "test": "node --test" } }
J
cat > "$P/src/cart.js" <<'J'
// TODO: support coupons
function total(items) { return items.reduce((s, i) => s + i.price * i.qty, 0); }
// FIXME(security): prices come from the client
module.exports = { total };
J
cat > "$P/test/cart.test.js" <<'J'
const test = require('node:test'); const assert = require('node:assert');
const { total } = require('../src/cart');
test('total', () => assert.strictEqual(total([{ price: 2, qty: 3 }]), 6));
J
printf 'SECRET=hunter2\n' > "$P/.env"   # gitleaks:allow
git_repo "$P"
human init --root "$P" >/dev/null
human approve --protected --root "$P" >/dev/null
BIN_SHA=$(sha256sum "$BIN" | cut -d' ' -f1)

section "5.1 a module built outside the platform, published with a publisher key"
EX=$REPO/examples/wasm-todo
TGT=$WORK/wasm-target
for v in v1 v2; do
  feat=$([ $v = v2 ] && echo "--features v2" || true)
  (cd "$EX" && CARGO_TARGET_DIR=$TGT/$v cargo build -q --release --target wasm32-unknown-unknown $feat) \
    && cp "$TGT/$v/wasm32-unknown-unknown/release/adbox_todo_module.wasm" "$WORK/todo-$v.wasm"
  assert "example module $v builds for wasm32" '[ -s $WORK/todo-$v.wasm ]'
done
agent module-publish --wasm "$WORK/todo-v1.wasm" --index "$REG";  expect "publish 1.0.0" 0
check "the entry is signed by the publisher key" '.published == "todo-tracker" and .version == "1.0.0" and (.publisher | length) == 64'
PUB=$(printf '%s' "$out" | jq -r .publisher)

section "5.2 install: only from a trusted publisher, and a human signs it"
agent module-add --id todo-tracker --registry "$REG" --root "$P";   expect "untrusted publisher refused" 2
check "the error says a human must trust the key" '.error | test("does not trust")'
cat >> "$P/.adbox/config.toml" <<T

[registry]
url = "$REG"
trusted = ["$PUB"]

[todo-tracker]
probe = ".adbox/approvals.lock"
T
printf '\n[rules.todo-tracker]\nmode = "enforce"\nmin_severity = "high"\n' >> "$P/.adbox/policy.toml"
human approve --protected --root "$P" >/dev/null
agent module-add --id todo-tracker --root "$P";                     expect "install needs a human (exit 3)" 3
check "installed 1.0.0 with its declared permissions" '.installed.version == "1.0.0" and .installed.permissions.paths == ["src/**","lib/**","test/**"]'
agent gate --root "$P";                                             expect "gate waits for the human" 3
check "the new module files are the protected change" '.protected.changed | any(test("modules.lock")) and any(test("modules/todo-tracker/module.wasm"))'
human approve --protected --root "$P";                              expect "human signs the install" 0
agent modules --root "$P"
check "listed as a wasm module, enabled" '.modules[] | select(.manifest.id == "todo-tracker") | .kind == "wasm" and .enabled'

section "5.3 it runs, inside the host's limits"
agent scan --module todo-tracker --root "$P";                       expect "scan with the third-party module" 0
agent findings --module todo-tracker --root "$P"
check "TODO found, as todo-tracker" '[.findings[] | select(.rule == "todo" and .location.path == "src/cart.js")] | length == 1'
check "the probe of .adbox/approvals.lock was denied by the host" '.findings[] | select(.title == "probe .adbox/approvals.lock") | .message == "denied"'
check "1.0.0 knows no security rule" '[.findings[] | select(.rule == "fixme-security")] | length == 0'
agent gate --root "$P";                                             expect "low findings do not block" 0
for probe in .env ../../etc/passwd src/../.git/config; do
  sed -i "s|^probe = .*|probe = \"$probe\"|" "$P/.adbox/config.toml"
  human approve --protected --root "$P" >/dev/null
  agent scan --module todo-tracker --root "$P" >/dev/null
  agent findings --module todo-tracker --root "$P"
  check "probe $probe denied" ".findings[] | select(.title == \"probe $probe\") | .message == \"denied\""
done

section "5.4 update to a newer signed version, no rebuild"
agent module-publish --wasm "$WORK/todo-v2.wasm" --index "$REG";  expect "publish 1.1.0" 0
agent module-search --root "$P";                                    expect "search the registry" 0
check "both versions listed, publisher trusted, 1.0.0 installed" '[.modules[] | select(.id == "todo-tracker")] | length == 2 and all(.trusted) and all(.installed == "1.0.0")'
agent module-update --root "$P";                                    expect "update needs a human (exit 3)" 3
check "updated 1.0.0 -> 1.1.0" '.updated[0].previous == "1.0.0" and .updated[0].version == "1.1.0"'
human approve --protected --root "$P" >/dev/null
agent scan --module todo-tracker --root "$P";                       expect "scan with 1.1.0" 0
agent gate --root "$P";                                             expect "the new security rule blocks" 1
check "blocked by fixme-security in src/cart.js" '.blocking | any(.module == "todo-tracker" and .rule == "fixme-security")'
agent module-update --root "$P";                                    expect "already current: nothing to sign" 0
assert "adbox binary unchanged through publish, install and update" '[ "$(sha256sum $BIN | cut -d" " -f1)" = "$BIN_SHA" ]'

section "5.5 tampering is caught"
cp "$P/.adbox/modules/todo-tracker/module.wasm" "$WORK/good.wasm"
cp "$WORK/todo-v1.wasm" "$P/.adbox/modules/todo-tracker/module.wasm"
agent modules --root "$P"
check "a swapped binary is not loaded" '.errors | any(test("todo-tracker: module.wasm changed"))'
agent gate --root "$P";                                             expect "gate hands it to a human" 3
cp "$WORK/good.wasm" "$P/.adbox/modules/todo-tracker/module.wasm"
agent gate --root "$P";                                             expect "restored: blocked again by the finding" 1
cp "$REG/index.json" "$WORK/index.bak"
jq '(.modules[] | select(.version == "1.1.0") | .signature) |= ((if .[0:1] == "0" then "1" else "0" end) + .[1:])' "$WORK/index.bak" > "$REG/index.json"
agent module-add --id todo-tracker --root "$P";                     expect "a bad signature is refused" 2
check "error names the signature" '.error | test("signature")'
cp "$WORK/index.bak" "$REG/index.json"
printf 'garbage' >> "$REG/todo-tracker-1.1.0.wasm"
agent module-add --id todo-tracker --root "$P";                     expect "a changed binary in the registry is refused" 2
check "error names the hash" '.error | test("sha256")'

section "5.6 remove"
agent module-remove --id todo-tracker --root "$P";                  expect "remove needs a human (exit 3)" 3
human approve --protected --root "$P" >/dev/null
agent modules --root "$P"
check "gone from the module list" '[.modules[] | select(.manifest.id == "todo-tracker")] | length == 0'
agent gate --root "$P";                                             expect "its findings no longer count" 0
assert "adbox binary still unchanged" '[ "$(sha256sum $BIN | cut -d" " -f1)" = "$BIN_SHA" ]'


# ---------------------------------------------------------------- built-in modules of phase 5
C=$WORK/health
mkdir -p "$C/src/ui" "$C/src/db" "$C/src/api" "$C/test" "$C/docs/adr"
cat > "$C/package.json" <<'J'
{ "name": "health", "version": "1.0.0", "private": true, "scripts": { "test": "node --test" } }
J
cat > "$C/src/db/conn.js" <<'J'
module.exports = { query: (q) => [q] };
J
cat > "$C/src/api/orders.js" <<'J'
const db = require('../db/conn');
function orders(user) { return db.query('orders:' + user); }
module.exports = { orders };
J
cat > "$C/src/ui/page.js" <<'J'
import db from '../db/conn';
// TODO: paginate
export function render(rows) { return rows.map(String).join(','); }
J
cat > "$C/src/price.js" <<'J'
function price(item, user, day) {
  let p = item.base;
  if (user.vip && day === 6) p *= 0.8;
  else if (user.vip) p *= 0.9;
  if (item.sale || user.staff) p *= 0.95;
  for (const c of item.coupons || []) { if (c.valid && c.minimum <= p) p -= c.amount; }
  while (p < 0) { p += 1; }
  switch (item.kind) { case 'a': p += 1; break; case 'b': p += 2; break; case 'c': p += 3; break; }
  return user.country === 'FR' ? p * 1.2 : user.country === 'DE' ? p * 1.19 : p;
}
function load(path) {
  try { return require(path); } catch (e) {}
}
module.exports = { price, load };
J
for f in a b; do cat > "$C/src/report_$f.js" <<'J'
function report(rows) {
  const out = [];
  for (const r of rows) {
    const total = r.qty * r.price;
    const tax = Math.round(total * 0.2);
    const line = `${r.name};${r.qty};${total};${tax}`;
    out.push(line);
    console.log('line', line);
  }
  return out.join('\n');
}
module.exports = { report };
J
done
cat > "$C/test/price.test.js" <<'J'
const test = require('node:test'); const assert = require('node:assert');
const { price } = require('../src/price');
test('vip saturday', () => assert.strictEqual(price({ base: 100, kind: 'x' }, { vip: true }, 6), 80));
J
cat > "$C/docs/adr/0001-layers.md" <<'J'
# 1. UI goes through the API layer

## Status

Accepted
J
cat > "$C/docs/adr/0002-cache.md" <<'J'
# 2. Cache prices

Maybe later.
J
printf '# Agent notes\nRun npm test before you finish.\n' > "$C/AGENTS.md"
git_repo "$C"
human init --root "$C" >/dev/null
cat >> "$C/.adbox/config.toml" <<'T'

[code-health]
max_complexity = 10
duplicate_lines = 6

[[code-health.forbid]]
from = "src/ui/**"
to = "src/db/**"
reason = "ADR 1: UI goes through src/api"
T
human approve --protected --root "$C" >/dev/null

section "5.7 code health"
agent module --enable code-health --enable project-memory --root "$C";  expect "enabling is a protected change" 3
human approve --protected --root "$C" >/dev/null
agent scan --module code-health --root "$C";                       expect "scan" 0
agent findings --module code-health --root "$C"
check "complexity of price() over 10" '.findings | any(.rule == "complexity" and .data.function == "price" and .location.path == "src/price.js")'
check "the empty catch in load()" '.findings | any(.rule == "swallowed-error" and .location.path == "src/price.js" and .location.line == 12)'
check "report_a and report_b duplicate each other" '.findings | any(.rule == "duplication" and (.data.places | length) == 2)'
check "the UI imports the DB: architecture, high" '.findings | any(.rule == "architecture" and .severity == "high" and .location.path == "src/ui/page.js" and .location.line == 1)'
check "the API layer may import the DB: no finding there" '[.findings[] | select(.rule == "architecture" and .location.path == "src/api/orders.js")] | length == 0'
check "TODO in the debt register (info)" '.findings | any(.rule == "debt" and .severity == "info" and (.title | test("paginate")))'
agent gate --root "$C";                                            expect "only the architecture rule blocks" 1
check "one blocking finding, the import" '(.blocking | length) == 1 and .blocking[0].rule == "architecture"'
ARCH=$(printf '%s' "$out" | jq -r '.blocking[0].id')
sed -i "s|import db from '../db/conn';|import { orders } from '../api/orders';|" "$C/src/ui/page.js"
git -C "$C" commit -qam "ui: go through the api"
agent verify --id "$ARCH" --root "$C";                             expect "verify closes it after the fix" 0
agent gate --root "$C";                                            expect "gate passes (the rest is shadow)" 0
# ratchet: only files changed since the base count
sed -i "s|^max_complexity = 10|max_complexity = 10\nnew_only = true|" "$C/.adbox/config.toml"
sed -i "s|^\[project\]|[project]\nbase = \"$(git -C "$C" rev-parse HEAD)\"|" "$C/.adbox/config.toml"
human approve --protected --root "$C" >/dev/null
cp "$C/src/report_a.js" "$C/src/report_c.js"
agent scan --module code-health --root "$C";                       expect "scan with new_only" 0
check "old code is out of scope now" '.scan["code-health"].merge.not_seen | length > 0'
agent findings --module code-health --root "$C"
check "the new copy is caught" '.findings | any(.rule == "duplication" and (.data.places | any(test("report_c"))))'
rm "$C/src/report_c.js"

section "5.8 project memory: lessons from closed findings"
agent findings --module code-health --all --root "$C"
SW=$(printf '%s' "$out" | jq -r '[.findings[] | select(.rule == "swallowed-error")][0].id')
agent memory-learn --id "$SW" --root "$C";                          expect "a lesson needs a pattern or a test" 2
agent memory-learn --id "$SW" --pattern 'catch\s*\([^)]*\)\s*\{\s*\}' --paths 'src/**' --message "never swallow errors: log or rethrow" --root "$C"
expect "the agent may draft a lesson; a human signs it" 3
check "drafted as L-1 from the finding" '.lesson.id == "L-1" and .lesson.from == "'"$SW"'"'
agent gate --root "$C";                                            expect "unsigned lesson: the gate waits" 3
human approve --protected --root "$C" >/dev/null
agent memory-learn --id "$SW" --test "node --test" --message "VIP Saturday price stays 80" --root "$C" >/dev/null
human approve --protected --root "$C" >/dev/null
agent scan --module project-memory --root "$C";                     expect "scan" 0
agent findings --module project-memory --root "$C"
check "the old empty catch breaks lesson L-1 (high)" '.findings | any(.rule == "lesson-violated" and .severity == "high" and .location.path == "src/price.js")'
check "AGENTS.md does not carry the memory yet" '.findings | any(.rule == "instructions-stale" and .location.path == "AGENTS.md")'
check "ADR 2 has no status" '.findings | any(.rule == "adr-status" and .location.path == "docs/adr/0002-cache.md")'
check "the passing regression test raises nothing" '[.findings[] | select(.rule == "lesson-test-failed")] | length == 0'
agent memory --write --root "$C";                                   expect "write the memory block" 0
assert "AGENTS.md keeps its text and gains the block" 'grep -q "Run npm test" $C/AGENTS.md && grep -q "adbox:memory" $C/AGENTS.md && grep -q "L-1" $C/AGENTS.md && grep -q "UI goes through the API layer (Accepted)" $C/AGENTS.md'
STALE=$(printf '%s' "$(ADBOX_AGENT=1 $BIN findings --module project-memory --root $C)" | jq -r '.findings[] | select(.rule == "instructions-stale") | .id')
agent verify --id "$STALE" --root "$C";                            expect "verify closes the stale-instructions finding" 0
sed -i 's|  try { return require(path); } catch (e) {}|  try { return require(path); } catch (e) { console.error(e); throw e; }|' "$C/src/price.js"
sed -i 's|if (user.vip \&\& day === 6) p \*= 0.8;|if (user.vip \&\& day === 6) p *= 0.85;|' "$C/src/price.js"
git -C "$C" commit -qam "price: fix catch, tweak vip"
agent scan --module project-memory --root "$C" >/dev/null
agent findings --module project-memory --root "$C"
check "the broken price is caught by lesson L-2's test" '.findings | any(.rule == "lesson-test-failed" and (.message | test("VIP Saturday")))'
agent gate --root "$C";                                            expect "a broken lesson blocks" 1
sed -i 's|p \*= 0.85;|p *= 0.8;|' "$C/src/price.js"; git -C "$C" commit -qam "price: restore"
agent verify --all --root "$C" >/dev/null
agent gate --root "$C";                                            expect "lessons hold again: gate passes" 0
printf 'function f() { try { g(); } catch (err) {} }\n' > "$C/src/new.js"
agent scan --module project-memory --root "$C" >/dev/null
agent gate --root "$C";                                            expect "the mistake returns in new code: blocked by the lesson" 1
check "named as lesson L-1" '.blocking | any(.rule == "lesson-violated" and (.title | test("L-1")))'
printf '# conventions\n- money in integer cents\n' > "$C/.adbox/memory/conventions.md"
human approve --protected --root "$C" >/dev/null
agent scan --module project-memory --root "$C" >/dev/null
agent findings --module project-memory --root "$C"
check "a new convention makes AGENTS.md stale again" '.findings | any(.rule == "instructions-stale")'
agent memory --write --root "$C"
check "written to AGENTS.md" '.written == ["AGENTS.md"]'
assert "the convention is in AGENTS.md" 'grep -q "integer cents" $C/AGENTS.md'

printf '\n== stage 5 (ecosystem): %d passed, %d failed ==\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
