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

printf '\n== stage 5 (ecosystem): %d passed, %d failed ==\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
