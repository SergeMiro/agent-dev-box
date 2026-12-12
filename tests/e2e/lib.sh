# Shared helpers for the end-to-end stage tests. Sourced, not executed.
set -u
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BIN=${ADBOX_BIN:-$REPO/target/debug/adbox}
WORK=${WORK:-$(mktemp -d /tmp/adbox-e2e.XXXXXX)}
export ADBOX_KEY_DIR=$WORK/keys          # the "human" key lives here, never in ~/.config during tests
mkdir -p "$WORK/bin"
PASS=0
FAIL=0
FAILED=()

section() { printf '\n== %s ==\n' "$1"; }
ok() { printf '  ok   %s\n' "$1"; PASS=$((PASS + 1)); }
bad() {
  printf '  FAIL %s\n' "$1"
  printf '%s\n' "$2" | head -25 | sed 's/^/       /'
  FAIL=$((FAIL + 1)); FAILED+=("$1")
}

AGENT_VARS=(ADBOX_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED
  CODEX_THREAD_ID OPENCODE OPENCODE_SESSION_ID GEMINI_CLI CURSOR_AGENT)

# Run adbox as an agent would (agent env var set, no terminal).
agent() { out=$(ADBOX_AGENT=1 "$BIN" "$@" 2>"$WORK/stderr" </dev/null); rc=$?; }

# Run adbox as a human: no agent variables, a real pseudo-terminal (util-linux `script`).
human() {
  local unset=() v cmd
  for v in "${AGENT_VARS[@]}"; do unset+=(-u "$v"); done
  cmd=$(printf '%q ' "$BIN" "$@")
  out=$(env "${unset[@]}" script -qec "$cmd" /dev/null </dev/null | tr -d '\r'); rc=${PIPESTATUS[0]}
}

# Pipe hook JSON into `adbox hook <kind>` as the agent's harness would.
hook() { out=$(printf '%s' "$2" | ADBOX_AGENT=1 "$BIN" hook "$1" 2>"$WORK/stderr"); rc=$?; }

expect() { if [ "$rc" = "$2" ]; then ok "$1 (exit $rc)"; else bad "$1: exit $rc, expected $2" "$out$(printf '\n'; cat "$WORK/stderr" 2>/dev/null)"; fi; }
check() { if printf '%s' "$out" | jq -e "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1  [jq: $2]" "$out"; fi; }
assert() { if eval "$2"; then ok "$1"; else bad "$1" "condition: $2"; fi; }

git_repo() {
  git -C "$1" init -q -b main
  git -C "$1" config user.email e2e@adbox.invalid
  git -C "$1" config user.name adbox-e2e
  git -C "$1" config commit.gpgsign false
  git -C "$1" add -A
  git -C "$1" commit -qm "initial"
}

# Vulnerable fixtures, generated at test time so the repository never ships vulnerable lockfiles.
mk_node() {
  mkdir -p "$1/test"
  cat > "$1/package.json" <<'J'
{
  "name": "demo-node",
  "version": "1.0.0",
  "private": true,
  "scripts": { "test": "node --test" },
  "dependencies": { "lodash": "^4.17.20" }
}
J
  cat > "$1/test/basic.test.js" <<'J'
const test = require('node:test');
const assert = require('node:assert');
const _ = require('lodash');
test('chunk', () => {
  assert.deepStrictEqual(_.chunk([1, 2, 3], 2), [[1, 2], [3]]);
  assert.strictEqual(_.isEmpty({}), true);
});
J
  printf 'node_modules/\n' > "$1/.gitignore"
  (cd "$1" && npm install --no-audit --no-fund --silent lodash@4.17.20 --save-exact=false >/dev/null 2>&1)
  # keep the declared range but lock 4.17.20
  node -e "const f='$1/package.json';const p=require(f);p.dependencies.lodash='^4.17.20';require('fs').writeFileSync(f, JSON.stringify(p,null,2)+'\n')"
  git_repo "$1"
}

mk_rust() {
  mkdir -p "$1/src"
  printf '[package]\nname = "demo-rust"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nsmallvec = "1.6"\n' > "$1/Cargo.toml"
  cat > "$1/src/lib.rs" <<'R'
use smallvec::SmallVec;
pub fn three() -> usize {
    let v: SmallVec<[u8; 4]> = SmallVec::from_slice(&[1, 2, 3]);
    v.len()
}
#[cfg(test)]
mod tests {
    #[test]
    fn three() {
        assert_eq!(super::three(), 3);
    }
}
R
  printf 'target/\n' > "$1/.gitignore"
  (cd "$1" && cargo generate-lockfile -q && cargo update -q -p smallvec --precise 1.6.0) 2>/dev/null
  git_repo "$1"
}

mk_python() {
  mkdir -p "$1/tests"
  printf 'requests==2.19.0\n' > "$1/requirements.txt"
  printf 'def slug(s):\n    return s.strip().lower().replace(" ", "-")\n' > "$1/app.py"
  printf 'import unittest\nfrom app import slug\n\nclass T(unittest.TestCase):\n    def test_slug(self):\n        self.assertEqual(slug(" A b "), "a-b")\n' > "$1/tests/test_app.py"
  touch "$1/tests/__init__.py"
  printf '__pycache__/\n' > "$1/.gitignore"
  git_repo "$1"
}

# Stub `gh` so `fix --pr` can be exercised without creating real pull requests.
cat > "$WORK/bin/gh" <<GHSTUB
#!/bin/sh
echo "\$@" >> "$WORK/gh.log"
echo "https://github.com/example/demo/pull/1"
GHSTUB
chmod +x "$WORK/bin/gh"

summary() {
  printf '\n== %s: %d passed, %d failed ==\n' "$1" "$PASS" "$FAIL"
  for f in "${FAILED[@]+"${FAILED[@]}"}"; do printf '   - %s\n' "$f"; done
  [ "$FAIL" -eq 0 ]
}

# Web panel: start `adbox serve` on a free port in the background, read the URL it prints.
serve_start() { # serve_start <project>
  ADBOX_AGENT=1 "$BIN" serve --port 0 --root "$1" > "$WORK/serve.out" 2>"$WORK/serve.err" &
  SERVE_PID=$!
  for _ in $(seq 1 50); do [ -s "$WORK/serve.out" ] && break; sleep 0.1; done
  PANEL_URL=$(jq -r .url "$WORK/serve.out"); PANEL_PORT=$(jq -r .port "$WORK/serve.out")
  PANEL_TOKEN=${PANEL_URL##*#token=}; PANEL=http://127.0.0.1:$PANEL_PORT
}
serve_stop() { kill "$SERVE_PID" 2>/dev/null; wait "$SERVE_PID" 2>/dev/null; true; }
# api <command> [json-body] [extra curl args...] -> $out (body), $rc (HTTP status)
api() {
  local cmd=$1 body='{}'; [ $# -ge 2 ] && body=$2; shift; [ $# -gt 0 ] && shift
  rc=$(curl -s -o "$WORK/api.body" -w '%{http_code}' -X POST "$PANEL/api/$cmd" \
    -H "Authorization: Bearer $PANEL_TOKEN" -H 'Content-Type: application/json' --data "$body" "$@")
  out=$(cat "$WORK/api.body")
}
