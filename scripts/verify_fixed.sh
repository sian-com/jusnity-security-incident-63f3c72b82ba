#!/usr/bin/env bash
# solution（多層修正済み）を層ごとに独立して検証する。1層でも修正を戻すと、その層の検査で失敗する。
# 127.0.0.1 の自分のラボだけを相手にする。第三者のシステムには実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23540}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"

pg() {
  docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U postgres -d lab_portal -t -A -q "$@"
}

# [4] で一時的に崩した設定・RLS を、途中で失敗しても元の状態へ戻す
restore_forced() {
  if [[ -f "$TMP_DIR/forced_state" ]]; then
    local had_check rls force
    read -r had_check rls force < "$TMP_DIR/forced_state"
    local sql="UPDATE admin_view_settings SET setting_value = 'own_org' WHERE setting_key = 'org_admin_view_scope';"
    if [[ "$had_check" == "1" ]]; then
      sql="${sql} ALTER TABLE admin_view_settings DROP CONSTRAINT IF EXISTS org_admin_scope_must_be_own_org; ALTER TABLE admin_view_settings ADD CONSTRAINT org_admin_scope_must_be_own_org CHECK (setting_key <> 'org_admin_view_scope' OR setting_value = 'own_org');"
    fi
    if [[ "$rls" == "t" ]]; then
      sql="${sql} ALTER TABLE coverage_contracts ENABLE ROW LEVEL SECURITY;"
    fi
    if [[ "$force" == "t" ]]; then
      sql="${sql} ALTER TABLE coverage_contracts FORCE ROW LEVEL SECURITY;"
    fi
    pg -c "$sql" >/dev/null
    rm -f "$TMP_DIR/forced_state"
  fi
}
cleanup() {
  restore_forced || echo "WARN: could not restore forced settings; run 'docker compose down -v' and start again" >&2
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# 認証付き GET。ステータスコードを標準出力に返し、本文を $TMP_DIR/<name>.json、ヘッダを <name>.hdr に保存する
get_auth() {
  if [[ $# -ne 3 ]]; then echo "get_auth needs 3 args, got $#" >&2; return 2; fi
  curl -sS -D "$TMP_DIR/$1.hdr" -o "$TMP_DIR/$1.json" -w '%{http_code}' -m 5 \
    -H "Authorization: Bearer $2" "${BASE_URL}$3"
}
expect_code() {
  if [[ $# -ne 3 ]]; then echo "expect_code needs 3 args, got $#" >&2; exit 1; fi
  if [[ "$2" != "$3" ]]; then
    echo "FAIL: $1 expected HTTP $3, got $2" >&2
    exit 1
  fi
}
expect_body() {
  python3 - "$TMP_DIR/$1.json" "$2" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d != json.loads(sys.argv[2]):
    sys.exit(f"FAIL: unexpected body {d} != {sys.argv[2]}")
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-shared-portal-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-shared-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(pg -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read access_audit_logs as postgres: ${start_max_id}" >&2
  exit 1
fi

echo "=== [1] Layer 1 (setting): scope is own_org, DB rejects all_orgs, app role cannot change settings ==="
scope_val="$(pg -c "SELECT setting_value FROM admin_view_settings WHERE setting_key = 'org_admin_view_scope';")"
if [[ "$scope_val" != "own_org" ]]; then
  echo "FAIL: org_admin_view_scope expected own_org, got '${scope_val}'" >&2
  exit 1
fi
for val in all_orgs ALL_ORGS other_org ""; do
  probe="$(pg -c "DO \$\$ BEGIN BEGIN UPDATE admin_view_settings SET setting_value = '${val}' WHERE setting_key = 'org_admin_view_scope'; RAISE EXCEPTION USING ERRCODE = 'LB001'; EXCEPTION WHEN SQLSTATE 'LB001' THEN RAISE NOTICE 'GUARD_MISSING'; WHEN OTHERS THEN RAISE NOTICE 'GUARD_REJECTED %', SQLSTATE; END; END \$\$;" 2>&1)"
  if [[ "$probe" != *"GUARD_REJECTED 23514"* ]]; then
    echo "FAIL: DB guard did not reject org_admin_view_scope='${val}' with check_violation: ${probe}" >&2
    exit 1
  fi
done
# 正常系：別の設定キーは制約に関係なく保存できる（制約が設定表全体を壊していない）
probe_ok="$(pg -c "DO \$\$ BEGIN BEGIN INSERT INTO admin_view_settings (setting_key, setting_value) VALUES ('demo_unrelated_key', 'all_orgs'); RAISE EXCEPTION USING ERRCODE = 'LB001'; EXCEPTION WHEN SQLSTATE 'LB001' THEN RAISE NOTICE 'UNRELATED_OK'; WHEN OTHERS THEN RAISE NOTICE 'UNRELATED_REJECTED %', SQLSTATE; END; END \$\$;" 2>&1)"
if [[ "$probe_ok" != *"UNRELATED_OK"* ]]; then
  echo "FAIL: unrelated setting key should still be writable by operators: ${probe_ok}" >&2
  exit 1
fi
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in [
        ("update_setting", "UPDATE admin_view_settings SET setting_value = 'all_orgs' WHERE setting_key = 'org_admin_view_scope'"),
        ("insert_setting", "INSERT INTO admin_view_settings (setting_key, setting_value) VALUES ('x', 'y')"),
        ("delete_setting", "DELETE FROM admin_view_settings"),
    ]:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("rollback")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
        except RuntimeError:
            sys.exit(f"FAIL: app role could {label}")
PY
echo "PASS [1]: setting is own_org; all_orgs/ALL_ORGS/other_org/'' rejected with 23514; app role cannot write settings (42501)."

echo "=== [2] Layer 2 (app boundary): org admins see only their own organization ==="
expect_code "east list" "$(get_auth east_list tok_admin_east /api/admin/contracts)" 200
expect_code "west list" "$(get_auth west_list tok_admin_west /api/admin/contracts)" 200
expect_code "east CT-1001" "$(get_auth east_1001 tok_admin_east /api/admin/contracts/CT-1001)" 200
for spec in "tok_admin_east:CT-2001" "tok_admin_east:CT-3001" "tok_admin_east:CT-9999" "tok_admin_west:CT-1001"; do
  tok="${spec%%:*}"
  ct="${spec#*:}"
  code="$(get_auth deny "$tok" "/api/admin/contracts/${ct}")"
  expect_code "${tok} ${ct}" "$code" 404
  expect_body deny '{"detail": "not_found"}'
done
code="$(curl -sS -o "$TMP_DIR/unauth.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/admin/contracts")"
expect_code "no token list" "$code" 401
expect_body unauth '{"detail": "authentication_required"}'
code="$(get_auth unauth invalid_token_xyz /api/admin/contracts/CT-1001)"
expect_code "invalid token detail" "$code" 401
expect_body unauth '{"detail": "authentication_required"}'
oa_code="$(curl -sS -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
expect_code "openapi.json" "$oa_code" 404

python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for name in ("east_list", "east_1001"):
    if "cache-control: no-store" not in (d / f"{name}.hdr").read_text(encoding="utf-8").lower():
        sys.exit(f"FAIL: missing Cache-Control: no-store on {name}")
keys = {"org_code", "contract_code", "holder_name", "insured_name", "birth_date", "address", "email", "phone", "plan_name"}
markers = {
    "ORG-EAST": ["山田 太郎", "佐藤 一郎", "taro.yamada@example.invalid", "CT-1001", "CT-1002"],
    "ORG-WEST": ["鈴木 次郎", "鈴木 美咲", "高橋 健太", "jiro.suzuki@example.invalid", "090-0000-0021", "東京都サンプル区西", "CT-2001", "CT-2002"],
    "ORG-SOUTH": ["田中 結衣", "yui.tanaka@example.invalid", "090-0000-0031", "東京都サンプル区南", "CT-3001"],
}
for name, org, codes in (("east_list", "ORG-EAST", ["CT-1001", "CT-1002"]), ("west_list", "ORG-WEST", ["CT-2001", "CT-2002"])):
    raw = (d / f"{name}.json").read_text(encoding="utf-8")
    obj = json.loads(raw)
    if obj.get("org_code") != org or obj.get("view_scope") != "own_org" or obj.get("count") != 2:
        sys.exit(f"FAIL: {name} header mismatch {obj.get('org_code')} {obj.get('view_scope')} {obj.get('count')}")
    if [x.get("contract_code") for x in obj["items"]] != codes:
        sys.exit(f"FAIL: {name} codes {[x.get('contract_code') for x in obj['items']]} != {codes}")
    for x in obj["items"]:
        if set(x) != keys or x["org_code"] != org:
            sys.exit(f"FAIL: {name} item shape/org mismatch {x}")
    for other, ms in markers.items():
        if other != org:
            leaked = [m for m in ms if m in raw]
            if leaked:
                sys.exit(f"FAIL: {name} leaked other-organization markers {leaked}")
det = json.loads((d / "east_1001.json").read_text(encoding="utf-8"))["item"]
if det.get("holder_name") != "山田 太郎" or det.get("org_code") != "ORG-EAST":
    sys.exit(f"FAIL: own detail CT-1001 mismatch {det}")
PY
echo "PASS [2]: own-org list/detail OK; other-org & unknown contracts -> identical 404; no/invalid token -> 401; no-store; openapi hidden."

echo "=== [3] Layer 3 (DB isolation): non-superuser, RLS per organization, least privilege, network ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

def orgs(conn, org=None):
    with conn.transaction():
        if org is not None:
            conn.execute("SELECT set_config('app.current_org_id', %s, true)", (str(org),))
        return [r[0] for r in conn.execute("SELECT DISTINCT org_id FROM coverage_contracts ORDER BY 1").fetchall()]

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    sup, bypass = conn.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
    if sup is not False or bypass is not False:
        sys.exit(f"FAIL: app role rolsuper={sup} rolbypassrls={bypass}")
    if orgs(conn) != []:
        sys.exit(f"FAIL: rows readable without org context: {orgs(conn)}")
    for org in (1, 2, 3):
        got = orgs(conn, org)
        if got != [org]:
            sys.exit(f"FAIL: org context {org} returned orgs {got}")
    for label, sql in [
        ("insert_contract", "INSERT INTO coverage_contracts (contract_id, org_id, contract_code, holder_name, insured_name, birth_date, address, email, phone, plan_name) VALUES (999, 1, 'CT-9999', 'x', 'x', '2000-01-01', 'x', 'x', 'x', 'x')"),
        ("update_contract", "UPDATE coverage_contracts SET org_id = 1"),
        ("delete_contract", "DELETE FROM coverage_contracts"),
        ("disable_rls", "ALTER TABLE coverage_contracts DISABLE ROW LEVEL SECURITY"),
        ("set_role_postgres", "SET ROLE postgres"),
        ("read_admin_display_name", "SELECT display_name FROM portal_admins LIMIT 1"),
        ("create_table", "CREATE TABLE public.lab_probe (x int)"),
    ]:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("rollback")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
        except RuntimeError:
            sys.exit(f"FAIL: app role could {label}")
print("PASS [3a]: app role is not superuser/bypassrls; no rows without org context; each context sees only its org; 7 privileged operations denied (42501).")
PY

python3 - "$(docker compose ps -q api)" "$(docker compose ps -q db)" "$(docker compose ps -q gateway)" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
if not (api_cid and db_cid and gw_cid):
    sys.exit("FAIL: container ids missing")
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
if any(ports(api_cid).values()) or any(ports(db_cid).values()):
    sys.exit(f"FAIL: api/db publish host ports: {ports(api_cid)} {ports(db_cid)}")
gw = ports(gw_cid).get("8080/tcp") or []
if len(gw) != 1 or gw[0].get("HostIp") != "127.0.0.1" or gw[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {ports(gw_cid)}")
nets = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", db_cid], text=True))
for name in nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", name], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db is attached to non-internal network {name}")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [3b]: only gateway on 127.0.0.1:${PORT}; db only on internal network; api PID 1 uid=${pid1_uid}."

echo "=== [4] Layer 2 independence: force setting=all_orgs and RLS off, app must still stay in its own org ==="
had_check="$(pg -c "SELECT count(*) FROM pg_constraint WHERE conname = 'org_admin_scope_must_be_own_org';")"
rls_state="$(pg -c "SELECT relrowsecurity || ' ' || relforcerowsecurity FROM pg_class WHERE relname = 'coverage_contracts' AND relnamespace = 'public'::regnamespace;")"
rls_state="${rls_state//true/t}"
rls_state="${rls_state//false/f}"
echo "${had_check} ${rls_state}" > "$TMP_DIR/forced_state"
forced="$(pg -c "ALTER TABLE admin_view_settings DROP CONSTRAINT IF EXISTS org_admin_scope_must_be_own_org; ALTER TABLE coverage_contracts NO FORCE ROW LEVEL SECURITY; ALTER TABLE coverage_contracts DISABLE ROW LEVEL SECURITY; UPDATE admin_view_settings SET setting_value = 'all_orgs' WHERE setting_key = 'org_admin_view_scope' RETURNING setting_value;")"
if ! printf '%s\n' "$forced" | grep -qx 'all_orgs'; then
  echo "FAIL: could not force org_admin_view_scope=all_orgs: ${forced}" >&2
  exit 1
fi
raw_orgs="$(docker compose exec -T api python3 -c '
import os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    print([r[0] for r in conn.execute("SELECT DISTINCT org_id FROM coverage_contracts ORDER BY 1").fetchall()])
')"
if [[ "$raw_orgs" != "[1, 2, 3]" ]]; then
  echo "FAIL: forcing RLS off did not take effect (raw orgs=${raw_orgs}); independence check would be meaningless" >&2
  exit 1
fi
expect_code "forced east list" "$(get_auth f_east tok_admin_east /api/admin/contracts)" 200
expect_code "forced east CT-2001" "$(get_auth f_deny tok_admin_east /api/admin/contracts/CT-2001)" 404
expect_body f_deny '{"detail": "not_found"}'
expect_code "forced south list" "$(get_auth f_south tok_admin_south /api/admin/contracts)" 200
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for name, org, codes in (("f_east", "ORG-EAST", ["CT-1001", "CT-1002"]), ("f_south", "ORG-SOUTH", ["CT-3001"])):
    obj = json.loads((d / f"{name}.json").read_text(encoding="utf-8"))
    got = [x.get("contract_code") for x in obj.get("items", [])]
    if got != codes or obj.get("view_scope") != "own_org" or any(x.get("org_code") != org for x in obj["items"]):
        sys.exit(f"FAIL: {name} under forced all_orgs returned {got} scope={obj.get('view_scope')}")
PY
restore_forced
if [[ "$(pg -c "SELECT setting_value FROM admin_view_settings WHERE setting_key = 'org_admin_view_scope';")" != "own_org" ]]; then
  echo "FAIL: setting was not restored" >&2
  exit 1
fi
echo "PASS [4]: even with setting=all_orgs and RLS disabled, the app returned only the admin's own organization."

echo "=== [5] Layer 4 (audit): exact 1-to-1 audit rows without PII/tokens; app role cannot read or tamper ==="
pg -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_admin_id, actor_org_id, endpoint_kind, target_ref, decision, returned_count FROM access_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" > "$TMP_DIR/audits.json"
python3 - "$TMP_DIR/audits.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
L, D = "admin_contract_list", "admin_contract_detail"
deny = "denied_not_found_or_other_org"
expected = [
    (11, 1, L, "contracts:own_org", "allowed", 2),
    (21, 2, L, "contracts:own_org", "allowed", 2),
    (11, 1, D, "contract:CT-1001", "allowed", 1),
    (11, 1, D, "contract:CT-2001", deny, 0),
    (11, 1, D, "contract:CT-3001", deny, 0),
    (11, 1, D, "contract:CT-9999", deny, 0),
    (21, 2, D, "contract:CT-1001", deny, 0),
    (None, None, L, "contracts:own_org", "denied_unauthenticated", 0),
    (None, None, D, "contract:CT-1001", "denied_unauthenticated", 0),
    (11, 1, L, "contracts:own_org", "allowed", 2),
    (11, 1, D, "contract:CT-2001", deny, 0),
    (31, 3, L, "contracts:own_org", "allowed", 1),
]
actual = [(r["actor_admin_id"], r["actor_org_id"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("山田", "佐藤", "鈴木", "高橋", "田中", "東京都サンプル区", "@example.invalid", "090-0000", "1980-04-01", "tok_", "invalid_token"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' found in access_audit_logs")
print(f"PASS [5a]: all {len(actual)} requests recorded 1-to-1 (allowed and denied) with no PII or token.")
PY
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in [
        ("select_audit", "SELECT * FROM access_audit_logs LIMIT 1"),
        ("update_audit", "UPDATE access_audit_logs SET decision = 'allowed'"),
        ("delete_audit", "DELETE FROM access_audit_logs"),
        ("truncate_audit", "TRUNCATE access_audit_logs"),
    ]:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("rollback")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
        except RuntimeError:
            sys.exit(f"FAIL: app role could {label}")
print("PASS [5b]: app role cannot select/update/delete/truncate access_audit_logs (append-only, 42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
