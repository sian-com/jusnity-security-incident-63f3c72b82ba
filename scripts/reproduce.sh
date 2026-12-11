#!/usr/bin/env bash
# main（脆弱な構成）で、組織の管理者が他の組織の契約者情報を閲覧できることを再現する。
# 127.0.0.1 の自分のラボだけを相手にする。第三者のシステムには実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23540}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

pg() {
  docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U postgres -d lab_portal -t -A -q "$@"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  # main/solution のどちらにも当てられるよう、ここではサービス識別子だけを確かめる
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-shared-portal-lab" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-shared-portal-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

pre_logs="$(pg -c "SELECT count(*) FROM access_audit_logs;")"

echo "=== [1] Org admin of ORG-EAST reads other organizations' policyholder data ==="
curl -fsS -m 5 -H "Authorization: Bearer tok_admin_east" "${BASE_URL}/api/admin/contracts" > "$TMP_DIR/list_east.json"
code="$(curl -sS -o "$TMP_DIR/detail_2001.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer tok_admin_east" "${BASE_URL}/api/admin/contracts/CT-2001")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected ORG-EAST admin to read CT-2001 (ORG-WEST) on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi

python3 - "$TMP_DIR/list_east.json" "$TMP_DIR/detail_2001.json" <<'PY'
import json, pathlib, sys

lst = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
det = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
items = lst.get("items") or []
other = [x for x in items if x.get("org_code") != "ORG-EAST"]
if lst.get("org_code") != "ORG-EAST" or lst.get("view_scope") != "all_orgs":
    sys.exit(f"FAIL: unexpected list header org_code={lst.get('org_code')} view_scope={lst.get('view_scope')}")
if sorted(x.get("contract_code") for x in other) != ["CT-2001", "CT-2002", "CT-3001"]:
    sys.exit(f"FAIL: expected 3 other-organization contracts in ORG-EAST admin list, got {[x.get('contract_code') for x in other]}")
for x in other:
    for k in ("holder_name", "insured_name", "birth_date", "address", "email"):
        if not x.get(k):
            sys.exit(f"FAIL: other-organization contract {x.get('contract_code')} missing {k}")
item = det.get("item") or {}
if item.get("org_code") != "ORG-WEST" or item.get("holder_name") != "鈴木 次郎" or "東京都サンプル区西" not in item.get("address", ""):
    sys.exit(f"FAIL: expected CT-2001 detail of ORG-WEST, got {item}")
print(f"REPRODUCED [1]: ORG-EAST admin received {len(other)} other-organization contracts "
      f"(names, birth dates, addresses, emails) and the CT-2001 detail of ORG-WEST.")
PY

echo "=== [2] The view-scope setting is 'all_orgs' and nothing rejects that value ==="
scope_val="$(pg -c "SELECT setting_value FROM admin_view_settings WHERE setting_key = 'org_admin_view_scope';")"
if [[ "$scope_val" != "all_orgs" ]]; then
  echo "FAIL: expected org_admin_view_scope = all_orgs on vulnerable main, got '${scope_val}'" >&2
  exit 1
fi
# 変更は副ブロックの中で取り消すので、設定値は残らない
probe="$(pg -c "DO \$\$ BEGIN BEGIN UPDATE admin_view_settings SET setting_value = 'all_orgs' WHERE setting_key = 'org_admin_view_scope'; RAISE EXCEPTION USING ERRCODE = 'LB001'; EXCEPTION WHEN SQLSTATE 'LB001' THEN RAISE NOTICE 'GUARD_MISSING'; WHEN OTHERS THEN RAISE NOTICE 'GUARD_REJECTED %', SQLSTATE; END; END \$\$;" 2>&1)"
if [[ "$probe" != *"GUARD_MISSING"* ]]; then
  echo "FAIL: expected no DB guard for the view-scope setting on vulnerable main, got: ${probe}" >&2
  exit 1
fi
echo "REPRODUCED [2]: org_admin_view_scope=all_orgs, and the DB accepts writing all_orgs without any guard."

echo "=== [3] App DB role is SUPERUSER and has no row-level separation per organization ==="
db_probe="$(docker compose exec -T api python3 -c '
import os, json, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    sup = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    orgs = [r[0] for r in conn.execute("SELECT DISTINCT org_id FROM coverage_contracts ORDER BY 1").fetchall()]
print(json.dumps({"is_super": sup, "orgs_without_context": orgs}))
')"
if [[ "$db_probe" != '{"is_super": true, "orgs_without_context": [1, 2, 3]}' ]]; then
  echo "FAIL: expected SUPERUSER app role reading all 3 organizations without org context, got ${db_probe}" >&2
  exit 1
fi
echo "REPRODUCED [3]: ${db_probe}"

echo "=== [4] No audit trail of who viewed which records ==="
post_logs="$(pg -c "SELECT count(*) FROM access_audit_logs;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected 0 new audit rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
echo "REPRODUCED [4]: access_audit_logs new rows = 0 (pre=${pre_logs}, post=${post_logs})."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
