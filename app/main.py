"""
共有管理ポータル（教材用・架空データ）— main ブランチ（脆弱な構成）

複数の組織（東・西・南の3団体）が1つの管理ポータルを共有し、各組織の管理者が
自組織の契約者情報を閲覧する、という教材用の最小構成。
"""
import hashlib
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Shared Admin Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)

CONTRACT_COLUMNS = """
    o.org_code, c.contract_code, c.holder_name, c.insured_name, c.birth_date,
    c.address, c.email, c.phone, c.plan_name
"""


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def to_json_row(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in row.items()}


def authenticate_admin(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    admin = conn.execute(
        """
        SELECT a.admin_id, a.org_id, o.org_code
        FROM portal_admins a JOIN organizations o ON o.org_id = a.org_id
        WHERE a.api_token_sha256 = %s
        """,
        (token_hash,),
    ).fetchone()
    if not admin:
        raise HTTPException(status_code=401, detail="authentication_required")
    return admin


def load_view_scope(conn: psycopg.Connection) -> str:
    row = conn.execute(
        "SELECT setting_value FROM admin_view_settings WHERE setting_key = 'org_admin_view_scope'"
    ).fetchone()
    return row["setting_value"] if row else "own_org"


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM organizations").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-shared-portal-lab", "variant": "vulnerable-main", "organizations_seeded": cnt}


@app.get("/api/admin/contracts")
def list_contracts(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = authenticate_admin(conn, authorization)
        # 設定の不備：閲覧範囲をシステム設定の値だけで決めている。
        # 設定が 'all_orgs' だと、組織の管理者に他の組織の契約者まで返してしまう。
        scope = load_view_scope(conn)
        if scope == "all_orgs":
            rows = conn.execute(
                f"SELECT {CONTRACT_COLUMNS} FROM coverage_contracts c JOIN organizations o ON o.org_id = c.org_id ORDER BY c.contract_code"
            ).fetchall()
        else:
            rows = conn.execute(
                f"SELECT {CONTRACT_COLUMNS} FROM coverage_contracts c JOIN organizations o ON o.org_id = c.org_id WHERE c.org_id = %s ORDER BY c.contract_code",
                (admin["org_id"],),
            ).fetchall()
        # 監査記録の欠落：誰がどの範囲を閲覧したかを残していない
    items = [to_json_row(r) for r in rows]
    return {"org_code": admin["org_code"], "view_scope": scope, "count": len(items), "items": items}


@app.get("/api/admin/contracts/{contract_code}")
def get_contract(contract_code: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = authenticate_admin(conn, authorization)
        scope = load_view_scope(conn)
        row = conn.execute(
            f"SELECT c.org_id, {CONTRACT_COLUMNS} FROM coverage_contracts c JOIN organizations o ON o.org_id = c.org_id WHERE c.contract_code = %s",
            (contract_code,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    # 設定が 'all_orgs' のときは、他の組織の契約者でも詳細を返してしまう
    if scope != "all_orgs" and row["org_id"] != admin["org_id"]:
        raise HTTPException(status_code=404, detail="not_found")
    item = to_json_row(row)
    item.pop("org_id", None)
    return {"item": item}
