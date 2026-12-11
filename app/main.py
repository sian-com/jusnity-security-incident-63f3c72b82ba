"""
共有管理ポータル（教材用・架空データ）— solution ブランチ（多層修正済み）

[アプリ境界層] 閲覧範囲をシステム設定の値に任せず、ログインした管理者の所属組織に必ず絞る。
              設定が 'own_org' 以外になっていても、他の組織の契約者は返さない（fail closed）。
[DB分離層]    取得のたびに組織の文脈 app.current_org_id を同じトランザクションに設定し、RLS と二重に絞る。
[監査記録層]  一覧・詳細の取得を、許可・拒否の両方とも個人情報やトークンを含めずに記録する。
"""
import hashlib
import logging
import os
import re
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
logger = logging.getLogger("portal_app")
app = FastAPI(title="Shared Admin Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)

CONTRACT_COLUMNS = """
    o.org_code, c.contract_code, c.holder_name, c.insured_name, c.birth_date,
    c.address, c.email, c.phone, c.plan_name
"""
CONTRACT_CODE_RE = re.compile(r"^[A-Z0-9-]{1,32}$")
NO_STORE = {"Cache-Control": "no-store"}


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def to_json_row(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in row.items()}


def unauthorized() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={"detail": "authentication_required"},
        headers={**NO_STORE, "WWW-Authenticate": "Bearer"},
    )


def not_found() -> JSONResponse:
    # 他の組織の契約と存在しない契約を同じ応答にして、契約番号の存在を推測させない
    return JSONResponse(status_code=404, content={"detail": "not_found"}, headers=NO_STORE)


def record_audit(
    conn: psycopg.Connection,
    admin: Optional[dict],
    endpoint_kind: str,
    target_ref: str,
    decision: str,
    returned_count: int,
) -> None:
    """誰が・どの組織として・何を・許可/拒否・件数 だけを残す（氏名・住所・トークンは入れない）。"""
    conn.execute(
        """
        INSERT INTO access_audit_logs (actor_admin_id, actor_org_id, endpoint_kind, target_ref, decision, returned_count)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (
            admin["admin_id"] if admin else None,
            admin["org_id"] if admin else None,
            endpoint_kind,
            target_ref[:80],
            decision,
            returned_count,
        ),
    )
    conn.commit()


def authenticate_admin(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return conn.execute(
        """
        SELECT a.admin_id, a.org_id, o.org_code
        FROM portal_admins a JOIN organizations o ON o.org_id = a.org_id
        WHERE a.api_token_sha256 = %s
        """,
        (token_hash,),
    ).fetchone()


def effective_scope(conn: psycopg.Connection) -> str:
    """設定は読むが、組織の管理者に全組織の閲覧は許さない（設定の誤りを fail closed で吸収する）。"""
    row = conn.execute(
        "SELECT setting_value FROM admin_view_settings WHERE setting_key = 'org_admin_view_scope'"
    ).fetchone()
    configured = row["setting_value"] if row else None
    if configured != "own_org":
        logger.warning("org_admin_view_scope=%r is not allowed for org admins; enforcing own_org", configured)
    return "own_org"


def set_org_context(conn: psycopg.Connection, org_id: int) -> None:
    # トランザクション内だけ有効（is_local=true）。RLS ポリシーがこの値で行を絞る。
    conn.execute("SELECT set_config('app.current_org_id', %s, true)", (str(org_id),))


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM organizations").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-shared-portal-lab", "variant": "hardened-solution", "organizations_seeded": cnt}


@app.get("/api/admin/contracts")
def list_contracts(response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    with get_conn() as conn:
        admin = authenticate_admin(conn, authorization)
        if not admin:
            record_audit(conn, None, "admin_contract_list", "contracts:own_org", "denied_unauthenticated", 0)
            return unauthorized()
        scope = effective_scope(conn)
        set_org_context(conn, admin["org_id"])
        rows = conn.execute(
            f"SELECT {CONTRACT_COLUMNS} FROM coverage_contracts c JOIN organizations o ON o.org_id = c.org_id "
            "WHERE c.org_id = %s ORDER BY c.contract_code",
            (admin["org_id"],),
        ).fetchall()
        record_audit(conn, admin, "admin_contract_list", f"contracts:{scope}", "allowed", len(rows))
    items = [to_json_row(r) for r in rows]
    return {"org_code": admin["org_code"], "view_scope": scope, "count": len(items), "items": items}


@app.get("/api/admin/contracts/{contract_code}")
def get_contract(contract_code: str, response: Response, authorization: Optional[str] = Header(default=None)):
    response.headers["Cache-Control"] = "no-store"
    code_ok = bool(CONTRACT_CODE_RE.match(contract_code))
    target_ref = f"contract:{contract_code}" if code_ok else "contract:invalid_format"
    with get_conn() as conn:
        admin = authenticate_admin(conn, authorization)
        if not admin:
            record_audit(conn, None, "admin_contract_detail", target_ref, "denied_unauthenticated", 0)
            return unauthorized()
        effective_scope(conn)
        row = None
        if code_ok:
            set_org_context(conn, admin["org_id"])
            row = conn.execute(
                f"SELECT {CONTRACT_COLUMNS} FROM coverage_contracts c JOIN organizations o ON o.org_id = c.org_id "
                "WHERE c.contract_code = %s AND c.org_id = %s",
                (contract_code, admin["org_id"]),
            ).fetchone()
        if not row:
            record_audit(conn, admin, "admin_contract_detail", target_ref, "denied_not_found_or_other_org", 0)
            return not_found()
        record_audit(conn, admin, "admin_contract_detail", target_ref, "allowed", 1)
    return {"item": to_json_row(row)}
