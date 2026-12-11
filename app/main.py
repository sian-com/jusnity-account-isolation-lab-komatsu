"""教材用の架空「協業ポータル」（多層修正済み：solution ブランチ）。

運営会社・販売代理店・招待された外部ゲストが、同じ利用者管理の仕組みに登録される。
実在するシステム・製品の再現ではなく、公表された構造を一般化した学習用の最小実装。

層1 一覧の公開範囲   : 既定で非公開（自分だけ）。設定が無い・不明な値なら非公開扱い。Guest は常に自分だけ
層2 招待時の確認手順 : 一覧が非公開の設定であることを確かめてから招待・登録する。設定の点検APIを用意
層3 検索・部門の範囲 : 検索は同じ会社の User に限定し、返す項目を最小化。部門は所属する部門だけ
層4 掲載ファイル     : 掲載中のファイルだけ返す。掲載前にメールアドレス・電話番号を検査して拒否
"""
import hashlib
import logging
import os
import re
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-account-isolation-lab"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

VISIBILITY_KEY = "directory_visibility"
VISIBILITY_PRIVATE = "self_only"
VISIBILITY_PUBLIC = "all_members"

# 層4：掲載前に検出する個人情報のパターン（教材の範囲：メールアドレスと国内の電話番号の形）
PII_PATTERNS = (
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("phone", re.compile(r"(?<!\d)0\d{1,4}[-‐－]?\d{1,4}[-‐－]?\d{3,4}(?!\d)")),
)

logger = logging.getLogger("lab_portal")
app = FastAPI(title="Demo Partner Collaboration Portal", docs_url=None, redoc_url=None, openapi_url=None)


class InviteIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=3, max_length=254)
    tenant_id: int


class FileIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=20000)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def authenticate(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    presented = authorization.removeprefix("Bearer ").strip()
    if not presented or len(presented) > 128:
        raise HTTPException(status_code=401, detail="authentication_required")
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT u.user_id, u.tenant_id, u.display_name, u.email, u.user_type, u.is_admin, t.tenant_name
            FROM portal_users u JOIN lab_tenants t ON t.tenant_id = u.tenant_id
            WHERE u.token_sha256 = %s
            """,
            (digest(presented),),
        )
        me = cur.fetchone()
    if not me:
        raise HTTPException(status_code=401, detail="authentication_required")
    return me


def read_setting(conn: psycopg.Connection, key: str) -> Optional[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT setting_value FROM portal_settings WHERE setting_key = %s", (key,))
        row = cur.fetchone()
    return row["setting_value"] if row else None


def effective_visibility(conn: psycopg.Connection) -> str:
    # 層1：deny by default。明示的に 'all_members' のときだけ公開モード、それ以外（未設定・不明な値）は非公開
    return VISIBILITY_PUBLIC if read_setting(conn, VISIBILITY_KEY) == VISIBILITY_PUBLIC else VISIBILITY_PRIVATE


def config_checks(conn: psycopg.Connection) -> list[dict]:
    actual = read_setting(conn, VISIBILITY_KEY)
    return [{"key": VISIBILITY_KEY, "expected": VISIBILITY_PRIVATE, "actual": actual, "ok": actual == VISIBILITY_PRIVATE}]


def find_pii(text: str) -> list[str]:
    return [kind for kind, rx in PII_PATTERNS if rx.search(text)]


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM portal_users")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "users_registered": cnt}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute("SELECT last_access_at FROM portal_users WHERE user_id = %s", (u["user_id"],))
            last = cur.fetchone()["last_access_at"]
    return {
        "user_id": u["user_id"],
        "display_name": u["display_name"],
        "email": u["email"],
        "user_type": u["user_type"],
        "tenant_name": u["tenant_name"],
        "last_access_at": last,
    }


@app.get("/api/directory")
def directory(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        visibility = effective_visibility(conn)
        with conn.cursor() as cur:
            if visibility == VISIBILITY_PUBLIC and u["user_type"] == "User":
                # 運用者が明示的に公開へ切り替えた場合でも、同じ会社の User の氏名と種別だけに限る
                cur.execute(
                    """
                    SELECT user_id, display_name, user_type
                    FROM portal_users
                    WHERE tenant_id = %s AND user_type = 'User'
                    ORDER BY user_id
                    """,
                    (u["tenant_id"],),
                )
            else:
                cur.execute(
                    """
                    SELECT u.user_id, u.display_name, u.email, u.user_type, t.tenant_name, u.last_access_at
                    FROM portal_users u JOIN lab_tenants t ON t.tenant_id = u.tenant_id
                    WHERE u.user_id = %s
                    """,
                    (u["user_id"],),
                )
            rows = cur.fetchall()
    return {"visibility": visibility, "count": len(rows), "users": rows}


@app.get("/api/ops/config-check")
def config_check(authorization: Optional[str] = Header(default=None)):
    # 層2：設定の点検（定期実行や招待前の確認に使う）。管理者だけが実行できる
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        if not u["is_admin"]:
            raise HTTPException(status_code=403, detail="admin_required")
        checks = config_checks(conn)
    return {"compliant": all(c["ok"] for c in checks), "checks": checks}


@app.post("/api/invitations", status_code=201)
def invite(body: InviteIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        if not u["is_admin"]:
            raise HTTPException(status_code=403, detail="admin_required")
        # 層2：招待・登録の前に、ユーザー一覧が非公開の設定になっていることを確かめる（未設定も不可）
        if not all(c["ok"] for c in config_checks(conn)):
            logger.warning("invitation blocked: directory visibility is not private")
            raise HTTPException(status_code=409, detail="directory_visibility_not_private")
        email = body.email.strip().lower()
        if not EMAIL_RE.match(email):
            raise HTTPException(status_code=422, detail="invalid_email")
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM lab_tenants WHERE tenant_id = %s", (body.tenant_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=422, detail="unknown_tenant")
            cur.execute("SELECT 1 FROM portal_users WHERE email = %s", (email,))
            if cur.fetchone():
                raise HTTPException(status_code=409, detail="already_registered")
            # 教材用：招待したゲストがすぐにログインできるよう、ログイン用の値を応答で返す（DB には SHA-256 だけを保存）
            credential = "tok_inv_" + secrets.token_hex(16)
            cur.execute(
                """
                INSERT INTO portal_users (tenant_id, display_name, email, user_type, token_sha256)
                VALUES (%s, %s, %s, 'Guest', %s) RETURNING user_id
                """,
                (body.tenant_id, body.display_name.strip(), email, digest(credential)),
            )
            new_id = cur.fetchone()["user_id"]
        conn.commit()
    return {"user_id": new_id, "email": email, "user_type": "Guest", "guest_credential": credential}


def escape_like(text: str) -> str:
    # 検索語の % と _ をワイルドカードとして扱わない（バックスラッシュを ESCAPE 文字にする）
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@app.get("/api/users/search")
def search_users(q: str = "", authorization: Optional[str] = Header(default=None)):
    # 層3：宛先検索は同じ会社の User だけ。返すのは宛先指定に必要な ID と氏名だけ（メール・アクセス日時は返さない）
    if len(q) > 64:
        raise HTTPException(status_code=422, detail="query_too_long")
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        if u["user_type"] != "User":
            raise HTTPException(status_code=403, detail="forbidden")
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, display_name
                FROM portal_users
                WHERE tenant_id = %s AND user_type = 'User' AND display_name ILIKE %s ESCAPE '\\'
                ORDER BY user_id
                LIMIT 20
                """,
                (u["tenant_id"], f"%{escape_like(q)}%"),
            )
            rows = cur.fetchall()
    return {"count": len(rows), "results": rows}


@app.get("/api/departments")
def my_departments(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.dept_id, d.dept_name
                FROM dept_members m JOIN lab_departments d ON d.dept_id = m.dept_id
                WHERE m.user_id = %s ORDER BY d.dept_id
                """,
                (u["user_id"],),
            )
            rows = cur.fetchall()
    return {"departments": rows}


@app.get("/api/departments/{dept_id}/contacts")
def dept_contacts(dept_id: int, authorization: Optional[str] = Header(default=None)):
    # 層3：切り替え先の部門に自分が所属しているときだけ返す。存在しない部門も同じ 403 にして列挙を防ぐ
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.dept_id, d.dept_name
                FROM lab_departments d
                JOIN dept_members m ON m.dept_id = d.dept_id AND m.user_id = %s
                WHERE d.dept_id = %s AND d.tenant_id = %s
                """,
                (u["user_id"], dept_id, u["tenant_id"]),
            )
            dept = cur.fetchone()
            if not dept:
                raise HTTPException(status_code=403, detail="forbidden_or_not_member")
            cur.execute(
                """
                SELECT u.display_name, m.role_label, m.contact_phone
                FROM dept_members m JOIN portal_users u ON u.user_id = m.user_id
                WHERE m.dept_id = %s ORDER BY u.user_id
                """,
                (dept_id,),
            )
            contacts = cur.fetchall()
    return {"department": dept, "contacts": contacts}


@app.get("/api/files")
def list_files(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute("SELECT file_id, title, uploaded_at FROM portal_files WHERE is_published ORDER BY file_id")
            rows = cur.fetchall()
    return {"files": rows}


@app.get("/api/files/{file_id}")
def get_file(file_id: int, authorization: Optional[str] = Header(default=None)):
    # 層4：掲載中のファイルだけを返す。非表示・存在しないファイルは同じ 404
    with get_conn() as conn:
        authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT file_id, title, content FROM portal_files WHERE file_id = %s AND is_published",
                (file_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="file_not_found")
    return row


@app.post("/api/files", status_code=201)
def publish_file(body: FileIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        if u["user_type"] != "User":
            raise HTTPException(status_code=403, detail="forbidden")
        # 層4：掲載前の個人情報チェック。題と本文のどちらかに見つかれば掲載しない（検出した種類だけ返す）
        found = sorted(set(find_pii(body.title) + find_pii(body.content)))
        if found:
            raise HTTPException(status_code=422, detail={"error": "personal_data_detected", "kinds": found})
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO portal_files (title, content, is_published, uploaded_by) VALUES (%s, %s, TRUE, %s) RETURNING file_id",
                (body.title, body.content, u["user_id"]),
            )
            new_id = cur.fetchone()["file_id"]
        conn.commit()
    return JSONResponse(status_code=201, content={"file_id": new_id, "title": body.title, "published": True})
