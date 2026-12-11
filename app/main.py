"""教材用の架空「協業ポータル」（脆弱性のある構成：main ブランチ）。

運営会社・販売代理店・招待された外部ゲストが、同じ利用者管理の仕組みに登録される。
実在するシステム・製品の再現ではなく、公表された構造を一般化した学習用の最小実装。
"""
import hashlib
import os
import re
import secrets
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-account-isolation-lab"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

app = FastAPI(title="Demo Partner Collaboration Portal", docs_url=None, redoc_url=None, openapi_url=None)


class InviteIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=64)
    email: str = Field(min_length=3, max_length=254)
    tenant_id: int


class FileIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=20000)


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


def get_setting(conn: psycopg.Connection, key: str, default: str) -> str:
    with conn.cursor() as cur:
        cur.execute("SELECT setting_value FROM portal_settings WHERE setting_key = %s", (key,))
        row = cur.fetchone()
    return row["setting_value"] if row else default


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM portal_users")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "users_registered": cnt}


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
    # 層1（設定上の不備）：
    # ユーザー一覧の公開範囲 directory_visibility が 'all_members' に設定されており、
    # 設定が無い場合も公開扱い（既定値が公開）になっている。そのため招待された外部ゲスト（Guest）を含む
    # すべての登録ユーザーが、ほかのユーザーの氏名・メールアドレス・種別・アクセス日時を一覧で取得できる。
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        visibility = get_setting(conn, "directory_visibility", "all_members")
        with conn.cursor() as cur:
            if visibility == "all_members":
                cur.execute(
                    """
                    SELECT u.user_id, u.display_name, u.email, u.user_type, t.tenant_name, u.last_access_at
                    FROM portal_users u JOIN lab_tenants t ON t.tenant_id = u.tenant_id
                    ORDER BY u.user_id
                    """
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


@app.post("/api/invitations", status_code=201)
def invite(body: InviteIn, authorization: Optional[str] = Header(default=None)):
    # 層2（運用の不備）：
    # 外部ユーザーを招待・登録する前に、ユーザー一覧が非公開の設定になっているかを確かめる手順がない。
    # 一覧が公開の設定のままでも招待が通り、招待されたゲストはすぐに全員の一覧を見られる。
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        if not u["is_admin"]:
            raise HTTPException(status_code=403, detail="admin_required")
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


@app.get("/api/users/search")
def search_users(q: str = "", authorization: Optional[str] = Header(default=None)):
    # 層3（コードの不備・その1）：
    # 申請・承認や権限付与申請の宛先を探す検索が、呼び出したユーザーの所属会社で絞り込まれていない。
    # 他社に所属するユーザーやゲストまで、メールアドレスやアクセス日時と一緒に返している。
    if len(q) > 64:
        raise HTTPException(status_code=422, detail="query_too_long")
    with get_conn() as conn:
        authenticate(conn, authorization)
        like = f"%{q}%"
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.user_id, u.display_name, u.email, u.user_type, t.tenant_name, u.last_access_at
                FROM portal_users u JOIN lab_tenants t ON t.tenant_id = u.tenant_id
                WHERE u.display_name ILIKE %s OR u.email ILIKE %s
                ORDER BY u.user_id
                LIMIT 50
                """,
                (like, like),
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
    # 層3（コードの不備・その2）：
    # 担当部門を切り替える機能で、切り替え先の部門に自分が所属しているかを確認していない。
    # 部門IDを変えるだけで、他部門・他社の担当者の氏名・メールアドレス・電話番号が見える。
    with get_conn() as conn:
        authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.dept_id, d.dept_name, t.tenant_name
                FROM lab_departments d JOIN lab_tenants t ON t.tenant_id = d.tenant_id
                WHERE d.dept_id = %s
                """,
                (dept_id,),
            )
            dept = cur.fetchone()
            if not dept:
                raise HTTPException(status_code=404, detail="department_not_found")
            cur.execute(
                """
                SELECT u.display_name, u.email, m.role_label, m.contact_phone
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
    # 層4（構成・運用の不備・その1）：
    # 掲載中かどうか（is_published）を確認せずに中身を返す。利用者一覧のエクスポートも掲載されたまま。
    with get_conn() as conn:
        authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute("SELECT file_id, title, content FROM portal_files WHERE file_id = %s", (file_id,))
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="file_not_found")
    return row


@app.post("/api/files", status_code=201)
def publish_file(body: FileIn, authorization: Optional[str] = Header(default=None)):
    # 層4（構成・運用の不備・その2）：
    # 掲載する前に、ファイルにメールアドレスや電話番号などの個人情報が含まれていないかを確かめていない。
    with get_conn() as conn:
        u = authenticate(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO portal_files (title, content, is_published, uploaded_by) VALUES (%s, %s, TRUE, %s) RETURNING file_id",
                (body.title, body.content, u["user_id"]),
            )
            new_id = cur.fetchone()["file_id"]
        conn.commit()
    return JSONResponse(status_code=201, content={"file_id": new_id, "title": body.title, "published": True})
