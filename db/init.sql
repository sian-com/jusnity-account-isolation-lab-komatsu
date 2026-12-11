-- 教材用の架空データベース初期化スクリプト（solution：一覧は既定で非公開・利用者一覧ファイルは非表示）
-- 実在の人物・企業・認証情報は一切含まない
-- 架空の「協業ポータル」：運営会社・販売代理店・招待された外部ゲストが同じ利用者管理の仕組みに登録される

CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;

CREATE TABLE lab_tenants (
    tenant_id INTEGER PRIMARY KEY,
    tenant_name TEXT NOT NULL,
    tenant_kind TEXT NOT NULL
);

INSERT INTO lab_tenants (tenant_id, tenant_name, tenant_kind) VALUES
    (1, '架空運営会社', 'operator'),
    (2, '架空販売代理店A', 'dealer'),
    (3, '架空販売代理店B', 'dealer'),
    (4, '架空協力会社C', 'guest_org');

CREATE TABLE portal_users (
    user_id SERIAL PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES lab_tenants(tenant_id),
    display_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    user_type TEXT NOT NULL CHECK (user_type IN ('User', 'Guest')),
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    -- アクセス日時は一部のユーザーだけに記録されている（架空）
    last_access_at TIMESTAMPTZ,
    token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64)
);

INSERT INTO portal_users (user_id, tenant_id, display_name, email, user_type, is_admin, last_access_at, token_sha256) VALUES
    (1, 1, '山田 太郎', 'taro.yamada@example.invalid', 'User', TRUE, '2026-11-20T09:15:00+09:00', encode(sha256('tok_user_yamada'::bytea), 'hex')),
    (2, 1, '佐藤 花子', 'hanako.sato@example.invalid', 'User', FALSE, '2026-11-21T13:40:00+09:00', encode(sha256('tok_user_sato'::bytea), 'hex')),
    (3, 2, '鈴木 一郎', 'ichiro.suzuki@example.invalid', 'User', FALSE, '2026-11-22T10:05:00+09:00', encode(sha256('tok_user_suzuki'::bytea), 'hex')),
    (4, 2, '渡辺 健太', 'kenta.watanabe@example.invalid', 'User', FALSE, NULL, encode(sha256('tok_user_watanabe'::bytea), 'hex')),
    (5, 2, '中村 彩', 'aya.nakamura@example.invalid', 'User', FALSE, NULL, encode(sha256('tok_user_nakamura'::bytea), 'hex')),
    (6, 3, '高橋 健一', 'kenichi.takahashi@example.invalid', 'User', FALSE, '2026-11-18T16:20:00+09:00', encode(sha256('tok_user_takahashi'::bytea), 'hex')),
    (7, 4, '田中 誠', 'makoto.tanaka@example.invalid', 'Guest', FALSE, NULL, encode(sha256('tok_guest_tanaka'::bytea), 'hex')),
    (8, 4, '伊藤 美咲', 'misaki.ito@example.invalid', 'Guest', FALSE, NULL, encode(sha256('tok_guest_ito'::bytea), 'hex'));

SELECT setval('portal_users_user_id_seq', 100);

-- ユーザー一覧の公開範囲などの設定
CREATE TABLE portal_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT directory_visibility_values CHECK (
        setting_key <> 'directory_visibility' OR setting_value IN ('self_only', 'all_members')
    )
);

-- 層1：ユーザー一覧は原則非公開（自分の情報だけ）。アプリ側も設定が無いときは非公開として扱う
INSERT INTO portal_settings (setting_key, setting_value) VALUES
    ('directory_visibility', 'self_only');

CREATE TABLE lab_departments (
    dept_id INTEGER PRIMARY KEY,
    tenant_id INTEGER NOT NULL REFERENCES lab_tenants(tenant_id),
    dept_name TEXT NOT NULL
);

INSERT INTO lab_departments (dept_id, tenant_id, dept_name) VALUES
    (11, 1, '設計部'),
    (12, 1, '品質保証部'),
    (21, 2, '営業部'),
    (22, 2, '品質窓口'),
    (23, 2, '管理部'),
    (31, 3, '営業部');

-- 部門ごとの担当者（担当部門の切り替えで表示される担当者情報。電話番号は架空）
CREATE TABLE dept_members (
    dept_id INTEGER NOT NULL REFERENCES lab_departments(dept_id),
    user_id INTEGER NOT NULL REFERENCES portal_users(user_id),
    role_label TEXT NOT NULL,
    contact_phone TEXT NOT NULL,
    PRIMARY KEY (dept_id, user_id)
);

INSERT INTO dept_members (dept_id, user_id, role_label, contact_phone) VALUES
    (11, 1, '設計担当', '090-0000-0011'),
    (12, 2, '品質保証担当', '090-0000-0012'),
    (21, 3, '営業担当', '090-0000-0013'),
    (22, 3, '品質報告担当', '090-0000-0013'),
    (22, 4, '品質報告担当', '090-0000-0014'),
    (23, 5, '管理担当', '090-0000-0015'),
    (31, 6, '営業担当', '090-0000-0016');

-- ポータルに掲載されるファイル（架空）。層4：利用者一覧のエクスポートは非表示（is_published = FALSE）
CREATE TABLE portal_files (
    file_id SERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    is_published BOOLEAN NOT NULL DEFAULT TRUE,
    uploaded_by INTEGER REFERENCES portal_users(user_id),
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO portal_files (file_id, title, content, is_published, uploaded_by) VALUES
    (1, '定期点検のお知らせ', '【定期点検のお知らせ】12月の設備定期点検は東京都サンプル区の架空第2工場で実施します。作業手順書は各部門の窓口から配布します。', TRUE, 1),
    (2, '利用者一覧エクスポート（作業用）',
     'display_name,email,user_type,tenant,phone
山田 太郎,taro.yamada@example.invalid,User,架空運営会社,090-0000-0011
佐藤 花子,hanako.sato@example.invalid,User,架空運営会社,090-0000-0012
鈴木 一郎,ichiro.suzuki@example.invalid,User,架空販売代理店A,090-0000-0013
渡辺 健太,kenta.watanabe@example.invalid,User,架空販売代理店A,090-0000-0014
中村 彩,aya.nakamura@example.invalid,User,架空販売代理店A,090-0000-0015
高橋 健一,kenichi.takahashi@example.invalid,User,架空販売代理店B,090-0000-0016
田中 誠,makoto.tanaka@example.invalid,Guest,架空協力会社C,
伊藤 美咲,misaki.ito@example.invalid,Guest,架空協力会社C,
',
     FALSE, 1),
    (3, '品質報告の記入例', '【記入例】製品番号・不具合の症状・発生日を記入してください。担当者の連絡先は記入しないでください。', TRUE, 2);

SELECT setval('portal_files_file_id_seq', 100);

-- 認証専用の関数：ログイン用の値の SHA-256（token_sha256）はこの関数だけが参照する。
-- アプリ用ロール lab_app には token_sha256 列の SELECT 権限を与えない（列単位の最小権限）
CREATE FUNCTION lab_authenticate(p_digest TEXT)
RETURNS TABLE (user_id INTEGER, tenant_id INTEGER, display_name TEXT, email TEXT, user_type TEXT, is_admin BOOLEAN, tenant_name TEXT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT u.user_id, u.tenant_id, u.display_name, u.email, u.user_type, u.is_admin, t.tenant_name
    FROM portal_users u JOIN lab_tenants t ON t.tenant_id = u.tenant_id
    WHERE u.token_sha256 = p_digest
$$;
REVOKE ALL ON FUNCTION lab_authenticate(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lab_authenticate(TEXT) TO lab_app;

-- 列単位の最小権限：読むのはアプリが使う列だけ、書くのは招待・掲載に必要な列だけ（is_admin・last_access_at は書けない）
GRANT SELECT ON lab_tenants, lab_departments, dept_members, portal_settings TO lab_app;
GRANT SELECT (user_id, tenant_id, display_name, email, user_type, is_admin, last_access_at) ON portal_users TO lab_app;
GRANT INSERT (tenant_id, display_name, email, user_type, token_sha256) ON portal_users TO lab_app;
GRANT SELECT (file_id, title, content, is_published, uploaded_at) ON portal_files TO lab_app;
GRANT INSERT (title, content, is_published, uploaded_by) ON portal_files TO lab_app;
GRANT USAGE ON SEQUENCE portal_users_user_id_seq, portal_files_file_id_seq TO lab_app;
