-- 教材用の架空データ（実在の団体・人物・契約とは無関係）
-- main（脆弱な構成）：
--   * 閲覧範囲の設定 org_admin_view_scope が 'all_orgs'（全組織）になっている（設定の不備）
--   * 設定値を検証する仕組み（制約・トリガー）が無く、誤った値をそのまま保存できる
--   * アプリ接続ロール portal_app が SUPERUSER で、DB 側に組織ごとの行の分離（RLS）が無い
--   * 監査テーブル access_audit_logs はあるが、アプリは何も記録しない

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass' SUPERUSER;

CREATE TABLE organizations (
    org_id    INTEGER PRIMARY KEY,
    org_code  TEXT NOT NULL UNIQUE,
    org_name  TEXT NOT NULL
);

CREATE TABLE portal_admins (
    admin_id          INTEGER PRIMARY KEY,
    org_id            INTEGER NOT NULL REFERENCES organizations(org_id),
    display_name      TEXT NOT NULL,
    api_token_sha256  TEXT NOT NULL UNIQUE
);

-- 管理画面の閲覧範囲の設定（'own_org' = 自組織のみ / 'all_orgs' = 全組織）
CREATE TABLE admin_view_settings (
    setting_key    TEXT PRIMARY KEY,
    setting_value  TEXT NOT NULL,
    note           TEXT,
    updated_by     TEXT,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE coverage_contracts (
    contract_id    INTEGER PRIMARY KEY,
    org_id         INTEGER NOT NULL REFERENCES organizations(org_id),
    contract_code  TEXT NOT NULL UNIQUE,
    holder_name    TEXT NOT NULL,
    insured_name   TEXT NOT NULL,
    birth_date     DATE NOT NULL,
    address        TEXT NOT NULL,
    email          TEXT NOT NULL,
    phone          TEXT NOT NULL,
    plan_name      TEXT NOT NULL
);

CREATE TABLE access_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    actor_admin_id  INTEGER,
    actor_org_id    INTEGER,
    endpoint_kind   TEXT NOT NULL,
    target_ref      TEXT NOT NULL,
    decision        TEXT NOT NULL,
    returned_count  INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO organizations (org_id, org_code, org_name) VALUES
    (1, 'ORG-EAST',  'サンプル東団体'),
    (2, 'ORG-WEST',  'サンプル西団体'),
    (3, 'ORG-SOUTH', 'サンプル南団体');

-- デモ用トークン（tok_admin_east など）は SHA-256 で保存する
INSERT INTO portal_admins (admin_id, org_id, display_name, api_token_sha256) VALUES
    (11, 1, '東団体 管理者（デモ）', encode(sha256('tok_admin_east'::bytea), 'hex')),
    (21, 2, '西団体 管理者（デモ）', encode(sha256('tok_admin_west'::bytea), 'hex')),
    (31, 3, '南団体 管理者（デモ）', encode(sha256('tok_admin_south'::bytea), 'hex'));

-- 設定の不備：組織の管理者の閲覧範囲が「全組織」になっている
INSERT INTO admin_view_settings (setting_key, setting_value, note, updated_by) VALUES
    ('org_admin_view_scope', 'all_orgs', 'demo config change (vulnerable)', 'demo_operator');

INSERT INTO coverage_contracts
    (contract_id, org_id, contract_code, holder_name, insured_name, birth_date, address, email, phone, plan_name) VALUES
    (101, 1, 'CT-1001', '山田 太郎', '山田 花子', '1980-04-01', '東京都サンプル区東一丁目1-1', 'taro.yamada@example.invalid',     '090-0000-0011', '生活保障プランA（デモ）'),
    (102, 1, 'CT-1002', '佐藤 一郎', '佐藤 一郎', '1975-09-15', '東京都サンプル区東二丁目2-2', 'ichiro.sato@example.invalid',     '090-0000-0012', '生活保障プランB（デモ）'),
    (201, 2, 'CT-2001', '鈴木 次郎', '鈴木 美咲', '1968-12-03', '東京都サンプル区西一丁目3-3', 'jiro.suzuki@example.invalid',     '090-0000-0021', '生活保障プランA（デモ）'),
    (202, 2, 'CT-2002', '高橋 健太', '高橋 健太', '1990-07-20', '東京都サンプル区西二丁目4-4', 'kenta.takahashi@example.invalid', '090-0000-0022', '生活保障プランC（デモ）'),
    (301, 3, 'CT-3001', '田中 結衣', '田中 結衣', '1985-02-28', '東京都サンプル区南一丁目5-5', 'yui.tanaka@example.invalid',      '090-0000-0031', '生活保障プランB（デモ）');
