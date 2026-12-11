#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を層ごとに別々に確かめる。
# どの層の修正を1つ戻しても失敗するように、拒否される入力と正常に通る入力の両方を1件ずつ厳密に確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。ローカル（127.0.0.1）のこのラボ以外には実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21080}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-account-isolation-lab"
# 検査に使う目印は毎回変える（数字を含めず、電話番号の形と取り違えないようにする）
RUN_ID="$(python3 -c 'import secrets; print("".join(secrets.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(10)))')"

TMP_DIR="$(mktemp -d)"
# 検査の途中で DB の設定（directory_visibility）を書き換える。途中で失敗して止まっても、
# 終了時に必ず非公開（self_only）へ戻す（公開のまま放置せず、再実行が層1の確認で落ちないようにする）
SETTING_TOUCHED=0
cleanup() {
  local rc=$?
  if [[ "$SETTING_TOUCHED" -eq 1 ]]; then
    restore_setting || echo "WARN: could not restore directory_visibility to self_only; run 'docker compose down -v'" >&2
  fi
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT

# JSON 本文は必ず先に変数 body へ入れてから渡す。macOS 標準の bash 3.2 では "$(... "{...,...}")" の中の
# 波かっこがブレース展開され、1回のつもりの呼び出しが複数に分かれてしまうため。
# call METHOD PATH WHO OUTFILE [JSON_BODY] -> HTTP ステータスを出力（接続できなければ 000）
call() {
  local method="$1" path="$2" who="$3" out="$4" body="${5:-}"
  local args=(-s -o "$out" -w '%{http_code}' -m 5 -X "$method")
  if [[ -n "$who" ]]; then args+=(-H "Authorization: Bearer ${who}"); fi
  if [[ -n "$body" ]]; then args+=(-H "Content-Type: application/json" --data-binary "$body"); fi
  local code
  code="$(curl "${args[@]}" "${BASE_URL}${path}" 2>/dev/null || true)"
  echo "${code:-000}"
}

expect_code() {
  if [[ $# -ne 3 ]]; then
    echo "FAIL: expect_code got $# arguments (expected 3); a request was split by the shell" >&2
    exit 1
  fi
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 (expected HTTP $2, got $1)" >&2
    exit 1
  fi
}

# expect_json FILE PYTHON_EXPR LABEL : d（応答のJSON）に対して式が真でなければ失敗
expect_json() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if not eval(sys.argv[2], {"d": d}):
    sys.exit(f"FAIL: {sys.argv[3]}: unexpected body {json.dumps(d, ensure_ascii=False)[:400]}")
PY
}

# 管理者として DB を操作する（失敗したら set -e で止まる。失敗を合格と数えない）
psql_admin() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d lab_portal -t -A -c "$1"
}

# 設定を非公開（self_only）に戻す。行が無くても有っても同じ結果になる（UPSERT）
restore_setting() {
  psql_admin "INSERT INTO portal_settings (setting_key, setting_value) VALUES ('directory_visibility', 'self_only') ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value, updated_at = NOW();" >/dev/null
}

echo "=== [0] Waiting for ${SERVICE_ID} hardened-solution (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  code="$(call GET /ready "" "$TMP_DIR/ready.json")"
  if [[ "$code" == "200" ]] && python3 - "$TMP_DIR/ready.json" "$SERVICE_ID" <<'PY' 2>/dev/null
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if d.get("service") == sys.argv[2] and d.get("variant") == "hardened-solution" else 1)
PY
  then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

OTHER_THAN_TANAKA="taro.yamada@example.invalid hanako.sato@example.invalid ichiro.suzuki@example.invalid kenta.watanabe@example.invalid aya.nakamura@example.invalid kenichi.takahashi@example.invalid misaki.ito@example.invalid"

echo "=== [1] Layer 1: user list is private by default (Guest / User / missing setting) ==="
stored="$(psql_admin "SELECT setting_value FROM portal_settings WHERE setting_key = 'directory_visibility';")"
if [[ "$stored" != "self_only" ]]; then echo "FAIL: directory_visibility is '${stored}', expected 'self_only'" >&2; exit 1; fi
expect_code "$(call GET /api/directory tok_guest_tanaka "$TMP_DIR/dir_guest.json")" 200 "guest directory"
expect_json "$TMP_DIR/dir_guest.json" '[u.get("email") for u in d["users"]] == ["makoto.tanaka@example.invalid"]' "guest directory must contain only the guest"
expect_code "$(call GET /api/directory tok_user_sato "$TMP_DIR/dir_sato.json")" 200 "internal user directory"
expect_json "$TMP_DIR/dir_sato.json" '[u.get("email") for u in d["users"]] == ["hanako.sato@example.invalid"]' "internal user directory must contain only the user"
expect_code "$(call GET /api/directory tok_user_suzuki "$TMP_DIR/dir_suzuki.json")" 200 "dealer user directory"
expect_json "$TMP_DIR/dir_suzuki.json" '[u.get("email") for u in d["users"]] == ["ichiro.suzuki@example.invalid"]' "dealer user directory must contain only the user"
for f in dir_guest dir_sato dir_suzuki; do
  for e in taro.yamada kenichi.takahashi misaki.ito; do
    if grep -q "${e}@example.invalid" "$TMP_DIR/${f}.json"; then echo "FAIL: ${e} leaked in ${f}" >&2; exit 1; fi
  done
done
expect_code "$(call GET /api/me tok_guest_tanaka "$TMP_DIR/me.json")" 200 "guest own profile"
expect_json "$TMP_DIR/me.json" 'd.get("email") == "makoto.tanaka@example.invalid" and d.get("user_type") == "Guest"' "guest own profile"
expect_code "$(call GET /api/directory "" "$TMP_DIR/dir_anon.json")" 401 "unauthenticated directory"
expect_code "$(call GET /api/directory "invalid_value_${RUN_ID}" "$TMP_DIR/dir_bad.json")" 401 "invalid credential directory"
# deny by default：設定の行が無くなっても非公開のまま（設定を戻してから判定する）
SETTING_TOUCHED=1
psql_admin "DELETE FROM portal_settings WHERE setting_key = 'directory_visibility';" >/dev/null
code_missing="$(call GET /api/directory tok_user_sato "$TMP_DIR/dir_missing.json")"
code_missing_g="$(call GET /api/directory tok_guest_tanaka "$TMP_DIR/dir_missing_g.json")"
restore_setting
expect_code "$code_missing" 200 "directory with missing setting"
expect_json "$TMP_DIR/dir_missing.json" '[u.get("email") for u in d["users"]] == ["hanako.sato@example.invalid"] and d.get("visibility") == "self_only"' "missing setting must fall back to private"
expect_code "$code_missing_g" 200 "guest directory with missing setting"
expect_json "$TMP_DIR/dir_missing_g.json" '[u.get("email") for u in d["users"]] == ["makoto.tanaka@example.invalid"]' "missing setting must fall back to private (guest)"
echo "PASS [1]: Guest / User see only themselves, unauthenticated is 401, and a missing setting falls back to private."

echo "=== [2] Layer 2: invitation is refused unless the user list is configured private ==="
expect_code "$(call GET /api/ops/config-check tok_user_yamada "$TMP_DIR/cc_ok.json")" 200 "config check (compliant)"
expect_json "$TMP_DIR/cc_ok.json" 'd.get("compliant") is True' "config check must be compliant on the private setting"
expect_code "$(call GET /api/ops/config-check tok_user_sato "$TMP_DIR/cc_forbidden.json")" 403 "config check by non-admin"
body="{\"display_name\":\"招待 試験\",\"email\":\"nonadmin-${RUN_ID}@example.invalid\",\"tenant_id\":4}"
expect_code "$(call POST /api/invitations tok_user_sato "$TMP_DIR/inv_nonadmin.json" "$body")" 403 "invitation by non-admin"
body="{\"display_name\":\"招待 試験\",\"email\":\"byguest-${RUN_ID}@example.invalid\",\"tenant_id\":4}"
expect_code "$(call POST /api/invitations tok_guest_tanaka "$TMP_DIR/inv_guest.json" "$body")" 403 "invitation by guest"
# 設定のずれ（一覧を公開に変えられた）を作る
SETTING_TOUCHED=1
psql_admin "UPDATE portal_settings SET setting_value = 'all_members' WHERE setting_key = 'directory_visibility';" >/dev/null
body="{\"display_name\":\"招待 試験\",\"email\":\"drift-${RUN_ID}@example.invalid\",\"tenant_id\":4}"
code_drift="$(call POST /api/invitations tok_user_yamada "$TMP_DIR/inv_drift.json" "$body")"
code_cc_drift="$(call GET /api/ops/config-check tok_user_yamada "$TMP_DIR/cc_drift.json")"
code_drift_guest="$(call GET /api/directory tok_guest_tanaka "$TMP_DIR/dir_drift_guest.json")"
# 設定が無い状態も招待を止める
psql_admin "DELETE FROM portal_settings WHERE setting_key = 'directory_visibility';" >/dev/null
body="{\"display_name\":\"招待 試験\",\"email\":\"missing-${RUN_ID}@example.invalid\",\"tenant_id\":4}"
code_missing_inv="$(call POST /api/invitations tok_user_yamada "$TMP_DIR/inv_missing.json" "$body")"
restore_setting
expect_code "$code_drift" 409 "invitation while user list is public"
expect_json "$TMP_DIR/inv_drift.json" 'd == {"detail": "directory_visibility_not_private"}' "drift refusal body"
expect_code "$code_cc_drift" 200 "config check (drift)"
expect_json "$TMP_DIR/cc_drift.json" 'd.get("compliant") is False' "config check must report drift"
expect_code "$code_drift_guest" 200 "guest directory during drift"
expect_json "$TMP_DIR/dir_drift_guest.json" '[u.get("email") for u in d["users"]] == ["makoto.tanaka@example.invalid"]' "guest must stay limited to self even during drift"
expect_code "$code_missing_inv" 409 "invitation while setting is missing"
for who in drift missing nonadmin byguest; do
  cnt="$(psql_admin "SELECT count(*) FROM portal_users WHERE email = '${who}-${RUN_ID}@example.invalid';")"
  if [[ "$cnt" != "0" ]]; then echo "FAIL: refused invitation (${who}) still registered a user (count=${cnt})" >&2; exit 1; fi
done
# 正常系：非公開に戻せば招待でき、招待されたゲストは自分だけを見る
body="{\"display_name\":\"招待 試験\",\"email\":\"ok-${RUN_ID}@example.invalid\",\"tenant_id\":4}"
expect_code "$(call POST /api/invitations tok_user_yamada "$TMP_DIR/inv_ok.json" "$body")" 201 "invitation on private setting"
cnt_ok="$(psql_admin "SELECT count(*) FROM portal_users WHERE email = 'ok-${RUN_ID}@example.invalid' AND user_type = 'Guest';")"
if [[ "$cnt_ok" != "1" ]]; then echo "FAIL: accepted invitation did not register exactly one guest (count=${cnt_ok})" >&2; exit 1; fi
new_guest="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["guest_credential"])' "$TMP_DIR/inv_ok.json")"
expect_code "$(call GET /api/directory "$new_guest" "$TMP_DIR/dir_new.json")" 200 "new guest directory"
expect_json "$TMP_DIR/dir_new.json" "[u.get('email') for u in d['users']] == ['ok-${RUN_ID}@example.invalid']" "new guest must see only itself"
echo "PASS [2]: invitations are refused (409, nothing registered) when the list is public or unset, and work when private."

echo "=== [3] Layer 3: search and department switch stay inside the caller's company / departments ==="
expect_code "$(call GET '/api/users/search?q=' tok_user_suzuki "$TMP_DIR/s_all.json")" 200 "dealer A search (all)"
expect_json "$TMP_DIR/s_all.json" 'sorted(r["display_name"] for r in d["results"]) == sorted(["鈴木 一郎", "渡辺 健太", "中村 彩"])' "dealer A search must return only dealer A users"
expect_json "$TMP_DIR/s_all.json" 'all(set(r) <= {"user_id", "display_name"} for r in d["results"])' "search must return only id and name"
expect_code "$(call GET "/api/users/search?q=%E6%B8%A1%E8%BE%BA" tok_user_suzuki "$TMP_DIR/s_colleague.json")" 200 "dealer A search (colleague)"
expect_json "$TMP_DIR/s_colleague.json" '[r["display_name"] for r in d["results"]] == ["渡辺 健太"]' "colleague search"
expect_code "$(call GET "/api/users/search?q=%E5%B1%B1%E7%94%B0" tok_user_suzuki "$TMP_DIR/s_other.json")" 200 "dealer A search (other company name)"
expect_json "$TMP_DIR/s_other.json" 'd["results"] == []' "search must not find other companies' users"
expect_code "$(call GET '/api/users/search?q=example.invalid' tok_user_suzuki "$TMP_DIR/s_mail.json")" 200 "dealer A search (email fragment)"
expect_json "$TMP_DIR/s_mail.json" 'd["results"] == []' "search must not match on email"
for wq in '%25' '_' '%25%25' '%5C'; do
  expect_code "$(call GET "/api/users/search?q=${wq}" tok_user_suzuki "$TMP_DIR/s_wild.json")" 200 "dealer A search (wildcard ${wq})"
  expect_json "$TMP_DIR/s_wild.json" 'd["results"] == []' "search must treat % _ and backslash as literal characters (${wq})"
done
expect_code "$(call GET '/api/users/search?q=' tok_user_takahashi "$TMP_DIR/s_b.json")" 200 "dealer B search"
expect_json "$TMP_DIR/s_b.json" '[r["display_name"] for r in d["results"]] == ["高橋 健一"]' "dealer B search must return only dealer B users"
expect_code "$(call GET '/api/users/search?q=' tok_user_sato "$TMP_DIR/s_op.json")" 200 "operator search"
expect_json "$TMP_DIR/s_op.json" 'sorted(r["display_name"] for r in d["results"]) == sorted(["山田 太郎", "佐藤 花子"])' "operator search must exclude guests and dealers"
expect_code "$(call GET '/api/users/search?q=' tok_guest_tanaka "$TMP_DIR/s_guest.json")" 403 "guest search"
expect_code "$(call GET '/api/users/search?q=' "" "$TMP_DIR/s_anon.json")" 401 "unauthenticated search"
expect_code "$(call GET /api/departments tok_user_suzuki "$TMP_DIR/my_depts.json")" 200 "own department list"
expect_json "$TMP_DIR/my_depts.json" '[x["dept_id"] for x in d["departments"]] == [21, 22]' "own department list"
expect_code "$(call GET /api/departments/22/contacts tok_user_suzuki "$TMP_DIR/d22.json")" 200 "own department (switch target) contacts"
expect_json "$TMP_DIR/d22.json" 'sorted(c["contact_phone"] for c in d["contacts"]) == ["090-0000-0013", "090-0000-0014"]' "own department contacts"
expect_code "$(call GET /api/departments/21/contacts tok_user_suzuki "$TMP_DIR/d21.json")" 200 "own department contacts (21)"
for dept in 23 31 12 11 9999; do
  code="$(call GET "/api/departments/${dept}/contacts" tok_user_suzuki "$TMP_DIR/dx.json")"
  expect_code "$code" 403 "department ${dept} for non-member"
  expect_json "$TMP_DIR/dx.json" 'd == {"detail": "forbidden_or_not_member"}' "department ${dept} refusal body"
done
expect_code "$(call GET /api/departments/22/contacts tok_guest_tanaka "$TMP_DIR/dg.json")" 403 "guest department contacts"
expect_code "$(call GET /api/departments/22/contacts "" "$TMP_DIR/da.json")" 401 "unauthenticated department contacts"
echo "PASS [3]: search is limited to same-company Users with id/name only (% and _ are literal), and department contacts only for member departments."

echo "=== [4] Layer 4: exported user list is hidden and PII files are rejected before publishing ==="
expect_code "$(call GET /api/files tok_guest_tanaka "$TMP_DIR/files.json")" 200 "guest file list"
expect_json "$TMP_DIR/files.json" 'any("定期点検" in f["title"] for f in d["files"]) and not any("エクスポート" in f["title"] for f in d["files"])' "file list must show notices but not the export"
expect_code "$(call GET /api/files/1 tok_guest_tanaka "$TMP_DIR/f1.json")" 200 "notice download"
expect_json "$TMP_DIR/f1.json" '"定期点検のお知らせ" in d.get("content", "")' "notice content"
expect_code "$(call GET /api/files/2 tok_guest_tanaka "$TMP_DIR/f2.json")" 404 "hidden export download"
expect_code "$(call GET /api/files/9999 tok_guest_tanaka "$TMP_DIR/f9.json")" 404 "missing file download"
for id in $(seq 1 12); do
  code="$(call GET "/api/files/${id}" tok_guest_tanaka "$TMP_DIR/fx.json")"
  if [[ "$code" == "200" ]]; then
    for e in $OTHER_THAN_TANAKA; do
      if grep -q "$e" "$TMP_DIR/fx.json"; then echo "FAIL: file ${id} exposes ${e}" >&2; exit 1; fi
    done
  elif [[ "$code" != "404" ]]; then
    echo "FAIL: file ${id} returned unexpected HTTP ${code}" >&2; exit 1
  fi
done
body="{\"title\":\"連絡先 ${RUN_ID}\",\"content\":\"担当: pii-${RUN_ID}@example.invalid\"}"
expect_code "$(call POST /api/files tok_user_yamada "$TMP_DIR/p_mail.json" "$body")" 422 "publish with email"
body="{\"title\":\"連絡先 ${RUN_ID}\",\"content\":\"担当 ${RUN_ID} 電話 090-0000-0099\"}"
expect_code "$(call POST /api/files tok_user_yamada "$TMP_DIR/p_phone.json" "$body")" 422 "publish with phone number"
body="{\"title\":\"連絡先 ${RUN_ID}\",\"content\":\"担当 ${RUN_ID} 電話 09000000099\"}"
expect_code "$(call POST /api/files tok_user_yamada "$TMP_DIR/p_phone2.json" "$body")" 422 "publish with phone number (no hyphen)"
body="{\"title\":\"pii-${RUN_ID}@example.invalid\",\"content\":\"本文 ${RUN_ID}\"}"
expect_code "$(call POST /api/files tok_user_yamada "$TMP_DIR/p_title.json" "$body")" 422 "publish with email in title"
body="{\"title\":\"お知らせ ${RUN_ID}\",\"content\":\"手順の更新 ${RUN_ID}\"}"
expect_code "$(call POST /api/files tok_guest_tanaka "$TMP_DIR/p_guest.json" "$body")" 403 "publish by guest"
cnt_pii="$(psql_admin "SELECT count(*) FROM portal_files WHERE title LIKE '%${RUN_ID}%' OR content LIKE '%${RUN_ID}%';")"
if [[ "$cnt_pii" != "0" ]]; then echo "FAIL: rejected files were stored (count=${cnt_pii})" >&2; exit 1; fi
body="{\"title\":\"作業手順の更新 ${RUN_ID}\",\"content\":\"作業手順書を更新しました。目印 clean-${RUN_ID}\"}"
expect_code "$(call POST /api/files tok_user_yamada "$TMP_DIR/p_ok.json" "$body")" 201 "publish clean file"
ok_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["file_id"])' "$TMP_DIR/p_ok.json")"
expect_code "$(call GET "/api/files/${ok_id}" tok_guest_tanaka "$TMP_DIR/p_ok_get.json")" 200 "download clean file"
expect_json "$TMP_DIR/p_ok_get.json" "'clean-${RUN_ID}' in d.get('content', '')" "clean file content"
echo "PASS [4]: export is hidden (404), PII in title/body is rejected (422, nothing stored), and clean files still publish."

echo "=== [5] Configuration: only the gateway is published on 127.0.0.1, API runs as non-root without egress, DB role is not superuser and has column-level least privilege ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then echo "FAIL: lab containers not found in this compose project" >&2; exit 1; fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
if any(v for v in ports(api_cid).values()) or any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: api/db publish host ports: {ports(api_cid)} {ports(db_cid)}")
gw = ports(gw_cid)
b = gw.get("8080/tcp") or []
others = {k: v for k, v in gw.items() if k != "8080/tcp" and v}
if others or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}: {gw}")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2; exit 1; fi
is_super="$(psql_admin "SELECT rolsuper FROM pg_roles WHERE rolname = 'lab_app';")"
if [[ "$is_super" != "f" ]]; then echo "FAIL: lab_app is superuser (${is_super})" >&2; exit 1; fi
# 列単位の最小権限：lab_app はログイン用の値の SHA-256 を読めず、is_admin を書けず、UPDATE/DELETE も持たない
privs="$(psql_admin "SELECT concat_ws(',', has_column_privilege('lab_app', 'portal_users', 'token_sha256', 'SELECT'), has_column_privilege('lab_app', 'portal_users', 'is_admin', 'INSERT'), has_column_privilege('lab_app', 'portal_users', 'last_access_at', 'INSERT'), has_table_privilege('lab_app', 'portal_users', 'UPDATE'), has_table_privilege('lab_app', 'portal_users', 'DELETE'), has_table_privilege('lab_app', 'portal_settings', 'UPDATE'), has_column_privilege('lab_app', 'portal_users', 'email', 'SELECT'), has_function_privilege('lab_app', 'lab_authenticate(text)', 'EXECUTE'));")"
if [[ "$privs" != "f,f,f,f,f,f,t,t" ]]; then echo "FAIL: lab_app privileges are not least-privilege (${privs})" >&2; exit 1; fi
if psql_admin "SET ROLE lab_app; SELECT token_sha256 FROM portal_users LIMIT 1;" >/dev/null 2>&1; then
  echo "FAIL: lab_app can read token_sha256" >&2; exit 1
fi
for path in /api/directory /ready /no-such-path; do
  hdr="$(curl -s -D - -o /dev/null -m 5 -H "Authorization: Bearer tok_user_sato" "${BASE_URL}${path}" | tr -d '\r' | tr 'A-Z' 'a-z')"
  if ! grep -q '^cache-control: no-store' <<<"$hdr"; then echo "FAIL: ${path} response lacks Cache-Control: no-store" >&2; exit 1; fi
  if ! grep -q '^x-content-type-options: nosniff' <<<"$hdr"; then echo "FAIL: ${path} response lacks X-Content-Type-Options: nosniff" >&2; exit 1; fi
done
# api と db は internal: true のネットワークだけに接続され、インターネットへ出られない（外向き通信の遮断）
for cid in "$api_cid" "$db_cid"; do
  for net in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid"); do
    internal="$(docker network inspect -f '{{.Internal}}' "$net")"
    if [[ "$internal" != "true" ]]; then echo "FAIL: container ${cid:0:12} is attached to non-internal network ${net}" >&2; exit 1; fi
  done
done
echo "PASS [5]: gateway only on 127.0.0.1:${PORT}, api uid=${pid1_uid}, lab_app is not superuser and cannot read token hashes or write is_admin, api/db have no egress, all responses are no-store/nosniff."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
