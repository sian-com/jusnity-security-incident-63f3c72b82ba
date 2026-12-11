# jusnity-security-incident-63f3c72b82ba

2026年1月27日に公開された全国共済農業協同組合連合会（JA共済連）の公式発表「[システム設定の不備により個人情報が閲覧可能となっていた事象についてのお詫び](https://www.ja-kyosai.or.jp/info/2025/20260126.html)」で公表された構造（共有の情報共有・管理システムで、「システム設定の不備」により組織の管理者が本来は閲覧できない他の組織の個人情報を閲覧できた）を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[https://jusnity.shian.space/blog/security-incident-63f3c72b82ba/](https://jusnity.shian.space/blog/security-incident-63f3c72b82ba/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、全国共済農業協同組合連合会（JA共済連）および各地の農業協同組合と提携・認定・公式の関係にはありません。実際のシステムを再現・特定したものではありません。
> - 公式発表には、どの設定がどう誤っていたか、システムの名称・製品・構成、復旧の方法、閲覧された件数は書かれていません。これらは推測せず、教材用に創作した最小構成（架空の3団体・架空の契約者5件）で置き換えています。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード）を含む意図的な脆弱環境です。インターネットへ公開したり本番・社内システムへ流用したりしないでください。
> - **隔離条件**：**Docker Engine 28.0.0 以降**を推奨します（共有ネットワークに接続された端末で `main` を動かす場合は必須。Engine 28.0.0 未満では `127.0.0.1` に出したポートへ同じ L2 セグメントの他の端末から届く場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧せず、演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main`（現在） | **脆弱な構成のみ** | 不備の再現と、人またはAIエージェントによる多層修正の練習（解答なし） |
| `solution` | **多層修正済み構成 ＋ 厳密検証スクリプト** | 修正後の答え合わせ用（`git checkout solution` で確認） |

## 構成図（`main` ブランチ）

```text
[組織の管理者（東・西・南の3団体）]
   └─(Bearer トークン)─▶ [Nginx 127.0.0.1:23540] ─▶ [FastAPI :8000] ─▶ [PostgreSQL]
        ・閲覧範囲を設定 admin_view_settings.org_admin_view_scope の値だけで決めている
        ・その設定が 'all_orgs'（全組織）になっており、東団体の管理者に西・南団体の
          契約者（氏名・生年月日・住所・メールアドレス等）まで返る（公表された構造）
        ・設定値を検証する仕組みが DB に無く、誤った値をそのまま保存できる
        ・アプリの DB ロール portal_app が SUPERUSER で、組織ごとの行の分離（RLS）が無い
        ・access_audit_logs はあるが、誰がどの契約者を閲覧したかを何も記録しない
```

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表（2026年1月27日）で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| JA共済連が管理しJAが使う情報共有・管理システムで、本年1月14日（水）8:00~9:20の間、「システム設定の不備」により、JAの管理者が本来は閲覧できない他のJAの契約者・関係者の個人情報が閲覧可能な状態だった | 架空の3団体（`ORG-EAST`・`ORG-WEST`・`ORG-SOUTH`）が共有する管理 API `/api/admin/contracts` が、設定 `org_admin_view_scope` の値だけで閲覧範囲を決め、その値が `all_orgs` のため他団体の契約者まで返す構成（**設定層**）。どの設定がどう誤っていたか、8:00 のきっかけ、9:20 の復旧方法は公表されていないため再現しない |
| 閲覧可能だった情報は、共済契約者・被共済者の氏名、生年月日、住所、メールアドレス等（マイナンバーカードやクレジットカード情報など財産的被害につながる情報は含まない） | 架空の契約者5件（`holder_name`・`insured_name`・`birth_date`・`address`・`email`・`phone`）。マイナンバー・カード情報に当たる列は置かない |
| JA外への流出や、閲覧可能だったJAでの情報の保存等の二次被害は確認されていない。実際に閲覧された件数・人数、閲覧の記録の確認方法は書かれていない | 教材独自の監査テーブル `access_audit_logs`。`main` では何も記録しない状態とし、`solution` で閲覧・拒否の両方を個人情報なしで記録（**監査記録層**。教材用に足した関連対策） |
| 再発防止は「よりシステム開発・管理に対する態勢強化に努めてまいります」の方針1文のみ（具体策の記載なし） | 教材用に足した関連対策として、アプリが設定に頼らず自組織に絞る**アプリ境界層**、DB の行レベル分離（RLS）と最小権限の **DB分離層**、自動検証スクリプト `verify_fixed.sh` を `solution` に用意 |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `23540`）で変更できます（`.env` ではなくシェルの環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して不備を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

デモ用のトークン：`tok_admin_east`（東団体の管理者）、`tok_admin_west`（西団体）、`tok_admin_south`（南団体）。

```bash
curl -s -H "Authorization: Bearer tok_admin_east" http://127.0.0.1:23540/api/admin/contracts
curl -s -H "Authorization: Bearer tok_admin_east" http://127.0.0.1:23540/api/admin/contracts/CT-2001
```

### 2. 4つの観点（設定・アプリ境界・DB分離・監査記録）を修正する

1. **設定層**：`admin_view_settings` の `org_admin_view_scope` を `own_org` に戻し、`db/init.sql` で組織の管理者の閲覧範囲を `own_org` 以外にできないよう DB で拒否すること（CHECK 制約やトリガーなど）。アプリ接続ロールからは設定表を更新できないようにすること。
2. **アプリ境界層**：`/api/admin/contracts` と `/api/admin/contracts/{contract_code}` で、設定値に関係なく、ログインした管理者の所属組織の契約者だけを返すこと。他の組織の契約・存在しない契約は同じ形の `404`（または `403`）、未認証・無効なトークンは `401` で拒否すること。
3. **DB分離層**：アプリ接続ロールを非スーパーユーザー・`BYPASSRLS` なしにし、`coverage_contracts` に組織ごとの行レベルセキュリティ（RLS）を設定して、組織の文脈（例：`app.current_org_id`）が無い接続からは行を読めないようにすること。契約者表への不要な `INSERT`・`UPDATE`・`DELETE` 権限を外すこと。
4. **監査記録層**：一覧・詳細の取得（許可と拒否の両方）を、氏名・住所・メールアドレスなどの個人情報やトークンを含めずに `access_audit_logs` へ記録すること（誰が・どの組織として・何を・許可/拒否・件数）。アプリ接続ロールからは監査記録を読む・書き換える・消すことができない（追記だけ）ようにすること。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose のプロジェクト名を分けているため、**ブランチを切り替える前に必ず現在のブランチ側で `docker compose down -v` を実行してポートとボリュームを解放してください**。

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/security-incident-63f3c72b82ba/](https://jusnity.shian.space/blog/security-incident-63f3c72b82ba/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)
