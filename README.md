# Security Copilot Phishing Triage Agent Investigation

Microsoft Security Copilot Phishing Triage Agent に関連するメールアラートを調査するための **KQL と Microsoft Sentinel 向け Azure Workbook** です。

Microsoft Defender / Microsoft Sentinel のログから、最新の分類（True Positive / False Positive）、送信元メールアドレス、メール件名を抽出し、統計・傾向の把握と個別アラートの調査を支援します。

> [!IMPORTANT]
> 本リポジトリは、`Agent` タグが付与されたインシデントに含まれる MDO のユーザー報告メールアラートを、**Agent 関連候補**として扱います。すべての対象アラートを Agent 自身が判定したことを保証するものではありません。判定主体の厳密な確認には Microsoft Defender のアラート変更履歴を使用してください。

# KQL 例
- Advanced Hunting を用いて、KQL で調査
<img width="800" alt="image" src="https://github.com/user-attachments/assets/428e5f72-ab68-4526-b248-e1948b0aedf4" />

- Sentinel Workbook で可視化
<img width="800" alt="image" src="https://github.com/user-attachments/assets/4a2d8ef4-86a8-4112-a2b6-0526aeac9d09" />
<img width="800" alt="image" src="https://github.com/user-attachments/assets/3471aa15-ec9f-4cab-a45e-5f46ab7d4edf" />
<img width="800" alt="image" src="https://github.com/user-attachments/assets/d175c18f-46f5-456e-bc89-c90540e9bb6b" />

## できること

- 最新ログ上の TP / FP、決定、送信元メールアドレス、件名の抽出
- TP / FP 件数と FP 率の可視化
- 送信元メールアドレス Top 10 と分類別内訳
- 分類別の時系列と受信者 Top 10 の表示
- 期間、分類、送信元、件名、受信者、各種 ID による絞り込み
- メール証拠の欠損確認と Defender のアラート画面への遷移

## 提供ファイル

| ファイル | 用途 |
| --- | --- |
| [KQL と実行手順](./お客様向けクエリー案.md) | Advanced Hunting で分類・送信元・件名を抽出。`EmailEvents` でメール情報を補完 |
| [PhishingTriageAgent.workbook](./workbooks/PhishingTriageAgent.workbook) | Sentinel にインポートする Workbook JSON |
| [Workbook の操作ガイド](./workbooks/README.md) | インポート、パラメーター、統計の定義、検証範囲 |
| [build_workbook.py](./workbooks/build_workbook.py) | 共通 KQL・パネル定義から Workbook を再生成するスクリプト |

## 前提条件

### 共通

- Microsoft Defender のインシデントと対象の Microsoft Defender for Office 365（MDO）アラートが Microsoft Sentinel に取り込まれていること
- `SecurityIncident` と `SecurityAlert` を参照できること
- 対象データへのログ参照権限があること
- 検索対象のログに `Agent` タグと対象アラートの情報が保持されていること

Agent の利用条件・ライセンス・権限は製品の最新ドキュメントを確認してください。本リポジトリは Agent の有効化やデプロイを行いません。

### KQL と Workbook の違い

| 項目 | Advanced Hunting 用 KQL | Sentinel Workbook |
| --- | --- | --- |
| 必要なテーブル | `SecurityIncident`、`SecurityAlert`、`EmailEvents` | `SecurityIncident`、`SecurityAlert` |
| メール情報 | `EmailEvents` の非空値を優先し、なければアラート証拠から補完 | アラートの `Entities` 内のメール証拠を使用 |
| 分類 | TP / FP を抽出 | TP / FP、未分類、その他を表示・選択 |
| 集計単位 | インシデント・アラート・メール証拠単位の一覧 | サマリーはアラート単位、詳細はメール証拠単位 |

`EmailEvents` が Advanced Hunting から参照できても、Sentinel の Log Analytics ワークスペースから参照できるとは限りません。Workbook はこの依存を避けています。そのため、両者の送信元・件名の補完状況や件数は一致しない場合があります。

## クイックスタート

### 1. KQL で一覧を取得

1. Microsoft Defender の **高度なハンティング / Advanced Hunting** を開きます。
2. Sentinel の対象ワークスペースを参照できることを確認します。
3. [KQL と実行手順](./お客様向けクエリー案.md) のクエリーを貼り付けます。
4. 検索期間を「クエリ内で設定する」にし、必要に応じて先頭の `ago(30d)` を変更して実行します。

主な出力は `Verdict`、`AlertDetermination`、`SenderFromAddress`、`SenderMailFromAddress`、`Subject`、`Recipient`、各種 ID、`AlertLink` です。

### 2. Workbook をインポート

1. Azure ポータルで **Microsoft Sentinel → 対象ワークスペース → ブック / Workbooks** を開き、新しいブックを作成します。
2. **編集 → 詳細エディター / Advanced Editor** を開きます。種類の選択がある場合は **Gallery Template** を選びます。
3. [Workbook JSON](./workbooks/PhishingTriageAgent.workbook) の内容全体を貼り付け、適用します。ARM デプロイテンプレートではありません。
4. **Sentinel ワークスペース** を選択し、期間・フィルターを設定します。
5. データと表示を確認し、保存先を指定して保存します。

Workbook の保存には、保存先への適切な書き込み権限が必要です。ダウンロードや JSON の生成だけでは Azure リソースは作成されません。

詳細は [Workbook の操作ガイド](./workbooks/README.md) を参照してください。

## Workbook の構成

| パネル | 内容 |
| --- | --- |
| サマリー | 対象アラート数、TP、FP、FP 率、未分類、その他 |
| 分類の内訳 | 最新分類別のアラート数 |
| 時系列 | 最新アラートログの更新時刻別・分類別の分布 |
| 送信元 Top 10 | 選択した P2 / P1 ごとのアラート数と TP / FP 内訳 |
| 受信者 Top 10 | 受信者ごとのアラート数 |
| データ品質 | From、MAIL FROM、件名、メール ID の欠損アラート数 |
| 調査一覧 | メール情報、分類、各種 ID、状態、Defender の参照リンク |

### 調査用パラメーター

- **ワークスペース・期間**：参照先とログの検索期間を指定
- **分類**：すべて / TP / FP / 未分類 / その他
- **送信元属性**：From / P2 または MAIL FROM / P1
- **時系列の粒度**：1 時間 / 6 時間 / 1 日 / 7 日
- **送信元・件名・受信者**：大文字・小文字を区別しない部分一致
- **インシデント ID / 番号**：Defender ID または Sentinel 番号の完全一致
- **アラート ID**：Sentinel GUID または Defender の `fa...` ID の部分一致

### 調査例

1. 分類を **TP** にして、送信元 Top 10 を確認します。
2. 気になるアドレスを送信元フィルターへ入力します。
3. 件名や受信者でさらに絞り込み、調査一覧からアラートを開きます。
4. Defender の変更履歴で判定主体と更新時刻を確認します。
5. 理由が必要な場合は、利用可能なインシデントの Agent カードの **分類の表示** を確認し、アラート ID と実行・更新時刻を照合します。

## データの読み方

### 送信元の P2 / P1

| 列 | 意味 |
| --- | --- |
| `SenderFromAddress` | From / P2。メールの `From:` ヘッダーに記録され、受信者に差出人として表示されるアドレス |
| `SenderMailFromAddress` | MAIL FROM / P1。SMTP の配送時に使用され、配送エラーの返送先になるエンベロープ送信者アドレス |

メール配信サービスなどでは両者が異なることがあります。不一致だけでフィッシングとは判断できません。また、どちらも実際に送信した人物の本人性を保証しません。P2 が欠損していても P1 で上書きしません。

### `EmailEventMatched`

Advanced Hunting 用 KQL の補完状況を示す列です。

- `1`：`NetworkMessageId` と受信者の両方が `EmailEvents` に一致
- `0`：検索対象の `EmailEvents` に対応する行が見つからない

`0` は Agent の失敗や不正なメールを示しません。メールイベントの検索期間・保持期間・収集範囲、結合キーの欠損や不一致などが原因候補です。アラート側の証拠から情報を取得できるため、`0` でも送信元・件名が表示される場合があります。この列は `EmailEvents` を使用しない Workbook にはありません。

### FP 率と件数

```text
FP 率 = FP / (TP + FP) × 100
```

未分類・その他は分母に含めず、分母が 0 の場合は `N/A` です。これは分類の構成比であり、**Agent の精度や誤判定率を測定する指標ではありません**。

Workbook のサマリーと時系列では `TenantId + SystemAlertId` で重複を除外します。送信元・受信者 Top 10 は各アドレス内で同じアラートを 1 回だけ数えます。同じアラートが複数のアドレスに関連する場合、Top 10 の合計はサマリーと一致しないことがあります。

調査一覧のみ最新 1,000 行に制限し、統計にはこの上限を適用しません。

## 重要な制約

- **Agent による判定の厳密な限定はできません。** インシデントの `Agent` タグは、関連するすべてのアラートの判定主体・処理完了を証明しません。
- **分類は検索期間内の最新ログの値です。** Agent 実行時点の不変な結果ではなく、人や他の自動化による変更も反映され得ます。
- **時系列は判定実行履歴ではありません。** 最新の `SecurityAlert.TimeGenerated` の分布です。更新により計上先が移動することがあり、Agent 実行数やメール受信数の推移とは異なります。
- **検索期間はログ時刻に適用します。** 期間内に更新ログがなければ、過去に Agent が関係したアラートでも対象外になる場合があります。
- **自然言語の判定理由は取得しません。** 検証では分類・変更履歴と理由カードの内容が一致しない実例がありました。理由の照合には個別確認が必要です。
- **すべてのメールアラートが対象ではありません。** 現在は、製品名が `Office 365 Advanced Threat Protection`、アラート名が `Email reported by user as malware or phish` で始まるものを対象にしています。異なる検出・製品名・タグには調整が必要です。
- 各パネルは個別にクエリーを実行します。期間やデータ量に応じて、クエリー負荷および環境の料金体系に基づく費用が発生する場合があります。

## トラブルシューティング

| 症状 | 確認事項 |
| --- | --- |
| テーブルが見つからない | 対象ワークスペース、データ取り込み、実行環境、参照権限を確認 |
| 結果が 0 件 | 期間、`Agent` タグ、製品名・アラート名、フィルター、最新ログの有無を確認 |
| P2 の送信元が空欄 | メール証拠に値があるかを確認。必要に応じて P1 を別属性として調査 |
| KQL と Workbook で値・件数が異なる | `EmailEvents` による補完、未分類の扱い、集計単位、期間の違いを確認 |
| FP のみのフィルターで FP 率が 100% | フィルター後の TP + FP が分母になるため、正常な動作 |
| グラフにデータが表示されない | まずパネルのクエリーエラーと権限を確認。エラーを「対象 0 件」と解釈しない |

## Workbook の再生成

生成済みの Workbook をインポートするだけなら Python は不要です。パネルや共通 KQL を変更する場合は、リポジトリのルートから次を実行します。

```powershell
python .\workbooks\build_workbook.py
```

Python 標準ライブラリのみを使用します。変更は [生成スクリプト](./workbooks/build_workbook.py) に加え、生成した [Workbook](./workbooks/PhishingTriageAgent.workbook) を再インポートしてください。

## 検証状況

- Advanced Hunting で、実データを使用した分類・送信元・件名の抽出を確認
- Workbook JSON の公式スキーマへの適合を確認
- 共通 KQL と各パネルの処理について、実データ・合成データで集計、複合フィルター、重複除外、欠損、引用符・日本語、0 件、Top 10、一覧上限を確認

**Azure ポータルへの Workbook インポート、UI 上のパラメーター展開・グラフ描画、対象ワークスペースの Log Analytics API での実行、Azure リソースへの保存は未確認です。** 利用環境で確認してから運用してください。詳細は [Workbook の検証範囲](./workbooks/README.md#検証結果2026-年-12-月-2-日) を参照してください。

## 公開・共有時の注意

> [!WARNING]
> 作業フォルダー全体を、そのまま公開リポジトリへアップロードしないでください。

- 公開対象は、レビュー済みの汎用 KQL、Workbook、生成スクリプト、利用手順に限定してください。
- 実テナントの検証レポート、作業指示、ログ、クエリー結果、CSV、画面キャプチャ、ローカル設定は、公開対象から分離してください。
- テナント ID、ユーザー情報、メールアドレス・件名・本文、アラート ID、実行履歴、認証情報がファイルや Git 履歴に残っていないか確認してください。
- 問題報告や Pull Request に実データを添付せず、匿名化した最小の再現例を使用してください。
- Base64 は暗号化ではありません。検索パラメーターや保存した Workbook に機密情報を含めないよう注意してください。

## サポート・ライセンス

本リポジトリは調査支援用のサンプルであり、Microsoft の公式製品や公式サポート提供物ではありません。製品の仕様変更や環境差により調整が必要になる場合があります。

ライセンスは公開前に決定し、必要なライセンスファイルを追加してください。現時点でライセンスファイルは含まれていません。

## 参考情報

- [Microsoft Defender: Phishing Triage Agent](https://learn.microsoft.com/en-us/defender-xdr/phishing-triage-agent)
- [Azure Workbooks の概要](https://learn.microsoft.com/en-us/azure/azure-monitor/visualize/workbooks-overview)
- [Workbook パラメーター](https://learn.microsoft.com/en-us/azure/azure-monitor/visualize/workbooks-parameters)
- [Workbook JSON スキーマ](https://github.com/microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json)
