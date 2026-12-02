import json
from pathlib import Path
from textwrap import dedent
from uuid import NAMESPACE_URL, uuid5


OUTPUT = Path(__file__).with_name("PhishingTriageAgent.workbook")

BASE_QUERY = dedent(r"""
let WindowStart = {TimeRange:start};
let WindowEnd = {TimeRange:end};
let VerdictFilter = base64_decode_tostring('{VerdictFilter:base64}');
let SenderField = base64_decode_tostring('{SenderField:base64}');
let SenderSearch = trim(@"\s+", base64_decode_tostring('{SenderSearch:base64}'));
let SubjectSearch = trim(@"\s+", base64_decode_tostring('{SubjectSearch:base64}'));
let RecipientSearch = trim(@"\s+", base64_decode_tostring('{RecipientSearch:base64}'));
let IncidentSearch = trim(@"\s+", base64_decode_tostring('{IncidentSearch:base64}'));
let AlertSearch = trim(@"\s+", base64_decode_tostring('{AlertSearch:base64}'));
let Grain = base64_decode_tostring('{Grain:base64}');
let TimeBin = case(Grain == "1h", 1h, Grain == "6h", 6h, Grain == "7d", 7d, 1d);
let Membership = SecurityIncident
| where TimeGenerated between (WindowStart .. WindowEnd)
| summarize arg_max(TimeGenerated, *) by TenantId, IncidentName
| mv-expand Label=Labels
| where tostring(Label.labelName) =~ "Agent"
| mv-expand SystemAlertId=AlertIds to typeof(string)
| summarize
    DefenderIncidentIds=make_set(tostring(ProviderIncidentId)),
    SentinelIncidentNumbers=make_set(tostring(IncidentNumber))
  by TenantId, SystemAlertId;
let CandidateAlerts = materialize(
    SecurityAlert
    | where TimeGenerated between (WindowStart .. WindowEnd)
    | summarize arg_max(TimeGenerated, *) by TenantId, SystemAlertId
    | where ProductName == "Office 365 Advanced Threat Protection"
    | where AlertName startswith "Email reported by user as malware or phish"
    | project TenantId, SystemAlertId, AlertSnapshotTime=TimeGenerated,
        AlertName, AlertLink, Status, ExtendedProperties, Entities
    | join kind=inner Membership on TenantId, SystemAlertId
    | extend Properties=parse_json(ExtendedProperties)
    | extend
        AlertClassification=tostring(Properties.Classification),
        Determination=tostring(Properties.Determination)
    | extend Verdict=case(
        AlertClassification =~ "truePositive", "TP",
        AlertClassification =~ "falsePositive", "FP",
        isempty(AlertClassification), "Unclassified", "Other")
    | project-away Properties, ExtendedProperties, TenantId1, SystemAlertId1
);
let MailEvidence = CandidateAlerts
| mv-expand Mail=parse_json(Entities)
| where tostring(Mail.Type) =~ "mailMessage"
| project TenantId, SystemAlertId,
    SenderFromAddress=tostring(Mail.P2Sender),
    SenderMailFromAddress=tostring(Mail.P1Sender),
    Subject=tostring(Mail.Subject),
    Recipient=tostring(Mail.Recipient),
    NetworkMessageId=tostring(Mail.NetworkMessageId)
| distinct TenantId, SystemAlertId, SenderFromAddress, SenderMailFromAddress,
    Subject, Recipient, NetworkMessageId;
let FilteredMailRows = materialize(
    CandidateAlerts
    | project-away Entities
    | join kind=leftouter MailEvidence on TenantId, SystemAlertId
    | extend Sender=tolower(iff(
        SenderField == "P1", SenderMailFromAddress, SenderFromAddress))
    | where VerdictFilter == "All" or Verdict == VerdictFilter
    | where isempty(SenderSearch) or Sender contains SenderSearch
    | where isempty(SubjectSearch) or Subject contains SubjectSearch
    | where isempty(RecipientSearch) or Recipient contains RecipientSearch
    | where isempty(IncidentSearch)
        or set_has_element(DefenderIncidentIds, IncidentSearch)
        or set_has_element(SentinelIncidentNumbers, IncidentSearch)
    | where isempty(AlertSearch)
        or SystemAlertId contains AlertSearch or AlertLink contains AlertSearch
    | project TenantId, SystemAlertId, AlertSnapshotTime,
        Verdict, AlertClassification, Determination,
        Sender, SenderFromAddress, SenderMailFromAddress, Subject, Recipient,
        NetworkMessageId, DefenderIncidentIds, SentinelIncidentNumbers,
        Status, AlertName, AlertLink
);
let FilteredAlerts = FilteredMailRows
| summarize arg_max(AlertSnapshotTime, *) by TenantId, SystemAlertId;
""").strip()

SUMMARY_QUERY = dedent("""
let Summary = FilteredAlerts
| summarize Total=count(), TP=countif(Verdict == "TP"),
    FP=countif(Verdict == "FP"),
    Unclassified=countif(Verdict == "Unclassified"),
    Other=countif(Verdict == "Other");
union
    (Summary | project Metric="対象アラート", Value=tostring(Total), Sort=1),
    (Summary | project Metric="True Positive", Value=tostring(TP), Sort=2),
    (Summary | project Metric="False Positive", Value=tostring(FP), Sort=3),
    (Summary | project Metric="FP 率（TP + FP が分母）",
        Value=iff(TP + FP == 0, "N/A",
            strcat(round(100.0 * FP / (TP + FP), 1), "%")), Sort=4),
    (Summary | project Metric="未分類", Value=tostring(Unclassified), Sort=5),
    (Summary | project Metric="その他の分類", Value=tostring(Other), Sort=6)
| order by Sort asc
| project Metric, Value
""").strip()

SENDER_COUNTS = dedent("""
FilteredMailRows
| where isnotempty(Sender)
| summarize by Sender, TenantId, SystemAlertId, Verdict
| summarize Alerts=count(), TP=countif(Verdict == "TP"),
    FP=countif(Verdict == "FP"),
    Unclassified=countif(Verdict == "Unclassified"),
    Other=countif(Verdict == "Other") by Sender
| extend FPRate=iff(TP + FP == 0, real(null), round(100.0 * FP / (TP + FP), 1))
| order by Alerts desc, Sender asc
| take 10
""").strip()

DETAIL_QUERY = dedent("""
FilteredMailRows
| order by AlertSnapshotTime desc, SystemAlertId asc
| take 1000
| project AlertSnapshotTime, Verdict, AlertClassification, Determination,
    SenderFromAddress, SenderMailFromAddress, Subject, Recipient,
    NetworkMessageId, DefenderIncidentIds, SentinelIncidentNumbers,
    SystemAlertId, Status, AlertLink
""").strip()


def parameter(name, label, kind, value, **settings):
    return {
        "id": str(uuid5(NAMESPACE_URL, "phishing-triage-workbook/" + name)),
        "version": "KqlParameterItem/1.0",
        "name": name,
        "label": label,
        "type": kind,
        "value": value,
        **settings,
    }


def dropdown(name, label, choices, value):
    return parameter(
        name, label, 2, value, isRequired=True,
        jsonData=json.dumps(
            [{"value": key, "label": text} for key, text in choices],
            ensure_ascii=False,
        ),
    )


def query_item(name, title, suffix, visualization="table", width="100", **settings):
    return {
        "type": 3,
        "name": name,
        "customWidth": width,
        "content": {
            "version": "KqlItem/1.0",
            "title": title,
            "query": BASE_QUERY + "\n" + suffix,
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
            "crossComponentResources": ["{Workspace}"],
            "timeContextFromParameter": "TimeRange",
            "visualization": visualization,
            "size": 0,
            "noDataMessage": "条件に一致するデータがありません。期間・フィルター・収集設定を確認してください。",
            "showExportToExcel": True,
            **settings,
        },
    }


def build_workbook():
    parameters = [
        parameter(
            "Workspace", "Sentinel ワークスペース", 5, "",
            isRequired=True,
            typeSettings={
                "resourceTypeFilter": {
                    "microsoft.operationalinsights/workspaces": True,
                },
                "additionalResourceOptions": [],
            },
        ),
        parameter(
            "TimeRange", "検索期間（ログ時刻）", 4,
            {"durationMs": 2592000000}, isRequired=True,
            typeSettings={
                "selectableValues": [
                    {"durationMs": days * 86400000} for days in (1, 3, 7, 14, 30, 90)
                ],
                "allowCustom": True,
            },
        ),
        dropdown(
            "VerdictFilter", "最新ログの分類",
            [("All", "すべて"), ("TP", "True Positive"), ("FP", "False Positive"),
             ("Unclassified", "未分類"), ("Other", "その他")], "All",
        ),
        dropdown(
            "SenderField", "送信元の集計・検索対象",
            [("P2", "From / P2（表示上の差出人）"),
             ("P1", "MAIL FROM / P1（配送上の送信者）")], "P2",
        ),
        dropdown(
            "Grain", "時系列の粒度",
            [("1h", "1 時間"), ("6h", "6 時間"), ("1d", "1 日"), ("7d", "7 日")],
            "1d",
        ),
        *[
            parameter(name, label, 1, "", isRequired=False)
            for name, label in [
                ("SenderSearch", "送信元（部分一致）"),
                ("SubjectSearch", "メール件名（部分一致）"),
                ("RecipientSearch", "受信者（部分一致）"),
                ("IncidentSearch", "インシデント ID / 番号（完全一致）"),
                ("AlertSearch", "アラート ID（GUID / fa… 部分一致）"),
            ]
        ],
    ]
    items = [
        {
            "type": 1, "name": "scope-and-limitations",
            "content": {"json": (
                "# Phishing Triage Agent 関連アラート\n"
                "### 最新の分類・送信元・傾向の調査\n"
                "> **Agent タグを持つインシデントに属する、MDO ユーザー報告アラートの候補です。** "
                "全件が Agent 自身により判定されたとは保証しません。厳密な確認は Defender の変更履歴で行ってください。\n\n"
                "- 分類は検索期間内の最新アラートログの値です。Agent 実行時点の不変な結果や理由本文ではありません。\n"
                "- 時系列は **最新アラートログの更新時刻別** です。Agent の実行数・判定時刻やメール受信数の推移ではありません。\n"
                "- Sentinel の `SecurityIncident` / `SecurityAlert` のみ使用。`EmailEvents` は不要です。"
                "送信元・件名はアラート内のメール証拠を使用するため、先の EmailEvents 補完版と異なる場合があります。"
            )},
        },
        {
            "type": 9, "name": "filters",
            "content": {
                "version": "KqlParameterItem/1.0",
                "style": "above", "parameters": parameters,
            },
        },
        query_item(
            "summary", "サマリー（フィルター適用後・重複除外アラート数）",
            SUMMARY_QUERY, "tiles",
            tileSettings={
                "titleContent": {"columnMatch": "Metric", "formatter": 1},
                "leftContent": {"columnMatch": "Value", "formatter": 1},
                "showBorder": True, "size": "auto",
            },
        ),
        query_item(
            "verdict-distribution", "最新分類の内訳",
            "FilteredAlerts\n| summarize Alerts=count() by Verdict\n| order by Alerts desc",
            "piechart", "40",
            chartSettings={"xAxis": "Verdict", "yAxis": ["Alerts"], "showLegend": True},
        ),
        query_item(
            "verdict-trend", "最新ログの更新時刻別アラート数（Agent 判定実行数ではありません）",
            "FilteredAlerts\n"
            "| make-series Alerts=count() default=0 on AlertSnapshotTime "
            "from WindowStart to WindowEnd step TimeBin by Verdict",
            "timechart", "60",
            chartSettings={
                "xAxis": "AlertSnapshotTime", "yAxis": ["Alerts"],
                "group": "Verdict", "showLegend": True,
            },
        ),
        query_item(
            "sender-top10-chart", "送信元 Top 10（選択した P2 / P1・アラート数）",
            SENDER_COUNTS + "\n| project Sender, Alerts", "barchart", "50",
            chartSettings={"xAxis": "Sender", "yAxis": ["Alerts"], "showLegend": False},
        ),
        query_item(
            "sender-top10-table", "送信元 Top 10 の TP / FP 内訳",
            SENDER_COUNTS, width="50",
            gridSettings={
                "filter": True, "rowLimit": 10,
                "labelSettings": [
                    {"columnId": "FPRate", "label": "FP 率 (%)：TP+FP が分母"},
                ],
            },
        ),
        query_item(
            "recipient-top10", "受信者 Top 10（アラート数）",
            "FilteredMailRows\n| where isnotempty(Recipient)\n"
            "| summarize by Recipient, TenantId, SystemAlertId\n"
            "| summarize Alerts=count() by Recipient\n"
            "| order by Alerts desc, Recipient asc\n| take 10",
            "barchart", "50",
            chartSettings={"xAxis": "Recipient", "yAxis": ["Alerts"], "showLegend": False},
        ),
        query_item(
            "data-quality", "メール証拠の欠損（アラート数）",
            dedent("""
            FilteredMailRows
            | summarize HasP2=max(toint(isnotempty(SenderFromAddress))),
                HasP1=max(toint(isnotempty(SenderMailFromAddress))),
                HasSubject=max(toint(isnotempty(Subject))),
                HasMessageId=max(toint(isnotempty(NetworkMessageId)))
              by TenantId, SystemAlertId
            | summarize Alerts=count(), MissingP2=countif(HasP2 == 0),
                MissingP1=countif(HasP1 == 0),
                MissingSubject=countif(HasSubject == 0),
                MissingMessageId=countif(HasMessageId == 0)
            """).strip(),
            width="50",
        ),
        {
            "type": 1, "name": "investigation-help",
            "content": {"json": (
                "## アラート調査\n"
                "Top 10 の送信元を「送信元」フィルターへ入力して絞り込み、"
                "件名・受信者・インシデント・アラート ID を組み合わせて調査してください。"
                "フィルターを空欄に戻すと解除されます。大文字・小文字を区別しない部分一致です"
                "（インシデントだけは完全一致）。\n\n"
                "**統計はアラート単位、下の一覧はメール証拠単位** です。"
                "一つのアラートが複数送信元・受信者に関係する場合、各 Top 10 の合計は"
                "サマリーと一致しないことがあります。P2 欠損を P1 で上書きしません。"
                "一覧は最新 1,000 行まで。統計にはこの上限を適用しません。"
            )},
        },
        query_item(
            "alert-details", "メール証拠の調査一覧（最新 1,000 行）",
            DETAIL_QUERY,
            gridSettings={
                "filter": True, "rowLimit": 1000,
                "formatters": [{
                    "columnMatch": "AlertLink", "formatter": 1,
                    "formatOptions": {"linkTarget": "Url", "linkLabel": "Defender で開く"},
                }],
            },
        ),
    ]
    return {
        "version": "Notebook/1.0",
        "$schema": "https://github.com/microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json",
        "items": items,
        "isLocked": False,
        "fallbackResourceIds": [],
    }


if __name__ == "__main__":
    OUTPUT.write_text(
        json.dumps(build_workbook(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(OUTPUT)
