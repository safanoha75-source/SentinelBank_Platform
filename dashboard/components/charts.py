"""
Rich Interactive Plotly Visualization Library for SentinelBank — Platform Cyber Attack.
Contains 25+ Cyber-SOC dark-mode Plotly figure builders covering:
  - Unified Executive Overview (Sunburst, Treemap, Outcome Breakdown, Operational Errors, Polar Radar)
  - SQLI Guard (Bubble Scatter, Violin/Box, Cohen's d Divergent Bar, Duplicate Stack, IQR Outliers,
    Spearman Lollipop, 6-Model Leaderboard, 4-View Sensitivity Audit, Confusion Matrix, Score Histogram, Feature Importance)
  - Financial Fraud / PaySim (Dual-Axis Temporal Drift Area, Hypotheses H1-H4 Grouped Matrix,
    Transaction Funnel/Treemap, Split Escalation, Tukey IQR, Multi-Stage 5-Model Comparison,
    5-Model Radar Polygon, Side-by-Side Pre-Tx vs Post-Tx Confusion Matrices, Gain Importance, Waterfall Flow)
  - Network Intrusion / LSNM2024 (16-Class Treemap & Bar, Label-Provenance Sunburst, Behavioral Bubble Scatter,
    Attack Family Violin/Box, Binary 5-Model Leaderboard, 16-Class Recall/Precision/F1 Grouped Bar & Polar Radar,
    Top-15 Feature Importance, Top-3 Live Family Probabilities)
  - Live Cyber-SOC Speedometer Risk Gauges
"""
from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots

# Cyber-SOC Neon Dark Palette
BG_TRANSPARENT = "rgba(0,0,0,0)"
BG_CARD = "#0f172a"
GRID_COLOR = "rgba(148, 163, 184, 0.14)"
TEXT_COLOR = "#e2e8f0"
MUTED_COLOR = "#94a3b8"

CYAN = "#00e5ff"
BLUE = "#3b82f6"
EMERALD = "#10b981"
CRIMSON = "#ff2e55"
AMBER = "#f59e0b"
VIOLET = "#8b5cf6"
PINK = "#ec4899"
TEAL = "#14b8a6"

DOMAIN_COLORS = {
    "SQLI": CYAN,
    "FRAUD": AMBER,
    "NETWORK": VIOLET,
}


def _style(fig: go.Figure, title: str = "", height: int = 400, margin: dict | None = None) -> go.Figure:
    fig.update_layout(
        title=dict(text=title, font=dict(size=13.5, color="#f8fafc", family="Segoe UI, Inter, sans-serif"), x=0.01, y=0.97, xanchor="left"),
        paper_bgcolor=BG_TRANSPARENT,
        plot_bgcolor=BG_TRANSPARENT,
        font=dict(color=TEXT_COLOR, family="Segoe UI, Inter, sans-serif", size=11.5),
        autosize=True,
        height=height,
        margin=margin or dict(l=52, r=26, t=64, b=56),
        legend=dict(
            orientation="h", yanchor="top", y=-0.24, xanchor="center", x=0.5,
            bgcolor="rgba(15,23,42,0.75)", bordercolor="#1e293b", borderwidth=1, font=dict(size=10.5),
        ),
        hoverlabel=dict(bgcolor="#0f172a", bordercolor=CYAN, font=dict(color="#f8fafc", size=12)),
    )
    fig.update_xaxes(gridcolor=GRID_COLOR, zerolinecolor=GRID_COLOR, showline=False, automargin=True)
    fig.update_yaxes(gridcolor=GRID_COLOR, zerolinecolor=GRID_COLOR, showline=False)
    return fig


def empty_fig(message: str = "No data available for this selection", height: int = 340) -> go.Figure:
    fig = go.Figure()
    fig.add_annotation(text=message, x=0.5, y=0.5, xref="paper", yref="paper", showarrow=False,
                       font=dict(size=13, color=MUTED_COLOR))
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    return _style(fig, "", height=height)


# ==============================================================================
# A. UNIFIED INTELLIGENCE CENTER CHARTS
# ==============================================================================
def fig_unified_sunburst(domain_summary: list[dict[str, Any]]) -> go.Figure:
    if not domain_summary:
        return empty_fig("Run Step 6 SQL loader to populate Unified Sunburst")
    labels, parents, values, colors = ["SentinelBank Final Test"], [""], [0], ["#1e293b"]
    total_all = 0
    for r in domain_summary:
        dom = r["DatasetDomain"]
        ev = int(r["EvaluatedRecords"])
        total_all += ev
        labels.append(dom)
        parents.append("SentinelBank Final Test")
        values.append(ev)
        colors.append(DOMAIN_COLORS.get(dom, CYAN))
        for k, col_hex in [("TruePositives", EMERALD), ("FalsePositives", AMBER), ("FalseNegatives", CRIMSON), ("TrueNegatives", "#334155")]:
            v = int(r.get(k, 0))
            if v > 0:
                short = {"TruePositives": "TP", "FalsePositives": "FP", "FalseNegatives": "FN", "TrueNegatives": "TN"}[k]
                labels.append(f"{dom} {short}")
                parents.append(dom)
                values.append(v)
                colors.append(col_hex)
    values[0] = total_all
    fig = go.Figure(go.Sunburst(
        labels=labels, parents=parents, values=values, branchvalues="total",
        marker=dict(colors=colors, line=dict(color="#070d19", width=1.5)),
        hovertemplate="<b>%{label}</b><br>Records: %{value:,}<br>Share: %{percentParent:.2%}<extra></extra>",
    ))
    return _style(fig, "Three-Domain Evaluation Hierarchy (Sunburst — Zero Double-Counting)", height=400, margin=dict(l=10, r=10, t=44, b=10))


def fig_unified_treemap_alerts(domain_summary: list[dict[str, Any]]) -> go.Figure:
    if not domain_summary:
        return empty_fig()
    rows = []
    for r in domain_summary:
        dom = r["DatasetDomain"]
        for k, lbl, clr in [("TruePositives", "True Positives (Caught)", EMERALD),
                            ("FalsePositives", "False Positives (Noise)", AMBER),
                            ("FalseNegatives", "False Negatives (Missed)", CRIMSON)]:
            v = int(r.get(k, 0))
            if v > 0:
                rows.append({"Domain": dom, "Outcome": lbl, "Count": v, "Color": clr})
    if not rows:
        return empty_fig()
    df = pd.DataFrame(rows)
    fig = px.treemap(
        df, path=["Domain", "Outcome"], values="Count", color="Outcome",
        color_discrete_map={"True Positives (Caught)": EMERALD, "False Positives (Noise)": AMBER, "False Negatives (Missed)": CRIMSON},
    )
    fig.update_traces(textinfo="label+value+percent parent", marker=dict(line=dict(color="#070d19", width=1.5)))
    return _style(fig, "Threat Detection & Error Treemap Across Domains (TP / FP / FN)", height=400, margin=dict(l=10, r=10, t=44, b=10))


def fig_unified_error_comparison(domain_summary: list[dict[str, Any]]) -> go.Figure:
    if not domain_summary:
        return empty_fig()
    df = pd.DataFrame(domain_summary)
    fig = go.Figure()
    fig.add_trace(go.Bar(name="True Positives (TP)", x=df["DatasetDomain"], y=df["TruePositives"], marker_color=EMERALD, text=df["TruePositives"], textposition="outside"))
    fig.add_trace(go.Bar(name="False Positives (FP)", x=df["DatasetDomain"], y=df["FalsePositives"], marker_color=AMBER, text=df["FalsePositives"], textposition="outside"))
    fig.add_trace(go.Bar(name="False Negatives (FN)", x=df["DatasetDomain"], y=df["FalseNegatives"], marker_color=CRIMSON, text=df["FalseNegatives"], textposition="outside"))
    fig.update_layout(barmode="group", yaxis_title="Alert / Threat Count (Log Scale)", yaxis_type="log")
    return _style(fig, "Operational Outcome Comparison by Domain (Log Scale)", height=380)


def fig_unified_domain_radar(domain_summary: list[dict[str, Any]]) -> go.Figure:
    if not domain_summary:
        return empty_fig()
    axes_lbl = ["Precision", "Recall", "Specificity", "F1-Score", "Balanced Acc"]
    fig = go.Figure()
    for r in domain_summary:
        tp, fp, fn, tn = int(r["TruePositives"]), int(r["FalsePositives"]), int(r["FalseNegatives"]), int(r["TrueNegatives"])
        prec = tp / max(tp + fp, 1)
        rec  = tp / max(tp + fn, 1)
        spec = tn / max(tn + fp, 1)
        f1   = 2 * prec * rec / max(prec + rec, 1e-12)
        bacc = (rec + spec) / 2.0
        vals = [prec, rec, spec, f1, bacc, prec]
        dom = r["DatasetDomain"]
        fig.add_trace(go.Scatterpolar(
            r=vals, theta=axes_lbl + [axes_lbl[0]], fill="toself", name=f"{dom} ({r['ModelName']})",
            line=dict(color=DOMAIN_COLORS.get(dom, CYAN), width=2.2), opacity=0.72,
        ))
    fig.update_layout(
        polar=dict(
            bgcolor="rgba(15,23,42,0.45)",
            radialaxis=dict(visible=True, range=[0.90, 1.005], gridcolor=GRID_COLOR, tickformat=".0%"),
            angularaxis=dict(gridcolor=GRID_COLOR),
        ),
    )
    return _style(fig, "Independent Champion Quality Radar (90%-100% Zoom)", height=430, margin=dict(l=45, r=45, t=64, b=78))


# ==============================================================================
# B. SHARED ML VISUALS (Confusion Matrix, Score Distribution, Neon Gauge)
# ==============================================================================
def _legacy_fig_confusion_matrix(tn: int, fp: int, fn: int, tp: int, pos_label: str = "Attack", title: str = "Final Test Confusion Matrix") -> go.Figure:
    z = [[tn, fp], [fn, tp]]
    total = max(tn + fp + fn + tp, 1)
    text = [
        [f"TN<br><b>{tn:,}</b><br>({tn/total:.2%})", f"FP<br><b>{fp:,}</b><br>({fp/total:.2%})"],
        [f"FN<br><b>{fn:,}</b><br>({fn/total:.2%})", f"TP<br><b>{tp:,}</b><br>({tp/total:.2%})"],
    ]
    fig = go.Figure(go.Heatmap(
        z=z, x=[f"Predicted Normal", f"Predicted {pos_label}"], y=[f"Actual Normal", f"Actual {pos_label}"],
        text=text, texttemplate="%{text}", textfont=dict(size=13, color="#ffffff"),
        colorscale=[[0.0, "#111c33"], [0.3, "#1d4ed8"], [1.0, "#00e5ff"]],
        showscale=False, hovertemplate="Actual: %{y}<br>Predicted: %{x}<br>Count: %{z:,}<extra></extra>",
    ))
    fig.update_yaxes(autorange="reversed")
    return _style(fig, title, height=380, margin=dict(l=120, r=24, t=58, b=52))


def fig_score_distribution(dist: dict[str, Any], title: str = "Score Distribution vs Frozen Threshold", pos_name: str = "Positive") -> go.Figure:
    centers = dist.get("bin_centers", [])
    if not centers:
        return empty_fig("Score distribution unavailable")
    fig = go.Figure()
    fig.add_trace(go.Bar(name="Actual Normal", x=centers, y=dist.get("normal_counts", []), marker_color=EMERALD, opacity=0.72))
    fig.add_trace(go.Bar(name=f"Actual {pos_name}", x=centers, y=dist.get("positive_counts", []), marker_color=CRIMSON, opacity=0.78))
    thr = dist.get("threshold")
    if thr is not None:
        fig.add_vline(x=thr, line_width=2.5, line_dash="dash", line_color=AMBER,
                      annotation_text=f"Frozen Thr = {thr:.4f}", annotation_font_color=AMBER)
    fig.update_layout(barmode="overlay", xaxis_title="Model Score Value", yaxis_title="Record Count (Log)", yaxis_type="log")
    return _style(fig, title, height=360)


def fig_neon_gauge(value_pct: float, title: str, risk_tier: str = "LOW", subtitle: str = "") -> go.Figure:
    tier_color = {"LOW": EMERALD, "MEDIUM": AMBER, "HIGH": "#f97316", "CRITICAL": CRIMSON}.get(risk_tier, CYAN)
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=float(np.clip(value_pct, 0.0, 100.0)),
        number={"suffix": "%", "font": {"size": 30, "color": tier_color}},
        title={"text": f"<b>{title}</b><br><span style='font-size:11px;color:#94a3b8'>{subtitle}</span>", "font": {"size": 13, "color": "#f8fafc"}},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": MUTED_COLOR, "tickfont": {"size": 10}},
            "bar": {"color": tier_color, "thickness": 0.30},
            "bgcolor": "#0b1326",
            "borderwidth": 1,
            "bordercolor": "#1e293b",
            "steps": [
                {"range": [0, 35], "color": "rgba(16,185,129,0.16)"},
                {"range": [35, 65], "color": "rgba(245,158,11,0.16)"},
                {"range": [65, 100], "color": "rgba(239,68,68,0.20)"},
            ],
        },
    ))
    return _style(fig, "", height=245, margin=dict(l=22, r=22, t=54, b=16))


# ==============================================================================
# C. SQL INJECTION (SQLI) EDA & ML CHARTS
# ==============================================================================
def fig_sqli_bubble_relationship(scatter_sample: list[dict[str, Any]]) -> go.Figure:
    if not scatter_sample:
        return empty_fig("SQLI sample unavailable")
    df = pd.DataFrame(scatter_sample)
    df["Class"] = np.where(df["label"] == 1, "Malicious SQLi", "Normal Query")
    df["size_kw"] = np.clip(df.get("no_keyword", 1).fillna(1).astype(float) + 2.0, 2.0, 28.0)
    fig = px.scatter(
        df, x="query_length", y="query_entropy", color="Class", size="size_kw",
        hover_data=[c for c in ["no_keyword", "no_special_char", "no_single_quote", "no_comment"] if c in df.columns],
        color_discrete_map={"Normal Query": EMERALD, "Malicious SQLi": CRIMSON},
        opacity=0.72,
    )
    fig.update_xaxes(title="Query Length (Characters)", type="log")
    fig.update_yaxes(title="Shannon Entropy")
    return _style(fig, "Feature Relationship: Query Length vs Entropy (Bubble Size = SQL Keywords)", height=390)


def fig_sqli_violin_compare(scatter_sample: list[dict[str, Any]], feature_col: str = "query_length") -> go.Figure:
    if not scatter_sample:
        return empty_fig()
    df = pd.DataFrame(scatter_sample)
    if feature_col not in df.columns:
        feature_col = "query_length"
    df["Class"] = np.where(df["label"] == 1, "Malicious SQLi", "Normal Query")
    df["log_val"] = np.log1p(np.clip(pd.to_numeric(df[feature_col], errors="coerce").fillna(0.0), 0.0, None))
    fig = px.violin(
        df, x="Class", y="log_val", color="Class", box=True, points="outliers",
        color_discrete_map={"Normal Query": EMERALD, "Malicious SQLi": CRIMSON},
    )
    fig.update_yaxes(title=f"log1p({feature_col})")
    return _style(fig, f"Distribution Density (Violin + Box): {feature_col}", height=390)


def fig_sqli_effect_size(feature_profiles: list[dict[str, Any]]) -> go.Figure:
    if not feature_profiles:
        return empty_fig()
    df = pd.DataFrame(feature_profiles).sort_values("Cohens_d")
    colors = [CRIMSON if v > 0 else CYAN for v in df["Cohens_d"]]
    fig = go.Figure(go.Bar(
        x=df["Cohens_d"], y=df["Feature"], orientation="h", marker_color=colors,
        text=[f"{v:+.2f}" for v in df["Cohens_d"]], textposition="outside",
    ))
    fig.add_vline(x=0, line_color=MUTED_COLOR, line_width=1)
    fig.update_xaxes(title="Cohen's d (Malicious - Normal)")
    return _style(fig, "Statistical Effect Size (Cohen's d) Across All 18 SQLI Features", height=440, margin=dict(l=140, r=36, t=46, b=40))


def fig_sqli_duplicates_and_iqr(dup_rows: list[dict[str, Any]], feature_profiles: list[dict[str, Any]]) -> tuple[go.Figure, go.Figure]:
    if dup_rows:
        ddf = pd.DataFrame(dup_rows)
        f1 = go.Figure()
        f1.add_trace(go.Bar(name="Unique Signatures", x=ddf["Class"], y=ddf["Unique_Signatures"], marker_color=CYAN))
        f1.add_trace(go.Bar(name="Duplicate Rows (Grouped)", x=ddf["Class"], y=ddf["Duplicate_Rows"], marker_color=AMBER))
        f1.update_layout(barmode="stack", yaxis_title="Row Count")
        f1 = _style(f1, "Leakage Prevention Audit: Unique vs Duplicate Signatures", height=360)
    else:
        f1 = empty_fig()

    if feature_profiles:
        pdf = pd.DataFrame(feature_profiles).sort_values("IQR_Outlier_Pct", ascending=True).tail(12)
        f2 = go.Figure(go.Bar(x=pdf["IQR_Outlier_Pct"], y=pdf["Feature"], orientation="h", marker_color=AMBER,
                              text=[f"{v:.1f}%" for v in pdf["IQR_Outlier_Pct"]], textposition="outside"))
        f2.update_xaxes(title="Outside Tukey 1.5xIQR (%) — Retained via RobustScaler")
        f2 = _style(f2, "Top 12 Features by Tukey 1.5xIQR Outlier Rate (Diagnostic Only)", height=360, margin=dict(l=140, r=40, t=46, b=40))
    else:
        f2 = empty_fig()
    return f1, f2


def fig_sqli_spearman_target(top_corr: dict[str, float]) -> go.Figure:
    if not top_corr:
        return empty_fig()
    items = sorted(top_corr.items(), key=lambda kv: kv[1])
    feats, vals = [k for k, _ in items], [v for _, v in items]
    fig = go.Figure(go.Bar(
        x=vals, y=feats, orientation="h",
        marker_color=[CRIMSON if v > 0 else EMERALD for v in vals],
        text=[f"{v:+.3f}" for v in vals], textposition="outside",
    ))
    fig.update_xaxes(title="Spearman Rank Correlation with Malicious Label", range=[-1.05, 1.05])
    return _style(fig, "Top 10 Spearman Rank Correlations with SQLi Target", height=360, margin=dict(l=140, r=36, t=46, b=40))


def fig_sqli_leaderboard(val_lb: list[dict[str, Any]]) -> go.Figure:
    if not val_lb:
        return empty_fig()
    df = pd.DataFrame(val_lb)
    df = df[df["Model"] != "DummyPrior"].sort_values("F1")
    fig = go.Figure()
    fig.add_trace(go.Bar(name="F1-Score", y=df["Model"], x=df["F1"], orientation="h", marker_color=CYAN))
    fig.add_trace(go.Bar(name="PR-AUC", y=df["Model"], x=df["PR_AUC"], orientation="h", marker_color=EMERALD))
    fig.add_trace(go.Bar(name="ROC-AUC", y=df["Model"], x=df["ROC_AUC"], orientation="h", marker_color=VIOLET))
    fig.update_layout(barmode="group", xaxis=dict(range=[0.95, 1.005], title="Validation Score (Zoomed 95%–100%)"))
    return _style(fig, "SQLI Validation Benchmark Across 5 ML Classifiers", height=360, margin=dict(l=130, r=20, t=46, b=40))


def fig_sqli_sensitivity(sens_rows: list[dict[str, Any]]) -> go.Figure:
    if not sens_rows:
        return empty_fig()
    df = pd.DataFrame(sens_rows)
    short = [v.split("(")[0].strip() for v in df["Evaluation_View"]]
    fig = go.Figure()
    fig.add_trace(go.Bar(name="False Positives (FP)", x=short, y=df["FP"], marker_color=AMBER, text=df["FP"], textposition="outside"))
    fig.add_trace(go.Bar(name="False Negatives (FN)", x=short, y=df["FN"], marker_color=CRIMSON, text=df["FN"], textposition="outside"))
    fig.update_layout(barmode="group", yaxis_title="Error Count (Lower is Better)")
    return _style(fig, "4-View Sensitivity Audit: Official vs Conflict-Free vs Unique-Signature", height=360)


def fig_feature_importance(fi_rows: list[dict[str, Any]], val_col: str = "Importance", title: str = "Top Feature Importance", top_n: int = 15) -> go.Figure:
    if not fi_rows:
        return empty_fig()
    df = pd.DataFrame(fi_rows).head(top_n).sort_values(val_col, ascending=True)
    fig = go.Figure(go.Bar(
        x=df[val_col], y=df["Feature"], orientation="h",
        marker=dict(color=df[val_col], colorscale=[[0, BLUE], [1, CYAN]]),
        text=[f"{v:,.1f}" for v in df[val_col]], textposition="outside",
    ))
    fig.update_xaxes(title=val_col)
    return _style(fig, title, height=440, margin=dict(l=180, r=50, t=58, b=48))


# ==============================================================================
# D. PAYSIM FINANCIAL FRAUD EDA & ML CHARTS (EXTRA-RICH RELATIONSHIPS!)
# ==============================================================================
def fig_paysim_temporal_drift(timeline: list[dict[str, Any]]) -> go.Figure:
    if not timeline:
        return empty_fig("PaySim hourly timeline unavailable")
    df = pd.DataFrame(timeline).sort_values("step")
    df["rolling_rate"] = df["fraud_rate_pct"].rolling(12, min_periods=1).mean()

    fig = make_subplots(specs=[[{"secondary_y": True}]])
    fig.add_trace(
        go.Bar(name="Hourly Tx Volume", x=df["step"], y=df["total_rows"], marker_color="rgba(59,130,246,0.32)"),
        secondary_y=False,
    )
    fig.add_trace(
        go.Scatter(name="12h Rolling Fraud Rate (%)", x=df["step"], y=df["rolling_rate"],
                   mode="lines", line=dict(color=CRIMSON, width=2.4), fill="tozeroy", fillcolor="rgba(239,68,68,0.12)"),
        secondary_y=True,
    )
    fig.add_vrect(x0=1, x1=520, fillcolor="rgba(16,185,129,0.05)", line_width=0, annotation_text="Train (1-520)", annotation_position="top left")
    fig.add_vrect(x0=521, x1=631, fillcolor="rgba(245,158,11,0.08)", line_width=0, annotation_text="Val (521-631)", annotation_position="top left")
    fig.add_vrect(x0=632, x1=743, fillcolor="rgba(239,68,68,0.10)", line_width=0, annotation_text="Final Test (632-743)", annotation_position="top left")
    fig.update_xaxes(title="Simulation Hour (step 1–743)")
    fig.update_yaxes(title_text="Hourly Transactions", secondary_y=False)
    fig.update_yaxes(title_text="Fraud Prevalence (%)", secondary_y=True, range=[0, max(5.0, float(df["rolling_rate"].max()) * 1.15)])
    return _style(fig, "Temporal Distribution Shift: Volume vs Rolling Fraud Rate Across 6.36M Rows", height=400)


def fig_paysim_hypotheses_matrix(type_rows: list[dict[str, Any]]) -> go.Figure:
    if not type_rows:
        return empty_fig()
    df = pd.DataFrame(type_rows)
    tc = df[df["Transaction_Type"].isin(["TRANSFER", "CASH_OUT"])].copy()
    if tc.empty:
        return empty_fig()

    fig = make_subplots(
        rows=1, cols=3,
        subplot_titles=("H2: Origin Account Emptied (%)", "H3: Origin Balance Mismatch (%)", "H4: Dest Balance Mismatch (%)"),
    )
    specs = [
        ("Emptied_Normal_Pct", "Emptied_Fraud_Pct", 1),
        ("OrigMismatch_Normal_Pct", "OrigMismatch_Fraud_Pct", 2),
        ("DestMismatch_Normal_Pct", "DestMismatch_Fraud_Pct", 3),
    ]
    for c_norm, c_frd, col_i in specs:
        fig.add_trace(go.Bar(name="Normal", x=tc["Transaction_Type"], y=tc[c_norm], marker_color=EMERALD,
                             showlegend=(col_i == 1), text=[f"{v:.1f}%" for v in tc[c_norm]], textposition="outside"), row=1, col=col_i)
        fig.add_trace(go.Bar(name="Fraud", x=tc["Transaction_Type"], y=tc[c_frd], marker_color=CRIMSON,
                             showlegend=(col_i == 1), text=[f"{v:.1f}%" for v in tc[c_frd]], textposition="outside"), row=1, col=col_i)
        fig.update_yaxes(range=[0, 118], row=1, col=col_i)
    fig.update_layout(barmode="group")
    return _style(fig, "Full-Population Hypothesis Proof (H2–H4 Across 6.36M Transactions)", height=370)


def fig_paysim_type_treemap_and_amount(type_rows: list[dict[str, Any]]) -> tuple[go.Figure, go.Figure]:
    if not type_rows:
        return empty_fig(), empty_fig()
    df = pd.DataFrame(type_rows)
    f_tree = px.treemap(
        df, path=["Transaction_Type"], values="Total_Rows", color="Fraud_Rate_Pct",
        color_continuous_scale=[[0.0, "#1e293b"], [0.4, AMBER], [1.0, CRIMSON]],
        hover_data=["Fraud_Rows", "Share_Pct", "Fraud_Rate_Pct"],
    )
    f_tree.update_traces(texttemplate="<b>%{label}</b><br>%{value:,} tx<br>Fraud: %{customdata[0]:,} (%{customdata[2]:.3f}%)")
    f_tree = _style(f_tree, "Transaction Type Volume vs Fraud Concentration (100% in TRANSFER & CASH_OUT)", height=360, margin=dict(l=10, r=10, t=44, b=10))

    tc = df[df["Transaction_Type"].isin(["TRANSFER", "CASH_OUT"])]
    f_amt = go.Figure()
    f_amt.add_trace(go.Bar(name="Normal Mean Amount", x=tc["Transaction_Type"], y=tc["Mean_Amt_Normal"], marker_color=CYAN,
                           text=[f"${v:,.0f}" for v in tc["Mean_Amt_Normal"]], textposition="outside"))
    f_amt.add_trace(go.Bar(name="Fraud Mean Amount (H1)", x=tc["Transaction_Type"], y=tc["Mean_Amt_Fraud"], marker_color=CRIMSON,
                           text=[f"${v:,.0f}" for v in tc["Mean_Amt_Fraud"]], textposition="outside"))
    f_amt.update_layout(barmode="group", yaxis_title="Mean Transaction Amount (Log)", yaxis_type="log")
    f_amt = _style(f_amt, "Hypothesis H1: Fraud Mean Amount Escalation (TRANSFER & CASH_OUT)", height=360)
    return f_tree, f_amt


def fig_paysim_split_shift(splits: list[dict[str, Any]]) -> go.Figure:
    if not splits:
        return empty_fig()
    df = pd.DataFrame(splits)
    fig = make_subplots(specs=[[{"secondary_y": True}]])
    fig.add_trace(go.Bar(name="Transaction Rows", x=df["Split"], y=df["Rows"], marker_color=BLUE, opacity=0.75,
                         text=[f"{v:,}" for v in df["Rows"]], textposition="outside"), secondary_y=False)
    fig.add_trace(go.Scatter(name="Fraud Rate (%)", x=df["Split"], y=df["Fraud_Rate_Pct"], mode="lines+markers+text",
                             line=dict(color=CRIMSON, width=3), marker=dict(size=10),
                             text=[f"{v:.3f}%" for v in df["Fraud_Rate_Pct"]], textposition="top center"), secondary_y=True)
    fig.update_yaxes(title_text="Total Transactions", secondary_y=False)
    fig.update_yaxes(title_text="Fraud Rate (%)", secondary_y=True)
    return _style(fig, "Chronological Split Shift (0.07% Train -> 1.40% Final Test)", height=350)


def fig_paysim_multistage_comparison(val_lb: list[dict[str, Any]], test_lb: list[dict[str, Any]]) -> tuple[go.Figure, go.Figure]:
    if not test_lb:
        return empty_fig(), empty_fig()
    df_t = pd.DataFrame(test_lb).sort_values("F1", ascending=True)
    f_bar = go.Figure()
    f_bar.add_trace(go.Bar(name="Final Test F1", y=df_t["Model"], x=df_t["F1"], orientation="h", marker_color=CYAN,
                           text=[f"{v:.4f}" for v in df_t["F1"]], textposition="outside"))
    f_bar.add_trace(go.Bar(name="Final Test PR-AUC", y=df_t["Model"], x=df_t["PR_AUC"], orientation="h", marker_color=EMERALD,
                           text=[f"{v:.4f}" for v in df_t["PR_AUC"]], textposition="outside"))
    f_bar.update_layout(barmode="group", xaxis=dict(range=[0, 1.14], title="Score"))
    f_bar = _style(f_bar, "PaySim 5-Model Final Test Leaderboard (Frozen)", height=430, margin=dict(l=185, r=48, t=60, b=68))

    axes_lbl = ["Precision", "Recall", "F1", "PR_AUC", "ROC_AUC"]
    colors = [EMERALD, CYAN, AMBER, VIOLET, CRIMSON]
    f_rad = go.Figure()
    for idx, r in enumerate(test_lb):
        vals = [float(r.get(k, 0)) for k in axes_lbl]
        f_rad.add_trace(go.Scatterpolar(
            r=vals + [vals[0]], theta=axes_lbl + [axes_lbl[0]], fill="toself",
            name=r["Model"], line=dict(color=colors[idx % len(colors)], width=2), opacity=0.65,
        ))
    f_rad.update_layout(polar=dict(bgcolor="rgba(15,23,42,0.45)", radialaxis=dict(visible=True, range=[0, 1.05], gridcolor=GRID_COLOR)))
    f_rad = _style(f_rad, "Multi-Stage Quality Polygon: Pre-Tx vs Post-Tx", height=430, margin=dict(l=45, r=45, t=64, b=88))
    return f_bar, f_rad


def fig_paysim_waterfall(amount: float, old_o: float, new_o: float | None, old_d: float, new_d: float | None) -> go.Figure:
    vals = [old_o, -amount]
    labels = ["Sender Old Bal", "Transfer Amount"]
    measures = ["absolute", "relative"]
    if new_o is not None:
        vals.append(new_o)
        labels.append("Sender New Bal")
        measures.append("total")
    vals.extend([old_d, amount])
    labels.extend(["Receiver Old Bal", "+Expected Credit"])
    measures.extend(["absolute", "relative"])
    if new_d is not None:
        vals.append(new_d)
        labels.append("Receiver New Bal")
        measures.append("total")
    fig = go.Figure(go.Waterfall(
        x=labels, y=vals, measure=measures,
        decreasing={"marker": {"color": CRIMSON}},
        increasing={"marker": {"color": EMERALD}},
        totals={"marker": {"color": CYAN}},
    ))
    fig.update_yaxes(title="Currency Units")
    return _style(fig, "Live Transaction Ledger Balance-Flow Diagnostic", height=290)


# ==============================================================================
# E. NETWORK INTRUSION (LSNM2024) EDA & ML CHARTS
# ==============================================================================
def fig_network_family_treemap(class_counts: dict[str, int]) -> go.Figure:
    if not class_counts:
        return empty_fig()
    df = pd.DataFrame([{"Class": k, "Windows": int(v), "Category": "Benign" if k == "Normal" else "Attack Family"} for k, v in class_counts.items()])
    fig = px.treemap(
        df, path=["Category", "Class"], values="Windows", color="Category",
        color_discrete_map={"Benign": EMERALD, "Attack Family": CRIMSON},
    )
    fig.update_traces(textinfo="label+value+percent root", marker=dict(line=dict(color="#070d19", width=1.5)))
    return _style(fig, "LSNM2024 Window Coverage Across Normal + 15 Attack Families", height=390, margin=dict(l=10, r=10, t=44, b=10))


def fig_network_provenance_sunburst(catalog: list[dict[str, Any]]) -> go.Figure:
    if not catalog:
        return empty_fig()
    df = pd.DataFrame(catalog)
    df["Provenance"] = np.where(df["has_explicit_label_col"], "Explicit CSV Label (4 Files)", "Folder-Derived (17 Files)")
    fig = px.sunburst(
        df, path=["Provenance", "attack_class"], values="verified_csv_rows", color="Provenance",
        color_discrete_map={"Explicit CSV Label (4 Files)": CYAN, "Folder-Derived (17 Files)": VIOLET},
    )
    fig.update_traces(hovertemplate="<b>%{label}</b><br>Raw Packets: %{value:,}<extra></extra>")
    return _style(fig, "Raw Archive Label Provenance (4.54M Packets Across 21 CSV Captures)", height=390, margin=dict(l=10, r=10, t=44, b=10))


def fig_network_behavioral_scatter(scatter_sample: list[dict[str, Any]], x_col: str = "frame_len_mean", y_col: str = "ip_ttl_mean") -> go.Figure:
    if not scatter_sample:
        return empty_fig("Network behavioral window sample unavailable")
    df = pd.DataFrame(scatter_sample)
    if x_col not in df.columns:
        x_col = "frame_len_mean"
    if y_col not in df.columns:
        y_col = "ip_ttl_mean"
    fig = px.scatter(
        df, x=x_col, y=y_col, color="attack_class",
        hover_data=[c for c in ["tcp_syn_sum", "arp_request_sum", "unique_dst_port_w_max", "delta_time_mean"] if c in df.columns],
        opacity=0.80,
    )
    return _style(fig, f"Behavioral Cluster Relationship: {x_col} vs {y_col} (Zero IP/MAC Leakage)", height=400)


def fig_network_per_class_bars(per_class: list[dict[str, Any]]) -> tuple[go.Figure, go.Figure]:
    if not per_class:
        return empty_fig(), empty_fig()
    df = pd.DataFrame(per_class).sort_values("F1", ascending=True)
    f_bar = go.Figure()
    f_bar.add_trace(go.Bar(name="Precision", y=df["Attack_Class"], x=df["Precision"], orientation="h", marker_color=CYAN))
    f_bar.add_trace(go.Bar(name="Recall", y=df["Attack_Class"], x=df["Recall"], orientation="h", marker_color=EMERALD))
    f_bar.add_trace(go.Bar(name="F1-Score", y=df["Attack_Class"], x=df["F1"], orientation="h", marker_color=VIOLET))
    f_bar.update_layout(barmode="group", xaxis=dict(range=[0.85, 1.02], title="Final Test Score (Zoomed 85%–100%)"))
    f_bar = _style(f_bar, "Multiclass LightGBM: Per-Class Metrics (16 Classes)", height=520, margin=dict(l=175, r=28, t=60, b=68))

    df_r = pd.DataFrame(per_class)
    f_rad = go.Figure(go.Scatterpolar(
        r=list(df_r["Recall"]) + [float(df_r["Recall"].iloc[0])],
        theta=list(df_r["Attack_Class"]) + [str(df_r["Attack_Class"].iloc[0])],
        fill="toself", name="Final Test Recall", line=dict(color=CYAN, width=2.2),
    ))
    f_rad.update_layout(polar=dict(bgcolor="rgba(15,23,42,0.45)", radialaxis=dict(visible=True, range=[0.85, 1.01], gridcolor=GRID_COLOR)))
    f_rad = _style(f_rad, "16-Class Attack Family Recall Radar (Final Test)", height=520, margin=dict(l=55, r=55, t=64, b=64))
    return f_bar, f_rad


def fig_network_top3_probs(top3: list[dict[str, Any]]) -> go.Figure:
    if not top3:
        return empty_fig()
    df = pd.DataFrame(top3).iloc[::-1]
    colors = [EMERALD if c == "Normal" else CRIMSON for c in df["attack_family"]]
    fig = go.Figure(go.Bar(
        x=[p * 100 for p in df["probability"]], y=df["attack_family"], orientation="h",
        marker_color=colors, text=[f"{p*100:.2f}%" for p in df["probability"]], textposition="outside",
    ))
    fig.update_xaxes(title="Class Probability (%)", range=[0, 114])
    return _style(fig, "Top-3 Predicted Network Threat Families", height=250, margin=dict(l=150, r=42, t=40, b=36))



# ==============================================================================
# F. CYBER SECURITY CONTROL CENTER & REFERENCE-STYLE VISUALS (v3 UPGRADE)
# ==============================================================================
DANGER_CRIMSON = "#ff2e55"
HOT_MAGENTA    = "#e11d48"
ORANGE_WARN    = "#f97316"


def fig_sparkline(values: list[float], color: str = CYAN) -> go.Figure:
    """Compact sparkline embedded inside NIDS-style KPI cards."""
    if not values:
        values = [0.0, 0.0]
    x = list(range(len(values)))
    fig = go.Figure(go.Scatter(
        x=x, y=values, mode="lines",
        line=dict(color=color, width=2.0, shape="spline"),
        fill="tozeroy",
        fillcolor=f"rgba({int(color[1:3],16)},{int(color[3:5],16)},{int(color[5:7],16)},0.16)" if color.startswith("#") and len(color) == 7 else "rgba(0,229,255,0.14)",
        hoverinfo="y",
    ))
    fig.update_layout(
        paper_bgcolor=BG_TRANSPARENT, plot_bgcolor=BG_TRANSPARENT,
        margin=dict(l=2, r=2, t=4, b=2), height=44, showlegend=False,
        xaxis=dict(visible=False), yaxis=dict(visible=False),
    )
    return fig


def fig_protection_ring(pct: float, title: str, status_text: str, color: str = EMERALD) -> go.Figure:
    """Circular SOC Protection Ring Gauge (inspired by Cyber Security Control Center top-right rings)."""
    val = float(np.clip(pct, 0.0, 100.0))
    fig = go.Figure(go.Pie(
        values=[val, max(100.0 - val, 0.0)],
        hole=0.76,
        sort=False,
        direction="clockwise",
        textinfo="none",
        hoverinfo="none",
        marker=dict(colors=[color, "#141d31"], line=dict(color="#060911", width=1)),
    ))
    fig.add_annotation(
        text=f"<b style='font-size:20px;color:#f8fafc'>{val:.1f}%</b><br><span style='font-size:10px;color:{color}'>{status_text}</span>",
        x=0.5, y=0.5, showarrow=False, font=dict(family="Segoe UI, sans-serif"),
    )
    fig.update_layout(
        title=dict(text=title, font=dict(size=11.5, color="#cbd5e1"), x=0.5, y=0.96, xanchor="center"),
        paper_bgcolor=BG_TRANSPARENT, plot_bgcolor=BG_TRANSPARENT,
        showlegend=False, height=170, margin=dict(l=8, r=8, t=30, b=6),
    )
    return fig


def fig_cyber_topology_hub(domain_summary: list[dict[str, Any]], live_count: int = 0) -> go.Figure:
    """Central Cyber Security Control Center Threat Topology Network Graph."""
    by_dom = {r["DatasetDomain"]: r for r in domain_summary}
    sq = by_dom.get("SQLI", {})
    fr = by_dom.get("FRAUD", {})
    nw = by_dom.get("NETWORK", {})

    nodes = [
        ("SentinelBank<br>AI Core", 0.0, 0.0, 44, CYAN, "Central Unified Intelligence Hub"),
        ("SQLI Guard<br>LightGBM", -1.15, 0.72, 34, BLUE, f"TP={sq.get('TruePositives',0):,} | FP={sq.get('FalsePositives',0)} | FN={sq.get('FalseNegatives',0)}"),
        ("Fraud Engine<br>PaySim Dual", 1.15, 0.72, 36, HOT_MAGENTA, f"TP={fr.get('TruePositives',0):,} | FP={fr.get('FalsePositives',0)} | FN={fr.get('FalseNegatives',0)}"),
        ("Network IDS<br>LSNM2024", 0.0, -1.05, 34, VIOLET, f"TP={nw.get('TruePositives',0):,} | FP={nw.get('FalsePositives',0)} | FN={nw.get('FalseNegatives',0)}"),
        ("SQL Server<br>SentinelBankDB", -1.35, -0.58, 28, EMERALD, "100,144 Verified Records (IsDemo=0)"),
        ("AI SOC Agent<br>Playbooks", 1.35, -0.58, 30, DANGER_CRIMSON, f"Autonomous Triage | {live_count} Live Events"),
        ("WAF / API<br>Queries", -1.95, 1.15, 20, AMBER, "47,463 Audited Queries"),
        ("Bank Ledger<br>Transfers", 1.95, 1.15, 20, AMBER, "6.36M Chronological Tx"),
        ("15 Cyber<br>Attack Families", 0.0, -1.82, 22, DANGER_CRIMSON, "4.54M Packets -> 100-Pkt Windows"),
    ]

    edges = [
        (0, 1, CYAN), (0, 2, HOT_MAGENTA), (0, 3, VIOLET),
        (0, 4, EMERALD), (0, 5, DANGER_CRIMSON),
        (1, 6, AMBER), (2, 7, AMBER), (3, 8, DANGER_CRIMSON),
        (1, 4, "#1e3a5f"), (2, 4, "#1e3a5f"), (3, 4, "#1e3a5f"),
        (1, 5, "#4c1d3d"), (2, 5, "#4c1d3d"), (3, 5, "#4c1d3d"),
    ]

    fig = go.Figure()
    # Concentric cyber radar rings
    theta = np.linspace(0, 2 * np.pi, 120)
    for r_val in (0.65, 1.30, 1.95):
        fig.add_trace(go.Scatter(
            x=r_val * np.cos(theta), y=r_val * np.sin(theta), mode="lines",
            line=dict(color="rgba(0, 229, 255, 0.10)", width=1, dash="dot"),
            hoverinfo="skip", showlegend=False,
        ))

    for i, j, col in edges:
        fig.add_trace(go.Scatter(
            x=[nodes[i][1], nodes[j][1]], y=[nodes[i][2], nodes[j][2]],
            mode="lines", line=dict(color=col, width=1.8), opacity=0.65,
            hoverinfo="skip", showlegend=False,
        ))

    fig.add_trace(go.Scatter(
        x=[n[1] for n in nodes], y=[n[2] for n in nodes],
        mode="markers+text",
        text=[n[0] for n in nodes],
        textposition="bottom center",
        textfont=dict(size=10.5, color="#f8fafc"),
        customdata=[n[5] for n in nodes],
        hovertemplate="<b>%{text}</b><br>%{customdata}<extra></extra>",
        marker=dict(
            size=[n[3] for n in nodes],
            color=[n[4] for n in nodes],
            line=dict(color="#f8fafc", width=1.5),
            opacity=0.92,
        ),
        showlegend=False,
    ))
    fig.update_xaxes(visible=False, range=[-2.35, 2.35])
    fig.update_yaxes(visible=False, range=[-2.25, 1.65])
    return _style(fig, "Live Cyber Defense Topology — Three Isolated AI Engines -> SQL Server & SOC Agent", height=420, margin=dict(l=10, r=10, t=48, b=10))


def fig_top_attacks_donut(items: list[tuple[str, int]], center_label: str = "Total Alerts", title: str = "Top Attack Types Distribution") -> go.Figure:
    """NIDS-style high-contrast Donut Ring Chart with total count in the center."""
    if not items:
        return empty_fig("No positive detections available")
    labels = [x[0] for x in items]
    values = [int(x[1]) for x in items]
    total = sum(values)
    palette = [DANGER_CRIMSON, "#3b82f6", AMBER, EMERALD, VIOLET, HOT_MAGENTA, CYAN, ORANGE_WARN, "#6366f1", "#14b8a6"]
    fig = go.Figure(go.Pie(
        labels=labels, values=values, hole=0.64,
        marker=dict(colors=palette[:len(labels)], line=dict(color="#060911", width=2)),
        textinfo="percent", textfont=dict(color="#ffffff", size=11),
        hovertemplate="<b>%{label}</b><br>Count: %{value:,}<br>Share: %{percent}<extra></extra>",
    ))
    fig.add_annotation(
        text=f"<b style='font-size:22px;color:#f8fafc'>{total:,}</b><br><span style='font-size:11px;color:#94a3b8'>{center_label}</span>",
        x=0.5, y=0.5, showarrow=False,
    )
    return _style(fig, title, height=400, margin=dict(l=16, r=16, t=54, b=72))


def fig_h2o_danger_arc_gauge(value_pct: float, title: str, score_display: str, delta_display: str = "", risk_tier: str = "LOW") -> go.Figure:
    """H2O.ai-inspired arc speedometer with Emerald -> Amber -> Orange -> Crimson danger arc."""
    tier_color = {"LOW": EMERALD, "MEDIUM": AMBER, "HIGH": ORANGE_WARN, "CRITICAL": DANGER_CRIMSON}.get(risk_tier, CYAN)
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=float(np.clip(value_pct, 0.0, 100.0)),
        number={"suffix": "%", "font": {"size": 30, "color": tier_color}},
        title={"text": f"<b>{title}</b><br><span style='font-size:11px;color:#fda4af'>{score_display} {delta_display}</span>", "font": {"size": 13, "color": "#f8fafc"}},
        gauge={
            "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#64748b", "tickfont": {"size": 10}},
            "bar": {"color": tier_color, "thickness": 0.24},
            "bgcolor": "#080d18",
            "borderwidth": 1,
            "bordercolor": "#1e293b",
            "steps": [
                {"range": [0, 30],  "color": "rgba(16, 185, 129, 0.28)"},
                {"range": [30, 60], "color": "rgba(245, 158, 11, 0.30)"},
                {"range": [60, 82], "color": "rgba(249, 115, 22, 0.34)"},
                {"range": [82, 100],"color": "rgba(255, 46, 85, 0.42)"},
            ],
            "threshold": {"line": {"color": "#ffffff", "width": 3}, "thickness": 0.85, "value": float(np.clip(value_pct, 0.0, 100.0))},
        },
    ))
    fig.update_layout(uirevision="live-gauge-stable")
    return _style(fig, "", height=250, margin=dict(l=22, r=22, t=58, b=14))


def fig_h2o_magenta_importance(fi_rows: list[dict[str, Any]], val_col: str = "Gain", title: str = "Important Factors (Normalized Gain)", top_n: int = 10) -> go.Figure:
    """H2O.ai-style hot crimson/magenta normalized importance bars."""
    if not fi_rows:
        return empty_fig()
    df = pd.DataFrame(fi_rows).head(top_n).copy()
    max_v = max(float(df[val_col].max()), 1e-9)
    df["Norm"] = df[val_col] / max_v
    df = df.sort_values("Norm", ascending=True)
    fig = go.Figure(go.Bar(
        x=df["Norm"], y=df["Feature"], orientation="h",
        marker=dict(color=df["Norm"], colorscale=[[0.0, "#701a75"], [0.5, "#be185d"], [1.0, "#ff2e55"]]),
        text=[f"{v:.2f}" for v in df["Norm"]], textposition="outside",
    ))
    fig.update_xaxes(title="Normalized Relative Importance (0.0 - 1.0)", range=[0, 1.15])
    return _style(fig, title, height=390, margin=dict(l=175, r=42, t=54, b=46))


def fig_high_contrast_cm(tn: int, fp: int, fn: int, tp: int, pos_label: str = "Attack", title: str = "Final Test Confusion Matrix") -> go.Figure:
    """High-contrast Blue/Crimson Confusion Matrix inspired by NIDS reference screenshot."""
    z = [[tn, fp], [fn, tp]]
    total = max(tn + fp + fn + tp, 1)
    text = [
        [f"TN<br><b>{tn:,}</b><br>({tn/total:.2%})", f"FP<br><b>{fp:,}</b><br>({fp/total:.2%})"],
        [f"FN<br><b>{fn:,}</b><br>({fn/total:.2%})", f"TP<br><b>{tp:,}</b><br>({tp/total:.2%})"],
    ]
    fig = go.Figure(go.Heatmap(
        z=z, x=["Predicted Normal", f"Predicted {pos_label}"], y=["Actual Normal", f"Actual {pos_label}"],
        text=text, texttemplate="%{text}", textfont=dict(size=13, color="#ffffff"),
        colorscale=[[0.0, "#1d3573"], [0.45, "#2563eb"], [0.75, "#e11d48"], [1.0, "#ff2e55"]],
        showscale=True,
        colorbar=dict(tickfont=dict(color="#94a3b8", size=10), thickness=12),
        hovertemplate="Actual: %{y}<br>Predicted: %{x}<br>Count: %{z:,}<extra></extra>",
    ))
    fig.update_yaxes(autorange="reversed")
    return _style(fig, title, height=380, margin=dict(l=118, r=24, t=58, b=52))

fig_confusion_matrix = fig_high_contrast_cm


# ==============================================================================
# G. REAL-TIME LIVE STREAMING TELEMETRY CHARTS (v6)
# ==============================================================================
def fig_live_stream_timeline(recent_events: list[dict[str, Any]], domain_filter: str = "ALL") -> go.Figure:
    """Interactive chronological live timeline — Legend cleanly at top, ZERO overlap, ZERO top-clipping!"""
    ev = list(reversed(recent_events[-32:]))
    if domain_filter and domain_filter != "ALL":
        ev = [e for e in ev if e.get("domain") == domain_filter]
    if not ev:
        return empty_fig(f"Waiting for live {domain_filter} sensor events...", height=385)

    df = pd.DataFrame(ev)
    df["x_label"] = [f"#{int(r['live_event_id'])}" for r in ev]
    df["full_time"] = [f"#{int(r['live_event_id'])} | {r['timestamp_short']} UTC" for r in ev]
    ordered_x = df["x_label"].tolist()

    # Show at most 7 clean horizontal-friendly ticks (never crowded!)
    step = max(1, len(ordered_x) // 7)
    tick_vals = ordered_x[::step]
    if ordered_x[-1] not in tick_vals:
        tick_vals.append(ordered_x[-1])
    time_map = dict(zip(df["x_label"], df["timestamp_short"]))
    tick_text = [f"{v}<br>{time_map[v]}" for v in tick_vals]

    fig = go.Figure()

    # Smooth area pulse connecting incoming live risk values
    fig.add_trace(go.Scatter(
        x=df["x_label"], y=df["risk_gauge_pct"],
        mode="lines", name="Risk Pulse",
        line=dict(color="rgba(0, 229, 255, 0.34)", width=1.6),
        fill="tozeroy", fillcolor="rgba(0, 229, 255, 0.05)",
        hoverinfo="skip", showlegend=False,
    ))

    # Normal Allowed Traffic (clickable!)
    n_df = df[~df["is_threat"]]
    if not n_df.empty:
        fig.add_trace(go.Scatter(
            x=n_df["x_label"], y=n_df["risk_gauge_pct"],
            mode="markers", name="Normal (Allowed)",
            marker=dict(color=EMERALD, size=10, symbol="circle", line=dict(color="#ecfdf5", width=1)),
            customdata=n_df[["incident_id", "domain", "predicted_label", "root_cause", "full_time"]],
            hovertemplate="<b>%{customdata[0]}</b> [%{customdata[1]}] · %{customdata[4]}<br>Verdict: %{customdata[2]} (Risk %{y:.1f}%)<br>%{customdata[3]}<br><i>Click dot to inspect in AI Copilot</i><extra></extra>",
        ))

    # Critical Threats per Domain (clickable!)
    for dom, col, sym in [("FRAUD", HOT_MAGENTA, "star"), ("SQLI", CYAN, "diamond"), ("NETWORK", DANGER_CRIMSON, "x")]:
        t_df = df[(df["is_threat"]) & (df["domain"] == dom)]
        if not t_df.empty:
            fig.add_trace(go.Scatter(
                x=t_df["x_label"], y=t_df["risk_gauge_pct"],
                mode="markers", name=f"{dom} Blocked",
                marker=dict(color=col, size=14, symbol=sym, line=dict(color="#ffffff", width=1.3)),
                customdata=t_df[["incident_id", "predicted_label", "stop_command", "root_cause", "full_time"]],
                hovertemplate="<b>%{customdata[0]}</b> (AUTO-STOPPED) · %{customdata[4]}<br>Threat: %{customdata[1]} (Risk %{y:.1f}%)<br>Action: %{customdata[2]}<br>%{customdata[3]}<br><i>Click marker for full AI Forensic Analysis!</i><extra></extra>",
            ))

    fig.add_hline(y=50.0, line_dash="dash", line_color=AMBER, line_width=1.4,
                  annotation_text="Critical Alert Threshold", annotation_font_color=AMBER)
    fig = _style(fig, f"Live Traffic Stream ({domain_filter}) — Click Any Point to Inspect in AI Copilot", height=385, margin=dict(l=54, r=24, t=92, b=64))
    fig.update_yaxes(title="Threat Risk (%)", range=[-8, 115], dtick=25)
    fig.update_xaxes(
        title=None,
        type="category",
        categoryorder="array",
        categoryarray=ordered_x,
        tickmode="array",
        tickvals=tick_vals,
        ticktext=tick_text,
        tickangle=0,
        tickfont=dict(size=9.5),
        automargin=True,
    )
    # Place legend cleanly ABOVE the plot area (between title & plot) -> ZERO collision with X-axis!
    fig.update_layout(
        uirevision=f"live-timeline-{domain_filter}",
        clickmode="event+select",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.03,
            xanchor="left",
            x=0.0,
            bgcolor="rgba(15,23,42,0.82)",
            bordercolor="#1e293b",
            borderwidth=1,
            font=dict(size=10.5),
        ),
    )
    return fig


def fig_live_velocity_area(recent_events: list[dict[str, Any]]) -> go.Figure:
    """Active dual-trace cumulative Allowed vs Blocked velocity + rolling threat % (legend cleanly at top)."""
    if not recent_events:
        return empty_fig("Cumulative stream telemetry warming up...", height=345)
    ev = list(reversed(recent_events[-40:]))
    xs = [f"#{int(r['live_event_id'])}" for r in ev]
    cum_ok, cum_blk, roll_pct = [], [], []
    ok_c, blk_c = 0, 0
    win = []
    for r in ev:
        is_t = 1 if r.get("is_threat") else 0
        if is_t:
            blk_c += 1
        else:
            ok_c += 1
        win.append(is_t)
        if len(win) > 8:
            win.pop(0)
        cum_ok.append(ok_c)
        cum_blk.append(blk_c)
        roll_pct.append(round(sum(win) / len(win) * 100.0, 1))

    step = max(1, len(xs) // 7)
    t_vals = xs[::step]

    fig = make_subplots(specs=[[{"secondary_y": True}]])
    fig.add_trace(go.Scatter(
        x=xs, y=cum_ok, name="Cumulative Normal (Allowed)",
        mode="lines", line=dict(color=EMERALD, width=2.2),
        fill="tozeroy", fillcolor="rgba(16,185,129,0.14)",
    ), secondary_y=False)
    fig.add_trace(go.Scatter(
        x=xs, y=cum_blk, name="Cumulative Threats Stopped",
        mode="lines", line=dict(color=DANGER_CRIMSON, width=2.4),
        fill="tozeroy", fillcolor="rgba(255,46,85,0.18)",
    ), secondary_y=False)
    fig.add_trace(go.Scatter(
        x=xs, y=roll_pct, name="Rolling 8-Event Threat Rate (%)",
        mode="lines+markers", line=dict(color=AMBER, width=2.0, dash="dot"),
        marker=dict(size=5, color=AMBER),
    ), secondary_y=True)

    fig = _style(fig, "Active Live Velocity: Cumulative Allowed vs Stopped & Rolling Threat Rate", height=345, margin=dict(l=54, r=52, t=90, b=52))
    fig.update_xaxes(type="category", categoryorder="array", categoryarray=xs, tickmode="array", tickvals=t_vals, tickfont=dict(size=9.5), automargin=True)
    fig.update_yaxes(title_text="Cumulative Live Events", secondary_y=False)
    fig.update_yaxes(title_text="Rolling Threat Rate (%)", secondary_y=True, range=[0, 108])
    fig.update_layout(
        uirevision="live-velocity-stable",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.03,
            xanchor="left",
            x=0.0,
            bgcolor="rgba(15,23,42,0.82)",
            bordercolor="#1e293b",
            borderwidth=1,
            font=dict(size=10.5),
        ),
    )
    return fig


def fig_live_stream_breakdown(label_breakdown: dict[str, int]) -> go.Figure:
    """Real-time horizontal breakdown of every detected class (Normal, Fraud, Malicious SQLi, & 15 Network Attacks)."""
    if not label_breakdown:
        return empty_fig("Live class breakdown will populate as events arrive...", height=320)
    items = sorted(label_breakdown.items(), key=lambda kv: kv[1])
    labels = [k for k, _ in items]
    counts = [int(v) for _, v in items]
    colors = [EMERALD if k == "Normal" else (HOT_MAGENTA if k == "Fraud" else (CYAN if k == "Malicious" else DANGER_CRIMSON)) for k in labels]
    fig = go.Figure(go.Bar(
        x=counts, y=labels, orientation="h", marker_color=colors,
        text=[f"{c}" for c in counts], textposition="outside",
    ))
    fig.update_xaxes(title="Live Session Events")
    fig.update_layout(uirevision="live-breakdown-stable")
    return _style(fig, "Live Session Class & Cyber-Attack Type Breakdown", height=330, margin=dict(l=155, r=36, t=54, b=46))
