"""Local network-flow exploration and held-out anomaly analysis."""

import hashlib

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sklearn.metrics import precision_recall_curve

from network_anomaly.detectors import DetectorConfig
from network_anomaly.evaluation import METHODS
from network_anomaly.experiment import run_experiment
from network_anomaly.features import FEATURES
from network_anomaly.reporting import csv_bytes, export_bundle, json_bytes, metric_table
from network_anomaly.schema import FlowValidationError, load_flows, validate_frame
from network_anomaly.synthetic import make_demo

st.set_page_config(page_title="Network Anomaly Dashboard", page_icon="📡", layout="wide")
st.markdown("""<style>
.block-container{max-width:1480px;padding-top:2rem;padding-bottom:3rem}
h1,h2,h3{letter-spacing:-.035em} [data-testid="stMetric"]{background:white;border:1px solid #dce5e9;border-radius:12px;padding:16px}
.hero{padding:25px 30px;background:#102f3b;border-radius:16px;color:#fff;margin-bottom:24px;position:relative;overflow:hidden}
.hero .eyebrow{font-size:11px;letter-spacing:2px;color:#7ed8d6;font-weight:700}.hero h1{color:white;font-size:38px;padding:8px 0}
.hero p{color:#c6d8df;max-width:780px;margin-bottom:0}.research-chip{display:inline-block;padding:5px 10px;background:#1c4653;color:#a6ece2;border-radius:20px;font-size:11px;letter-spacing:1px}
[data-testid="stSidebar"]{border-right:1px solid #dce5e9}
</style>""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("### 📡 Traffic workspace")
    st.caption("Network operations · reproducible research")
    source = st.radio("Data source", ["Simulated example", "Upload flow log"], key="input_source")
    uploaded = st.file_uploader("Canonical CSV or AWS VPC log", type=["csv", "log", "txt"], key="flow_upload") if source == "Upload flow log" else None
    with st.form("analysis_settings"):
        st.markdown("**Analysis settings**")
        budget = st.slider("Calibration tail budget (%)", 1, 20, 5, help="Selects thresholds from unlabeled calibration scores; not a guaranteed test false-positive rate.", key="target_fpr") / 100
        frequency = st.selectbox("Time window", ["5min", "1min", "15min", "30min"], key="frequency")
        seed = int(st.number_input("Reproducibility seed", 0, 999999, 42, key="seed"))
        run = st.form_submit_button("Run analysis", type="primary", width="stretch", key="run_analysis")
    method = st.selectbox("Inspect detector", list(METHODS), format_func=METHODS.get, key="method")
    st.divider()
    st.caption("Uploads stay in this local app's session. No external analysis API is called. Report downloads mask source addresses by default.")
    st.link_button("View source on GitHub", "https://github.com/bidhayak/network-anomaly-dashboard")

st.markdown("""<div class="hero"><span class="eyebrow">NETWORK OPERATIONS / RESEARCH LAB</span>
<h1>Understand the unusual.</h1><p>Explore traffic patterns, investigate explainable alerts, and compare detectors on a genuinely held-out interval.</p>
<br><span class="research-chip">NETWORK TRAFFIC ANOMALY DASHBOARD</span></div>""", unsafe_allow_html=True)

if source == "Upload flow log" and uploaded is None:
    st.info("Upload a UTF-8 CSV or AWS VPC flow log, then choose Run analysis. You can explore the simulated example immediately.")
    st.code("timestamp,src_ip,dst_ip,src_port,dst_port,protocol,bytes,packets,action")
    st.stop()

raw = uploaded.getvalue() if uploaded is not None else None
fingerprint = hashlib.sha256(raw).hexdigest() if raw is not None else f"synthetic-{seed}"
key = (source, fingerprint, budget, frequency, seed)
automatic = source == "Simulated example" and "analysis" not in st.session_state
if run or automatic:
    try:
        with st.spinner("Validating flows and evaluating the held-out interval…"):
            validated = load_flows(raw) if raw is not None else validate_frame(make_demo(seed=seed))
            experiment = run_experiment(validated.flows, DetectorConfig(seed=seed, target_fpr=budget), frequency,
                                        bootstrap=100, provenance="user_supplied" if raw is not None else "synthetic")
        st.session_state["analysis"] = experiment
        st.session_state["validated"] = validated
        st.session_state["analysis_key"] = key
    except (FlowValidationError, ValueError) as error:
        st.error(str(error))
        st.stop()
if st.session_state.get("analysis_key") != key:
    st.info("Choose Run analysis to apply the selected file or settings.")
    st.stop()

result = st.session_state["analysis"]
validated = st.session_state["validated"]
scored = result.scored
name = METHODS[method]
if result.manifest["provenance"] == "synthetic":
    st.info("SIMULATED EXAMPLE · These flows and incident labels are generated, not captured attacks. Metrics describe this simulation only.")
else:
    st.caption("USER-SUPPLIED DATA · Alerts indicate unusual measurements and require investigation; they do not confirm compromise.")

columns = st.columns(4)
columns[0].metric("Validated flow records", f"{len(validated.flows):,}")
columns[1].metric("Source hosts", validated.flows.src_ip.nunique())
columns[2].metric("Held-out host windows", f"{len(scored):,}")
columns[3].metric(f"{name} alerts", int(scored[method + "_alert"].sum()))
st.caption(f"Test interval: {scored.window_start.min():%Y-%m-%d %H:%M} – {scored.window_end.max():%H:%M} UTC. "
           "Models fit the first 50% of time windows; thresholds use the next 25%; results below use the final 25%.")

overview, investigate, evaluation, methods = st.tabs(["Traffic overview", "Investigate alerts", "Evaluation", "Method & data quality"])
with overview:
    st.subheader("Traffic across the observation period")
    series = result.windows.groupby("window_start", as_index=False).agg(total_bytes=("total_bytes", "sum"), flows=("flow_count", "sum"))
    series["megabytes"] = series.total_bytes / 1e6
    figure = px.area(series, x="window_start", y="megabytes", color_discrete_sequence=["#087f8c"], labels={"window_start": "Time (UTC)", "megabytes": "Traffic (MB)"})
    for partition, color in [("reference", "#dbeafe"), ("calibration", "#fef3c7"), ("test", "#d1fae5")]:
        interval = result.manifest["partitions"][partition]
        figure.add_vrect(x0=interval["start"], x1=interval["end"], fillcolor=color, opacity=0.2, line_width=0,
                         annotation_text=partition.upper(), annotation_position="top left")
    figure.update_layout(height=320, margin=dict(l=15, r=15, t=35, b=15), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="white")
    st.plotly_chart(figure, width="stretch", key="traffic_chart")
    left, right = st.columns([1.3, 1])
    with left:
        st.markdown("#### Which hosts generated alerts?")
        host = scored.assign(alert=scored[method + "_alert"].astype(int)).groupby("src_ip", as_index=False).agg(alerts=("alert", "sum"))
        host = host.sort_values("alerts", ascending=False).head(12)
        chart = px.bar(host, x="alerts", y="src_ip", orientation="h", color_discrete_sequence=["#087f8c"], labels={"alerts": "Alerted test windows", "src_ip": "Source host"})
        chart.update_layout(height=330, margin=dict(l=0, r=15, t=10, b=0), yaxis=dict(autorange="reversed"))
        st.plotly_chart(chart, width="stretch", key="host_chart")
    with right:
        st.markdown("#### Same test interval. Three detectors.")
        comparison = pd.DataFrame({"Detector": list(METHODS.values()), "Alerts": [int(scored[m + "_alert"].sum()) for m in METHODS]})
        st.dataframe(comparison, hide_index=True, width="stretch")
        st.caption("More alerts do not mean better detection. Compare recall and false-positive rates in Evaluation.")
        st.markdown("**Data quality**")
        st.write(f"{validated.input_rows:,} input rows · {len(validated.rejected):,} rejected · {validated.duplicate_rows:,} exact duplicates removed")

with investigate:
    st.subheader("Investigate the held-out windows")
    controls = st.columns([2, 1])
    selected_hosts = controls[0].multiselect("Source hosts", sorted(scored.src_ip.unique()), key="selected_hosts")
    alerts_only = controls[1].checkbox("Alerts only", value=True, key="alerts_only")
    visible = scored[scored[method + "_alert"]] if alerts_only else scored
    if selected_hosts:
        visible = visible[visible.src_ip.isin(selected_hosts)]
    visible = visible.sort_values(method + "_score", ascending=False)
    display_columns = ["window_start", "src_ip", method + "_score", "flow_count", "total_bytes", "reject_count", "unique_dst_ports", "unique_dst_ips"]
    st.dataframe(visible[display_columns].head(500), hide_index=True, width="stretch")
    if len(visible):
        selected_id = st.selectbox("Inspect a window", visible.window_id.tolist(), key="inspect_window")
        chosen = visible[visible.window_id.eq(selected_id)].iloc[0]
        st.markdown("**Exact rule conditions**")
        st.write(chosen.rule_reasons)
        st.markdown("**Measurements relative to the reference period**")
        st.write(chosen.baseline_context)
        st.caption("Baseline deviations provide context. They are not causal feature attributions for Isolation Forest.")
    else:
        st.success("No windows match these filters.")

with evaluation:
    st.subheader("Measure detection, not just alert volume")
    if result.evaluation["labeled_rows"]:
        table = metric_table(result.evaluation)
        metrics_to_show = ["method", "precision", "recall", "f1", "false_positive_rate", "average_precision"]
        names = {"method": "Detector", "precision": "Precision", "recall": "Recall", "f1": "F1",
                 "false_positive_rate": "False-positive rate", "average_precision": "Average precision"}
        st.dataframe(table[metrics_to_show], hide_index=True, width="stretch",
                     column_config={key: st.column_config.NumberColumn(label, format="%.3f")
                                    for key, label in names.items() if key != "method"} | {"method": "Detector"})
        with st.expander("Confusion counts and full metrics"):
            st.dataframe(table, hide_index=True, width="stretch")
        st.caption("Blank metrics are undefined. Average precision summarizes the precision–recall ranking; scores are not attack probabilities.")
        labels = scored[scored.label.notna()]
        if labels.label.nunique() == 2:
            curve = go.Figure()
            for detector, detector_name in METHODS.items():
                precision, recall, _ = precision_recall_curve(labels.label.astype(int), labels[detector + "_score"])
                curve.add_trace(go.Scatter(x=recall, y=precision, name=detector_name, mode="lines"))
            curve.update_layout(xaxis_title="Recall", yaxis_title="Precision", height=350, margin=dict(t=15))
            st.plotly_chart(curve, width="stretch", key="precision_recall")
        intervals = [{"Detector": METHODS[detector], "Metric": metric, **interval}
                     for detector, record in result.evaluation["methods"].items() for metric, interval in record["intervals"].items()]
        with st.expander("95% time-block bootstrap intervals"):
            st.dataframe(pd.DataFrame(intervals), hide_index=True, width="stretch")
            st.caption("100 resamples of whole test timestamps, retaining simultaneous hosts together. Dependence between adjacent timestamps and limited scenario diversity remain limitations.")
    else:
        st.info("This capture has no complete labels. Detection accuracy, recall, and false-positive rates cannot be calculated from it.")

with methods:
    st.subheader("Trace every result")
    st.markdown("**Fixed rules** detect repeated rejections, many destination ports or IPs, and large transfers. "
                "**Robust statistics** use positive log-feature deviations from reference medians. "
                "**Isolation Forest** learns reference feature patterns. Both learned detectors use independent, unlabeled calibration quantiles.")
    st.write("Allowed model features:", ", ".join(FEATURES))
    st.caption("Addresses, timestamps, labels, and scenario names are excluded from model input. Flows are attributed to their start-time window. This is retrospective analysis, not a live packet sensor.")
    st.json({"partitions": result.manifest["partitions"], "thresholds": result.manifest["detector"]["thresholds"],
             "calibration_alert_rates": result.manifest["detector"]["calibration_alert_rates"]}, expanded=False)
    st.write(validated.summary)
    if len(validated.rejected):
        st.dataframe(validated.rejected.head(100), hide_index=True)
        st.download_button("Download rejected-row diagnostics", csv_bytes(validated.rejected), "rejected_rows.csv", "text/csv")
    st.download_button("Download reproducibility manifest", json_bytes(result.manifest), "manifest.json", "application/json")

st.divider()
include_ips = st.checkbox("Include original source IPs in the report", value=False, key="include_ips")
st.download_button("Download analysis report (.zip)", export_bundle(result, include_source_ips=include_ips),
                   "network_anomaly_report.zip", "application/zip", type="primary", key="download_report")
st.caption("Report contains held-out predictions, metrics, confidence intervals, and the run manifest. Research prototype by Bidhayak Baral.")
