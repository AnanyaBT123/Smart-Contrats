"""
Report Generator
Generates security reports in multiple formats: TXT, JSON, and HTML.
"""

import os
import json
from datetime import datetime
from typing import Optional


def generate_report(evidence: dict, output_dir: str = "reports") -> dict:
    """
    Generate security reports in txt, json, and html formats.

    Args:
        evidence: Evidence dictionary from evidence_collector
        output_dir: Directory to write reports into

    Returns:
        dict with keys 'txt', 'json', 'html' mapping to file paths
    """
    os.makedirs(output_dir, exist_ok=True)

    contract_name = evidence.get("contract_name", "unknown")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"{contract_name}_{timestamp}"

    txt_path = os.path.join(output_dir, f"{base_name}.txt")
    json_path = os.path.join(output_dir, f"{base_name}.json")
    html_path = os.path.join(output_dir, f"{base_name}.html")

    # Write TXT report
    txt_content = generate_text_report(evidence)
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(txt_content)

    # Write JSON report
    json_content = generate_json_report(evidence)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(json_content, f, indent=2, default=str)

    # Write HTML report
    html_content = generate_html_report(evidence)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return {"txt": txt_path, "json": json_path, "html": html_path}


def generate_text_report(evidence: dict) -> str:
    """
    Generate a plain-text security report from the evidence dictionary.
    """
    sep = "=" * 60
    thin_sep = "-" * 60

    contract_name = evidence.get("contract_name") or evidence.get("contract") or os.path.basename(evidence.get("contract_path", "unknown.sol"))
    analysis_date = evidence.get("timestamp", datetime.now().isoformat())

    static = evidence.get("static_analysis", {})
    ml = evidence.get("ml_prediction", {})
    dynamic = evidence.get("dynamic_analysis", {})
    classification = evidence.get("classification") or evidence.get("decision") or {}
    if not classification and evidence.get("result"):
        classification = {
            "classification": evidence.get("result"),
            "severity": evidence.get("severity", "HIGH" if "EXPLOITABLE" in str(evidence.get("result")) else "NONE"),
            "confidence_score": evidence.get("confidence", 0.9),
            "reasoning": evidence.get("reasoning", []),
        }
    summary = evidence.get("summary", {})

    lines = [
        sep,
        "SMART CONTRACT SECURITY REPORT",
        sep,
        f"Contract: {contract_name}",
        f"Analysis Date: {analysis_date}",
        sep,
        "",
        "STATIC ANALYSIS",
        thin_sep,
    ]

    if static:
        vuln_detected = static.get("reentrancy_detected", False)
        severity = static.get("severity", "UNKNOWN")
        detectors = static.get("detectors_triggered", [])
        lines.append(f"  Reentrancy Detected : {'YES' if vuln_detected else 'NO'}")
        lines.append(f"  Severity            : {severity}")
        if detectors:
            lines.append(f"  Detectors Triggered : {', '.join(detectors)}")
        raw_findings = static.get("raw_findings", [])
        if raw_findings:
            lines.append(f"  Findings ({len(raw_findings)}):")
            for f_item in raw_findings[:5]:
                lines.append(f"    - {f_item}")
    else:
        lines.append("  No static analysis data available.")

    lines += [
        "",
        "MACHINE LEARNING PREDICTION",
        thin_sep,
    ]

    if ml:
        prob = ml.get("vulnerability_probability", ml.get("probability", 0.0))
        prediction = ml.get("prediction", "N/A")
        model_used = ml.get("model_used", "N/A")
        confidence = ml.get("confidence", "N/A")
        lines.append(f"  Model Used          : {model_used}")
        lines.append(f"  Prediction          : {prediction}")
        lines.append(f"  Probability         : {prob:.4f}")
        lines.append(f"  Confidence          : {confidence}")
    else:
        lines.append("  No ML prediction data available.")

    lines += [
        "",
        "DYNAMIC ANALYSIS",
        thin_sep,
    ]

    if dynamic:
        exploit_success = dynamic.get("exploit_successful", False)
        reentrant_calls = dynamic.get("reentrant_calls", 0)
        actual_withdrawal = dynamic.get("actual_withdrawal_wei", 0)
        expected_withdrawal = dynamic.get("expected_withdrawal_wei", 0)
        tool_used = dynamic.get("tool_used", "N/A")
        completed = dynamic.get("test_completed", False)

        lines.append(f"  Tool Used           : {tool_used}")
        lines.append(f"  Test Completed      : {'YES' if completed else 'NO'}")
        lines.append(f"  Exploit Successful  : {'YES' if exploit_success else 'NO'}")
        lines.append(f"  Reentrant Calls     : {reentrant_calls}")
        lines.append(f"  Actual Withdrawal   : {actual_withdrawal} wei")
        lines.append(f"  Expected Withdrawal : {expected_withdrawal} wei")

        tx_sequence = dynamic.get("transaction_sequence", [])
        if tx_sequence:
            lines.append(f"  Transaction Sequence ({len(tx_sequence)} steps):")
            for i, tx in enumerate(tx_sequence, 1):
                status = "✓" if tx.get("success", True) else "✗"
                desc = tx.get("description", tx.get("action", str(tx)))
                lines.append(f"    {i}. [{status}] {desc}")
    else:
        lines.append("  No dynamic analysis data available.")

    lines += [
        "",
        "FINAL CLASSIFICATION",
        thin_sep,
    ]

    if classification:
        cls = classification.get("classification", "UNDETERMINED")
        sev = classification.get("severity", "UNKNOWN")
        conf = classification.get("confidence_score", 0.0)
        reasoning = classification.get("reasoning", [])

        display_cls = str(cls).replace("_", " ")
        lines.append(f"  Classification      : {cls} / {display_cls}")
        lines.append(f"  Severity            : {sev}")
        lines.append(f"  Confidence Score    : {conf:.4f}")

        if reasoning:
            lines.append("  Reasoning:")
            for reason in reasoning:
                lines.append(f"    - {reason}")
    else:
        lines.append("  Classification data not available.")

    lines += [
        "",
        "EVIDENCE SUMMARY",
        thin_sep,
    ]

    if summary:
        lines.append(f"  Static Contributed  : {summary.get('static_contributed', False)}")
        lines.append(f"  ML Contributed      : {summary.get('ml_contributed', False)}")
        lines.append(f"  Dynamic Contributed : {summary.get('dynamic_contributed', False)}")
        total_evidence = summary.get("total_evidence_points", 0)
        lines.append(f"  Total Evidence Pts  : {total_evidence}")
    else:
        # Derive from classification if summary is missing
        cls_data = classification or {}
        lines.append(f"  Static Contributed  : {cls_data.get('static_contributed', False)}")
        lines.append(f"  ML Contributed      : {cls_data.get('ml_contributed', False)}")
        lines.append(f"  Dynamic Contributed : {cls_data.get('dynamic_contributed', False)}")

    lines += ["", sep, "END OF REPORT", sep]

    return "\n".join(lines)


def generate_html_report(evidence: dict) -> str:
    """
    Generate a styled HTML security report from the evidence dictionary.
    """
    contract_name = evidence.get("contract_name") or evidence.get("contract") or os.path.basename(evidence.get("contract_path", "unknown.sol"))
    analysis_date = evidence.get("timestamp", datetime.now().isoformat())

    static = evidence.get("static_analysis", {})
    ml = evidence.get("ml_prediction", {})
    dynamic = evidence.get("dynamic_analysis", {})
    classification = evidence.get("classification", {})

    cls_value = classification.get("classification", "UNDETERMINED")
    severity = classification.get("severity", "UNKNOWN")
    confidence = classification.get("confidence_score", 0.0)

    # Choose badge color
    badge_colors = {
        "CONFIRMED_EXPLOITABLE": ("#dc3545", "🔴 CONFIRMED EXPLOITABLE"),
        "REFUTED": ("#28a745", "🟢 REFUTED"),
        "UNDETERMINED": ("#ffc107", "🟡 UNDETERMINED"),
    }
    badge_color, badge_label = badge_colors.get(cls_value, ("#6c757d", f"❓ {cls_value}"))

    severity_colors = {
        "HIGH": "#dc3545",
        "MEDIUM": "#fd7e14",
        "LOW": "#ffc107",
        "NONE": "#28a745",
        "UNKNOWN": "#6c757d",
    }
    sev_color = severity_colors.get(severity, "#6c757d")

    # ML data
    prob = ml.get("vulnerability_probability", ml.get("probability", 0.0))
    prob_pct = int(prob * 100)
    ml_model = ml.get("model_used", "N/A")
    ml_pred = ml.get("prediction", "N/A")

    # Dynamic data
    exploit_success = dynamic.get("exploit_successful", False)
    reentrant_calls = dynamic.get("reentrant_calls", 0)
    tx_sequence = dynamic.get("transaction_sequence", [])

    # Reasoning
    reasoning = classification.get("reasoning", [])
    reasoning_html = "".join(f"<li>{r}</li>" for r in reasoning)

    # Transaction sequence
    def tx_row(i, tx):
        ok = tx.get("success", True)
        icon = "✓" if ok else "✗"
        color = "#28a745" if ok else "#dc3545"
        desc = tx.get("description", tx.get("action", str(tx)))
        return f'<tr><td>{i}</td><td style="color:{color};font-weight:bold;">{icon}</td><td>{desc}</td></tr>'

    tx_rows = "".join(tx_row(i + 1, tx) for i, tx in enumerate(tx_sequence))

    # Static findings
    detectors = static.get("detectors_triggered", [])
    det_html = "".join(f"<li><code>{d}</code></li>" for d in detectors) if detectors else "<li>None</li>"
    static_reentrancy = "YES" if static.get("reentrancy_detected", False) else "NO"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Report — {contract_name}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f4f6f9; color: #333; margin: 0; padding: 0; }}
  .container {{ max-width: 900px; margin: 40px auto; background: #fff; border-radius: 12px; box-shadow: 0 4px 24px rgba(0,0,0,0.10); overflow: hidden; }}
  .header {{ background: #1a1a2e; color: #fff; padding: 32px 40px; }}
  .header h1 {{ margin: 0 0 8px 0; font-size: 1.8rem; letter-spacing: 1px; }}
  .header .meta {{ font-size: 0.95rem; opacity: 0.75; }}
  .badge {{ display: inline-block; padding: 10px 24px; border-radius: 24px; color: #fff; font-weight: bold; font-size: 1.1rem; background: {badge_color}; margin: 20px 0; }}
  .section {{ padding: 24px 40px; border-bottom: 1px solid #eee; }}
  .section h2 {{ color: #1a1a2e; border-left: 4px solid #4f8ef7; padding-left: 10px; margin-top: 0; }}
  .kv-table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
  .kv-table td {{ padding: 7px 10px; border-bottom: 1px solid #f0f0f0; }}
  .kv-table td:first-child {{ font-weight: bold; color: #555; width: 220px; }}
  .severity-badge {{ display: inline-block; padding: 2px 12px; border-radius: 12px; color: #fff; font-weight: bold; background: {sev_color}; font-size: 0.9rem; }}
  .prob-bar-wrap {{ background: #e9ecef; border-radius: 8px; height: 22px; width: 100%; margin-top: 6px; overflow: hidden; }}
  .prob-bar {{ height: 22px; border-radius: 8px; background: linear-gradient(90deg, #4f8ef7, #dc3545); width: {prob_pct}%; transition: width 0.6s; }}
  .prob-label {{ font-size: 0.85rem; color: #666; margin-top: 3px; }}
  table.tx {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
  table.tx th {{ background: #f0f4ff; color: #1a1a2e; padding: 8px 10px; text-align: left; }}
  table.tx td {{ padding: 7px 10px; border-bottom: 1px solid #f0f0f0; }}
  ul.reasoning {{ padding-left: 20px; }}
  ul.reasoning li {{ margin: 4px 0; }}
  .footer {{ background: #f4f6f9; padding: 18px 40px; text-align: center; color: #aaa; font-size: 0.85rem; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>🔐 Smart Contract Security Report</h1>
    <div class="meta">
      <strong>Contract:</strong> {contract_name} &nbsp;|&nbsp;
      <strong>Date:</strong> {analysis_date}
    </div>
  </div>

  <div class="section">
    <h2>Final Classification</h2>
    <div class="badge">{badge_label}</div>
    <table class="kv-table">
      <tr><td>Severity</td><td><span class="severity-badge">{severity}</span></td></tr>
      <tr><td>Confidence Score</td><td>{confidence:.4f}</td></tr>
      <tr><td>Static Analysis Contributed</td><td>{'✓' if classification.get('static_contributed') else '✗'}</td></tr>
      <tr><td>ML Contributed</td><td>{'✓' if classification.get('ml_contributed') else '✗'}</td></tr>
      <tr><td>Dynamic Analysis Contributed</td><td>{'✓' if classification.get('dynamic_contributed') else '✗'}</td></tr>
    </table>
    {"<h3>Reasoning</h3><ul class='reasoning'>" + reasoning_html + "</ul>" if reasoning else ""}
  </div>

  <div class="section">
    <h2>Static Analysis</h2>
    <table class="kv-table">
      <tr><td>Reentrancy Detected</td><td>{static_reentrancy}</td></tr>
      <tr><td>Severity</td><td><span class="severity-badge">{static.get('severity', 'UNKNOWN')}</span></td></tr>
      <tr><td>Detectors Triggered</td><td><ul>{det_html}</ul></td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Machine Learning Prediction</h2>
    <table class="kv-table">
      <tr><td>Model</td><td>{ml_model}</td></tr>
      <tr><td>Prediction</td><td>{ml_pred}</td></tr>
      <tr><td>Vulnerability Probability</td><td>
        <div class="prob-bar-wrap"><div class="prob-bar"></div></div>
        <div class="prob-label">{prob:.4f} ({prob_pct}%)</div>
      </td></tr>
    </table>
  </div>

  <div class="section">
    <h2>Dynamic Analysis</h2>
    <table class="kv-table">
      <tr><td>Tool Used</td><td>{dynamic.get('tool_used', 'N/A')}</td></tr>
      <tr><td>Test Completed</td><td>{'✓' if dynamic.get('test_completed') else '✗'}</td></tr>
      <tr><td>Exploit Successful</td><td>{'🔴 YES' if exploit_success else '🟢 NO'}</td></tr>
      <tr><td>Reentrant Calls</td><td>{reentrant_calls}</td></tr>
      <tr><td>Actual Withdrawal (wei)</td><td>{dynamic.get('actual_withdrawal_wei', 0)}</td></tr>
      <tr><td>Expected Withdrawal (wei)</td><td>{dynamic.get('expected_withdrawal_wei', 0)}</td></tr>
    </table>
    {"<h3>Transaction Sequence</h3><table class='tx'><tr><th>#</th><th>Status</th><th>Description</th></tr>" + tx_rows + "</table>" if tx_rows else ""}
  </div>

  <div class="footer">
    Generated by Smart Contract Security Analyzer &nbsp;|&nbsp; For research purposes only
  </div>
</div>
</body>
</html>"""

    return html


def generate_json_report(evidence: dict) -> dict:
    """
    Generate a structured JSON report from the evidence dictionary.
    """
    contract_name = evidence.get("contract_name") or evidence.get("contract") or os.path.basename(evidence.get("contract_path", "unknown.sol"))
    analysis_date = evidence.get("timestamp", datetime.now().isoformat())
    classification = evidence.get("classification", {})

    return {
        "report_version": "1.0.0",
        "tool": "Smart Contract Security Analyzer",
        "generated_at": datetime.now().isoformat(),
        "contract": {
            "name": contract_name,
            "analysis_date": analysis_date,
        },
        "static_analysis": evidence.get("static_analysis", {}),
        "ml_prediction": evidence.get("ml_prediction", {}),
        "dynamic_analysis": evidence.get("dynamic_analysis", {}),
        "classification": classification,
        "summary": evidence.get("summary", {
            "static_contributed": classification.get("static_contributed", False),
            "ml_contributed": classification.get("ml_contributed", False),
            "dynamic_contributed": classification.get("dynamic_contributed", False),
        }),
        "raw_evidence": evidence,
    }
