import json
import unittest
from unittest.mock import patch
from pathlib import Path

from static_analysis.baseline import analyze_contract, correlate_findings, parse_slither, parse_smartcheck


class TestStaticBaseline(unittest.TestCase):
  def test_slither_normalizes_detector_and_full_line_range(self):
    data={"results":{"detectors":[{"check":"reentrancy-eth","impact":"High","confidence":"High",
      "description":"External call before state update","elements":[{"name":"withdraw()","source_mapping":{"filename_relative":"Vault.sol","lines":[10,11,12]}}]}]}}
    result=parse_slither(data,"cid","0.11.0","Vault.sol")[0]
    self.assertEqual((result["analyzer_name"],result["vulnerability_category"],result["swc_mapping"]),("slither","reentrancy","SWC-107"))
    self.assertEqual((result["start_line"],result["end_line"],result["confidence"]),(10,12,0.9))
    self.assertEqual(result["original_analyzer_output"]["check"],"reentrancy-eth")


  def test_smartcheck_preserves_xml_and_does_not_infer_unknown_rule(self):
    raw='<Issues><Issue ruleId="SCWE-foo" severity="Medium"><Description>Custom AST warning</Description><Line>8</Line><File>Vault.sol</File></Issue></Issues>'
    result=parse_smartcheck(raw,"cid","2.0","Vault.sol")[0]
    self.assertEqual(result["vulnerability_category"],"smartcheck:scwe-foo")
    self.assertEqual((result["start_line"],result["severity"]),(8,"medium"))
    self.assertIn("<Issue",result["original_analyzer_output"]["xml"])

  def test_smartcheck_text_report_requires_rule_and_line(self):
    raw="ruleId: SOLIDITY_TX_ORIGIN\nseverity: warning\nline: 41\ncompiler note without finding"
    findings=parse_smartcheck(raw,"cid","2.0","Vault.sol")
    self.assertEqual(len(findings),1)
    self.assertEqual(findings[0]["vulnerability_category"],"tx_origin_auth")
    self.assertEqual(findings[0]["start_line"],41)
    self.assertTrue(findings[0]["original_analyzer_output"]["text_block"].startswith(raw.splitlines()[0]))


  def test_correlates_only_same_category_and_overlapping_source_lines(self):
    base={"source_file":"Vault.sol","start_line":20,"end_line":21,"vulnerability_category":"reentrancy"}
    findings=[dict(base,analyzer_name="slither"),dict(base,start_line=22,end_line=23,analyzer_name="smartcheck"),
              dict(base,start_line=40,end_line=42,analyzer_name="slither")]
    groups=correlate_findings(findings,line_tolerance=2)
    self.assertEqual(len(groups),1); self.assertEqual(set(groups[0]["finding_indexes"]),{0,1})


  def test_both_unavailable_still_returns_a_report_and_writes_it(self):
    import tempfile
    with tempfile.TemporaryDirectory() as td:
      tmp_path=Path(td); source=tmp_path/"Tiny.sol"; source.write_text("pragma solidity ^0.8.0; contract Tiny {}",encoding="utf-8")
      with patch("static_analysis.baseline.shutil.which",return_value=None):
        report=analyze_contract(source,output_dir=tmp_path/"reports")
      self.assertEqual(report["summary"]["finding_count"],0)
      self.assertEqual([r["status"] for r in report["analyzer_results"]],["unavailable","unavailable"])
      saved=next((tmp_path/"reports").glob("*.json"))
      self.assertEqual(json.loads(saved.read_text(encoding="utf-8"))["contract_id"],report["contract_id"])

  def test_two_adapters_run_independently_and_findings_remain_separate(self):
    import tempfile
    from types import SimpleNamespace
    slither_json=json.dumps({"success":True,"results":{"detectors":[{"check":"reentrancy-eth","impact":"High","confidence":"High","description":"test","elements":[{"source_mapping":{"filename_relative":"Both.sol","lines":[3]}}]}]}})
    smartcheck_xml='<Issues><Issue ruleId="reentrancy" severity="High"><Description>reentrancy report</Description><Line>3</Line><File>Both.sol</File></Issue></Issues>'
    def fake_run(cmd,**kwargs):
      return SimpleNamespace(returncode=0,stdout=slither_json if cmd[0]=="slither" else smartcheck_xml,stderr="")
    with tempfile.TemporaryDirectory() as td:
      src=Path(td)/"Both.sol"; src.write_text("contract Both {}",encoding="utf-8")
      with patch("static_analysis.baseline.shutil.which",side_effect=lambda name:name), patch("static_analysis.baseline._version",return_value="test-version"), patch("static_analysis.adapters._version",return_value="test-version"), patch("static_analysis.baseline.subprocess.run",side_effect=fake_run) as run:
        report=analyze_contract(src)
      self.assertEqual(run.call_count,2)
      self.assertEqual([r["status"] for r in report["analyzer_results"]],["completed","completed"])
      self.assertEqual([f["analyzer_name"] for f in report["findings"]],["slither","smartcheck"])
      self.assertEqual(len(report["correlations"]),1)


  def test_normalized_manifests_and_splits_exist_without_dataset_mutation(self):
    root=Path(__file__).resolve().parents[1]
    self.assertTrue((root/"datasets"/"normalized"/"schema.json").is_file())
    self.assertTrue((root/"datasets"/"normalized"/"group_splits.jsonl").is_file())
