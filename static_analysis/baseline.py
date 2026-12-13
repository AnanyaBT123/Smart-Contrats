"""Independent Slither/SmartCheck adapters and a lossless finding baseline."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
SLITHER_CATEGORY = {
    "reentrancy-eth":"reentrancy", "reentrancy-no-eth":"reentrancy",
    "reentrancy-unlimited-gas":"reentrancy", "reentrancy-benign":"reentrancy",
    "reentrancy-events":"reentrancy", "arbitrary-send":"access_control",
    "suicidal":"unprotected_selfdestruct", "controlled-delegatecall":"delegatecall_injection",
    "timestamp":"timestamp_dependency", "tx-origin":"tx_origin_auth",
    "integer-overflow":"integer_overflow", "unchecked-lowlevel":"unchecked_return",
    "unchecked-send":"unchecked_return", "uninitialized-state":"uninitialized_variable",
    "uninitialized-local":"uninitialized_variable", "shadowing-state":"shadowing",
    "calls-loop":"denial_of_service", "access-control":"access_control",
}
CATEGORY_IDS = {
    "reentrancy":("SWC-107", "CWE-841"), "integer_overflow":("SWC-101", "CWE-190"),
    "unchecked_return":("SWC-104", "CWE-252"), "timestamp_dependency":("SWC-116", "CWE-829"),
    "tx_origin_auth":("SWC-115", "CWE-477"), "unprotected_selfdestruct":("SWC-106", "CWE-749"),
    "delegatecall_injection":("SWC-112", "CWE-829"), "access_control":("SWC-105", "CWE-862"),
    "denial_of_service":("SWC-128", "CWE-400"),
}
SEVERITY = {"high":"high", "critical":"critical", "medium":"medium", "low":"low",
            "informational":"informational", "optimization":"informational"}
CONFIDENCE = {"high":0.9, "medium":0.65, "low":0.4}


def _invoke(executable: str, args: list[str], **kwargs):
    command=[executable,*args]
    # npm installs Windows CLI shims as .cmd files; invoke them through cmd.exe.
    if os.name=="nt" and Path(executable).suffix.lower() in {".cmd", ".bat"}:
        return subprocess.run(subprocess.list2cmdline(command),shell=True,**kwargs)
    return subprocess.run(command,**kwargs)


def _version(executable: str, args: list[str]) -> str | None:
    try:
        p = _invoke(executable,args,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=10)
        text = (p.stdout + "\n" + p.stderr).strip()
        m = re.search(r"(?:version\s*[:=]?\s*v?|slither\s+v?)(\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?)", text, re.I)
        if m: return m.group(1)
        if len(text.splitlines())==1 and re.fullmatch(r"v?\d+\.\d+(?:\.\d+)?(?:[-+][\w.-]+)?",text.strip(),re.I):
            return text.strip().lstrip("v")
        return None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _finding(contract_id: str, analyzer: str, version: str | None, category: str,
             severity: str | None, confidence: float | None, source_file: str | None,
             start: int | None, end: int | None, description: str, original: Any) -> dict:
    swc, cwe = CATEGORY_IDS.get(category, (None, None))
    return {"contract_id":contract_id, "analyzer_name":analyzer, "analyzer_version":version,
            "vulnerability_category":category, "swc_mapping":swc, "cwe_mapping":cwe,
            "severity":SEVERITY.get((severity or "").lower(), "unknown"),
            "confidence":confidence, "source_file":source_file, "start_line":start, "end_line":end,
            "description":description, "original_analyzer_output":original}


def _source_range(mapping: dict) -> tuple[int | None, int | None]:
    lines = mapping.get("lines") or []
    if lines:
        try: return min(int(x) for x in lines), max(int(x) for x in lines)
        except (TypeError, ValueError): pass
    return None, None


def parse_slither(data: dict, contract_id: str, version: str | None, default_file: str) -> list[dict]:
    findings=[]
    for item in data.get("results", {}).get("detectors", []) or []:
        check=str(item.get("check", "unknown")); category=SLITHER_CATEGORY.get(check, check.replace("-", "_"))
        elements=item.get("elements", []) or []; locs=[]; files=[]
        for el in elements:
            sm=el.get("source_mapping", {}) if isinstance(el,dict) else {}
            a,b=_source_range(sm); 
            if a is not None: locs.append((a,b))
            f=sm.get("filename_relative") or sm.get("filename_short") or sm.get("filename_used")
            if f: files.append(str(f))
        start=min((x[0] for x in locs), default=None); end=max((x[1] for x in locs), default=None)
        raw_file=files[0] if files else default_file
        findings.append(_finding(contract_id,"slither",version,category,item.get("impact"),
            CONFIDENCE.get(str(item.get("confidence","")).lower()),raw_file,start,end,
            str(item.get("description", "")).strip(),item))
    return findings


def _smartcheck_category(rule: str, description: str) -> str:
    text=(rule+" "+description).lower()
    patterns=[("reentrancy",r"re.?entr|dao"),("integer_overflow",r"overflow|underflow|integer"),
      ("unchecked_return",r"unchecked|return value|low.?level call"),("timestamp_dependency",r"timestamp|block time|time.?depend"),
      ("tx_origin_auth",r"tx[._ ]origin|transaction origin"),("unprotected_selfdestruct",r"selfdestruct|suicide"),
      ("delegatecall_injection",r"delegatecall"),("access_control",r"access.?control|authorization|unprotected"),
      ("denial_of_service",r"denial.?of.?service|dos")]
    for cat,pat in patterns:
        if re.search(pat,text): return cat
    return "smartcheck:"+(rule.strip() or "unclassified").lower().replace(" ","_")


def parse_smartcheck(raw: str, contract_id: str, version: str | None, default_file: str) -> list[dict]:
    findings=[]
    try: root=ET.fromstring(raw)
    except ET.ParseError:
        # The CLI's textual report used by SmartCheck integrations exposes ruleId and line.
        # Parse only lines carrying both fields; retain the original line verbatim.
        rule_pattern=re.compile(r"ruleId\s*[:=]?\s*([A-Za-z0-9_.-]+)",re.I)
        matches=list(rule_pattern.finditer(raw))
        for i,match in enumerate(matches):
            stop=matches[i+1].start() if i+1<len(matches) else len(raw)
            block=raw[match.start():stop]
            line_match=re.search(r"\bline\s*[:=]?\s*(\d+)",block,re.I)
            if not line_match: continue
            rule=match.group(1); line_no=int(line_match.group(1)); category=_smartcheck_category(rule,block)
            findings.append(_finding(contract_id,"smartcheck",version,category,None,None,default_file,
                line_no,line_no,block.strip(),{"text_block":block}))
        return findings
    for node in root.iter():
        if node is root or not any(k in node.tag.lower() for k in ("issue", "violation", "finding")): continue
        attrs={k.lower():v for k,v in node.attrib.items()}
        values={child.tag.split("}")[-1].lower(): (child.text or "").strip() for child in node.iter() if child is not node}
        get=lambda *keys: next((attrs[k] for k in keys if k in attrs), next((values[k] for k in keys if k in values), ""))
        rule=get("ruleid","rule_id","rule","id","name")
        desc=get("description","message","detail","text") or rule or "SmartCheck finding"
        location=get("line","startline","start_line")
        try: start=int(re.search(r"\d+",location).group(0)) if location else None
        except (AttributeError, ValueError): start=None
        endval=get("endline","end_line")
        try: end=int(re.search(r"\d+",endval).group(0)) if endval else start
        except (AttributeError, ValueError): end=start
        f=get("file","filename","path","source") or default_file
        severity=get("severity","impact") or None
        original={"xml":ET.tostring(node,encoding="unicode")}
        findings.append(_finding(contract_id,"smartcheck",version,_smartcheck_category(rule,desc),severity,None,f,start,end,desc,original))
    return findings


def _run_one(name: str, executable: str, args: list[str], path: Path, contract_id: str,
             version: str | None, timeout: int) -> dict:
    start=time.perf_counter(); base={"analyzer_name":name,"analyzer_version":version,"status":"unavailable",
        "execution_time_seconds":0.0,"exit_code":None,"error":None,"findings":[],"raw_output":""}
    resolved=shutil.which(executable)
    if not resolved:
        base["error"]=f"{executable} executable not found"; return base
    try:
        proc=_invoke(resolved,args,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=timeout,cwd=str(path.parent))
        raw=proc.stdout
        base.update({"exit_code":proc.returncode,"raw_output":raw or proc.stderr,"status":"completed" if proc.returncode==0 else "completed_with_warnings"})
        if name=="slither":
            text=raw.strip()
            # Slither may emit diagnostics before its JSON payload; locate the JSON object without inventing findings.
            pos=text.find('{')
            if pos<0: raise ValueError("Slither returned no JSON document")
            data,_=json.JSONDecoder().raw_decode(text[pos:]); base["findings"]=parse_slither(data,contract_id,version,path.name)
            if data.get("success") is False:
                base["status"]="error"; base["error"]=data.get("error") or "Slither reported analysis failure"
        else:
            base["findings"]=parse_smartcheck(raw,contract_id,version,path.name)
            if raw.lstrip().startswith("<"):
                try: ET.fromstring(raw)
                except ET.ParseError as e: raise ValueError(f"SmartCheck XML parse error: {e}") from e
            elif proc.returncode==0 and not raw.strip():
                base["error"]="SmartCheck returned no output; no findings inferred"
            elif raw.strip() and not base["findings"]:
                base["status"]="completed_unparsed"
                base["error"]="Output preserved; no recognized finding format, so no findings were inferred"
    except subprocess.TimeoutExpired:
        base.update(status="timeout",error=f"timed out after {timeout}s")
    except (OSError,ValueError,json.JSONDecodeError) as e:
        base.update(status="error",error=str(e))
    finally:
        base["execution_time_seconds"]=round(time.perf_counter()-start,6)
    return base


def correlate_findings(findings: list[dict], line_tolerance: int = 2) -> list[dict]:
    """Group cross-analyzer findings only when category and source locations agree."""
    groups=[]; used=set()
    ordered=sorted(enumerate(findings),key=lambda x:((x[1].get("source_file") or "").casefold(),x[1].get("start_line") or -1,x[1]["vulnerability_category"]))
    for idx,f in ordered:
        if idx in used: continue
        cat=f["vulnerability_category"]; file=(f.get("source_file") or "").replace("\\","/").split("/")[-1].casefold()
        members=[idx]; a=f.get("start_line"); b=f.get("end_line") or a
        if a is not None:
            for j,g in ordered:
                if j==idx or j in used or g["vulnerability_category"]!=cat: continue
                gfile=(g.get("source_file") or "").replace("\\","/").split("/")[-1].casefold()
                c=g.get("start_line"); d=g.get("end_line") or c
                if file and file==gfile and c is not None and c <= (b or a)+line_tolerance and d >= a-line_tolerance and g["analyzer_name"] not in {findings[m]["analyzer_name"] for m in members}:
                    members.append(j); a=min(a,c); b=max(b,d)
        used.update(members)
        if len(members)>1:
            groups.append({"correlation_id":hashlib.sha256((cat+file+str(a)+":"+str(b)).encode()).hexdigest()[:16],
                           "vulnerability_category":cat,"source_file":f.get("source_file"),"start_line":a,"end_line":b,
                           "finding_indexes":members,"analyzers":sorted({findings[m]["analyzer_name"] for m in members})})
    return groups


def analyze_contract(contract_path: str | os.PathLike, *, timeout: int = 120,
                     output_dir: str | os.PathLike | None = None) -> dict:
    path=Path(contract_path).resolve()
    if not path.is_file(): raise FileNotFoundError(f"Contract file not found: {path}")
    content=path.read_bytes(); contract_id=hashlib.sha256(content).hexdigest()
    from .adapters import SlitherAdapter, SmartCheckAdapter
    adapters=[SlitherAdapter(),SmartCheckAdapter()]
    results=[adapter.analyze(path,contract_id,adapter.version(),timeout) for adapter in adapters]
    findings=[f for r in results for f in r["findings"]]
    correlations=correlate_findings(findings)
    severity_rank={"critical":5,"high":4,"medium":3,"low":2,"informational":1,"unknown":0}
    categories=sorted({f["vulnerability_category"] for f in findings})
    highest=max((f["severity"] for f in findings),key=lambda x:severity_rank.get(x,0),default="none")
    report={"schema_version":SCHEMA_VERSION,"contract_id":contract_id,"contract_path":str(path),
            "analyzer_results":results,"findings":findings,"correlations":correlations,
            "summary":{"finding_count":len(findings),"correlated_group_count":len(correlations),
                       "analyzers_completed":sum(r["status"].startswith("completed") for r in results),
                       "total_execution_time_seconds":round(sum(r["execution_time_seconds"] for r in results),6)},
            # Compatibility keys used by the existing Streamlit and decision-engine workflow.
            "contract":path.name,"tool":"slither+smartcheck","success":any(r["status"].startswith("completed") for r in results),
            "is_vulnerable":bool(findings),"vulnerability_type":categories[0] if categories else None,
            "reentrancy_detected":any(f["vulnerability_category"]=="reentrancy" for f in findings),
            "severity":highest,"confidence":max((f["confidence"] or 0 for f in findings),default=0),
            "detectors_triggered":sorted({f["analyzer_name"] for f in findings}),
            "raw_findings":[f["description"] for f in findings],"details":[f["description"] for f in findings]}
    if output_dir:
        dest=Path(output_dir); dest.mkdir(parents=True,exist_ok=True)
        (dest/f"{contract_id}.json").write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    return report


if __name__ == "__main__":
    import argparse
    parser=argparse.ArgumentParser(description="Run independent Slither and SmartCheck static analysis")
    parser.add_argument("contract",help="Path to a Solidity source file")
    parser.add_argument("--output-dir",default="reports/static_baseline",help="Directory for the combined JSON report")
    parser.add_argument("--timeout",type=int,default=120)
    args=parser.parse_args()
    print(json.dumps(analyze_contract(args.contract,timeout=args.timeout,output_dir=args.output_dir),indent=2,ensure_ascii=False))
