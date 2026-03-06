"""
Known Issues Database Module
==============================
Loads, searches, and cross-references a knowledge base of confirmed findings.
The KB grows with each audit — new patterns are stored and matched against
future scans to accelerate escalation.

Usage:
    db = KnownIssuesDB()
    db.load()
    matches = db.match_code(solidity_source_code)
    matches = db.match_finding("description of finding")
    db.add_finding({...})
"""

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from datetime import datetime


class KnownIssuesDB:
    """Knowledge base of confirmed audit findings with pattern matching."""

    def __init__(self, db_dir: Path = None):
        self.db_dir = db_dir or Path(__file__).parent / "known_issues"
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.findings: List[Dict] = []
        self._loaded = False

    def load(self):
        """Load all findings from the known_issues directory."""
        self.findings = []
        for json_file in sorted(self.db_dir.glob("*.json")):
            try:
                data = json.loads(json_file.read_text(encoding="utf-8"))
                data["_source_file"] = json_file.name
                self.findings.append(data)
            except Exception as e:
                print(f"  [!] Failed to load {json_file.name}: {e}")
        self._loaded = True
        return len(self.findings)

    def _ensure_loaded(self):
        if not self._loaded:
            self.load()

    # ── Search by keywords ──────────────────────────────────────────────

    def search(self, query: str, top_n: int = 5) -> List[Tuple[Dict, float]]:
        """Search findings by free-text query. Returns (finding, score) pairs."""
        self._ensure_loaded()
        query_terms = set(re.findall(r"\b\w{3,}\b", query.lower()))
        scored = []

        for finding in self.findings:
            keywords = set(k.lower() for k in finding.get("search_keywords", []))
            title_terms = set(re.findall(r"\b\w{3,}\b", finding.get("title", "").lower()))
            desc_terms = set(re.findall(r"\b\w{3,}\b",
                             finding.get("pattern", {}).get("description", "").lower()))

            all_terms = keywords | title_terms | desc_terms

            overlap = query_terms & all_terms
            if overlap:
                score = len(overlap) / max(len(query_terms), 1)
                scored.append((finding, round(score, 3)))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_n]

    # ── Match against Solidity source code ──────────────────────────────

    def match_code(self, source_code: str, file_path: str = "") -> List[Dict]:
        """
        Match known issue patterns against Solidity source code.
        Returns list of matches with finding info and matched signatures.
        """
        self._ensure_loaded()
        matches = []

        for finding in self.findings:
            pattern = finding.get("pattern", {})
            code_sigs = pattern.get("code_signatures", [])
            sol_patterns = pattern.get("solidity_patterns", [])

            matched_sigs = [sig for sig in code_sigs if sig in source_code]
            matched_patterns = []
            for sp in sol_patterns:
                try:
                    if re.search(sp, source_code):
                        matched_patterns.append(sp)
                except re.error:
                    pass

            total_sigs = len(code_sigs) + len(sol_patterns)
            total_matched = len(matched_sigs) + len(matched_patterns)

            if total_sigs > 0 and total_matched > 0:
                confidence = round(total_matched / total_sigs * 100, 1)
                matches.append({
                    "finding_id": finding["id"],
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "category": finding["category"],
                    "confidence": confidence,
                    "matched_signatures": matched_sigs,
                    "matched_patterns": matched_patterns,
                    "file": file_path,
                    "escalation_hints": finding.get("escalation_strategy", {}).get("check_list", []),
                    "prior_audits": finding.get("prior_audits", []),
                    "generalizable_to": pattern.get("generalizable_to", [])
                })

        matches.sort(key=lambda m: m["confidence"], reverse=True)
        return matches

    # ── Match against a finding description ─────────────────────────────

    def match_finding(self, description: str, contract: str = None,
                      function: str = None) -> List[Dict]:
        """
        Match a finding description against known issues.
        Returns matches with escalation strategy.
        """
        self._ensure_loaded()
        desc_lower = description.lower()
        matches = []

        for finding in self.findings:
            score = 0
            matched_on = []

            # Keyword match
            keywords = finding.get("search_keywords", [])
            kw_hits = [kw for kw in keywords if kw.lower() in desc_lower]
            if kw_hits:
                score += len(kw_hits) * 2
                matched_on.append(f"keywords: {', '.join(kw_hits[:5])}")

            # Title similarity
            title_terms = set(re.findall(r"\b\w{4,}\b", finding.get("title", "").lower()))
            desc_terms = set(re.findall(r"\b\w{4,}\b", desc_lower))
            title_overlap = title_terms & desc_terms
            if title_overlap:
                score += len(title_overlap) * 3
                matched_on.append(f"title: {', '.join(title_overlap)}")

            # Pattern type match
            pattern_desc = finding.get("pattern", {}).get("description", "").lower()
            pattern_terms = set(re.findall(r"\b\w{4,}\b", pattern_desc))
            pattern_overlap = pattern_terms & desc_terms
            if len(pattern_overlap) >= 3:
                score += len(pattern_overlap) * 2
                matched_on.append(f"pattern: {len(pattern_overlap)} terms")

            # Code signature match in description
            sigs = finding.get("pattern", {}).get("code_signatures", [])
            sig_hits = [s for s in sigs if s.lower() in desc_lower]
            if sig_hits:
                score += len(sig_hits) * 4
                matched_on.append(f"signatures: {', '.join(sig_hits[:3])}")

            # Contract name in finding
            if contract:
                finding_text = json.dumps(finding).lower()
                if contract.lower() in finding_text:
                    score += 10
                    matched_on.append(f"contract: {contract}")

            if score >= 4:
                escalation = finding.get("escalation_strategy", {})
                matches.append({
                    "finding_id": finding["id"],
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "category": finding["category"],
                    "score": score,
                    "matched_on": matched_on,
                    "escalation_checklist": escalation.get("check_list", []),
                    "escalation_low_to_med": escalation.get("escalation_from_low_to_medium", ""),
                    "escalation_med_to_high": escalation.get("escalation_from_medium_to_high", ""),
                    "prior_audits": finding.get("prior_audits", []),
                    "attack_flow": finding.get("attack_flow", []),
                    "related_findings": finding.get("related_findings", [])
                })

        matches.sort(key=lambda m: m["score"], reverse=True)
        return matches

    # ── Bulk scan a codebase ────────────────────────────────────────────

    def scan_codebase(self, source_path: Path) -> List[Dict]:
        """
        Scan all .sol files in a codebase against the KB.
        Returns aggregated matches grouped by finding.
        """
        self._ensure_loaded()
        all_matches = {}

        sol_files = list(source_path.rglob("*.sol"))
        for sol_file in sol_files:
            if any(skip in str(sol_file).lower() for skip in ["/test/", "/mock/", "/script/"]):
                continue
            try:
                code = sol_file.read_text(encoding="utf-8", errors="ignore")
                file_matches = self.match_code(code, str(sol_file))

                for m in file_matches:
                    fid = m["finding_id"]
                    if fid not in all_matches:
                        all_matches[fid] = {
                            "finding_id": fid,
                            "title": m["title"],
                            "severity": m["severity"],
                            "category": m["category"],
                            "files": [],
                            "max_confidence": 0,
                            "total_signature_hits": 0,
                            "escalation_hints": m["escalation_hints"],
                            "prior_audits": m["prior_audits"],
                            "generalizable_to": m["generalizable_to"]
                        }

                    all_matches[fid]["files"].append({
                        "path": m["file"],
                        "confidence": m["confidence"],
                        "matched_signatures": m["matched_signatures"]
                    })
                    all_matches[fid]["max_confidence"] = max(
                        all_matches[fid]["max_confidence"], m["confidence"]
                    )
                    all_matches[fid]["total_signature_hits"] += (
                        len(m["matched_signatures"]) + len(m["matched_patterns"])
                    )

            except Exception:
                continue

        results = list(all_matches.values())
        results.sort(key=lambda r: r["max_confidence"], reverse=True)
        return results

    # ── Add new finding to KB ───────────────────────────────────────────

    def add_finding(self, finding: Dict) -> str:
        """
        Add a new finding to the knowledge base.
        Returns the file path of the saved finding.
        """
        required = ["id", "title", "category", "severity", "pattern"]
        for field in required:
            if field not in finding:
                raise ValueError(f"Missing required field: {field}")

        finding.setdefault("status", "unconfirmed")
        finding.setdefault("search_keywords", [])
        finding.setdefault("added_at", datetime.now().isoformat())

        # Auto-generate search keywords from title and description
        auto_keywords = set(re.findall(r"\b\w{4,}\b", finding["title"].lower()))
        if finding["pattern"].get("description"):
            auto_keywords |= set(re.findall(r"\b\w{5,}\b",
                                  finding["pattern"]["description"].lower()))
        existing = set(k.lower() for k in finding["search_keywords"])
        finding["search_keywords"] = list(existing | auto_keywords)

        # Save
        slug = re.sub(r"[^a-z0-9]+", "_", finding["id"].lower()).strip("_")
        filename = f"{slug}.json"
        filepath = self.db_dir / filename

        filepath.write_text(json.dumps(finding, indent=2, ensure_ascii=False), encoding="utf-8")

        # Reload
        self._loaded = False
        return str(filepath)

    # ── List all findings ───────────────────────────────────────────────

    def list_findings(self) -> List[Dict]:
        """List all findings with summary info."""
        self._ensure_loaded()
        return [
            {
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "category": f["category"],
                "protocol": f.get("protocol", "generic"),
                "status": f.get("status", "unknown"),
                "prior_audits": len(f.get("prior_audits", [])),
                "keywords": len(f.get("search_keywords", []))
            }
            for f in self.findings
        ]

    # ── Get escalation strategy ─────────────────────────────────────────

    def get_escalation(self, finding_id: str) -> Optional[Dict]:
        """Get full escalation strategy for a specific finding."""
        self._ensure_loaded()
        for f in self.findings:
            if f["id"] == finding_id:
                return {
                    "finding_id": f["id"],
                    "title": f["title"],
                    "severity": f["severity"],
                    "escalation_strategy": f.get("escalation_strategy", {}),
                    "attack_flow": f.get("attack_flow", []),
                    "validation_guards_bypassed": f.get("validation_guards_bypassed", []),
                    "impact": f.get("impact", {}),
                    "mitigation": f.get("mitigation", {}),
                    "prior_audits": f.get("prior_audits", [])
                }
        return None

    # ── Stats ───────────────────────────────────────────────────────────

    def stats(self) -> Dict:
        """Get KB statistics."""
        self._ensure_loaded()
        by_severity = {}
        by_category = {}
        by_protocol = {}

        for f in self.findings:
            sev = f.get("severity", "UNKNOWN")
            cat = f.get("category", "unknown")
            proto = f.get("protocol", "generic")
            by_severity[sev] = by_severity.get(sev, 0) + 1
            by_category[cat] = by_category.get(cat, 0) + 1
            by_protocol[proto] = by_protocol.get(proto, 0) + 1

        return {
            "total_findings": len(self.findings),
            "by_severity": by_severity,
            "by_category": by_category,
            "by_protocol": by_protocol
        }
