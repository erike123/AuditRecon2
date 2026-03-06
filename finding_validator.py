"""
Finding Validator Module
========================
Comprehensive validation of bug bounty findings.
"""

import re
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from datetime import datetime

from .git_analyzer import GitAnalyzer
from .scope_checker import ScopeChecker

# Import KB
try:
    from known_issues_db import KnownIssuesDB
except ImportError:
    sys.path.insert(0, str(Path(__file__).parent))
    try:
        from known_issues_db import KnownIssuesDB
    except ImportError:
        KnownIssuesDB = None


class FindingValidator:
    """Validates bug bounty findings against multiple criteria."""

    def __init__(self, program_config: Dict):
        self.config = program_config
        self.source_path = Path(program_config.get("source_path", ""))
        self.audits_path = Path(program_config.get("audits_path", "")) if program_config.get("audits_path") else None
        self.frozen_commit = program_config.get("frozen_commit")

        # Initialize sub-modules
        if self.source_path.exists():
            self.git_analyzer = GitAnalyzer(str(self.source_path))
        else:
            self.git_analyzer = None

        self.scope_checker = ScopeChecker(program_config.get("scope", {}))

        # Initialize KB
        self.kb = None
        if KnownIssuesDB:
            self.kb = KnownIssuesDB()
            self.kb.load()

    def validate(self, finding_description: str,
                target_contract: str = None,
                target_function: str = None) -> Dict:
        """
        Perform comprehensive finding validation.

        Returns validation result with likelihood percentage.
        """
        result = {
            "timestamp": datetime.now().isoformat(),
            "finding": {
                "description": finding_description,
                "contract": target_contract,
                "function": target_function
            },
            "checks": {},
            "likelihood_percent": 100,  # Start at 100, subtract for issues
            "recommendation": "",
            "details": {}
        }

        # Run all validation checks
        checks = [
            ("code_exists", self._check_code_exists, target_contract, target_function),
            ("scope_compliance", self._check_scope_compliance, finding_description, target_contract),
            ("not_previously_audited", self._check_not_audited, finding_description, target_contract),
            ("no_recent_fix", self._check_no_recent_fix, target_contract, target_function),
            ("git_sync_status", self._check_git_sync, None, None),
            ("trusted_role_dependency", self._check_trusted_role, finding_description, None),
            ("known_issue_match", self._check_known_issues, finding_description, target_contract),
        ]

        for check_name, check_func, arg1, arg2 in checks:
            try:
                check_result = check_func(arg1, arg2) if arg1 is not None or arg2 is not None else check_func()
                result["checks"][check_name] = check_result

                # Adjust likelihood based on check results
                if not check_result.get("passed"):
                    penalty = check_result.get("penalty", 20)
                    result["likelihood_percent"] -= penalty

            except Exception as e:
                result["checks"][check_name] = {
                    "passed": None,
                    "message": f"Check failed with error: {str(e)}",
                    "penalty": 0
                }

        # Ensure likelihood is between 0-100
        result["likelihood_percent"] = max(0, min(100, result["likelihood_percent"]))

        # Generate recommendation
        result["recommendation"] = self._generate_recommendation(result)

        return result

    def _check_code_exists(self, contract: str, function: str) -> Dict:
        """Check if the vulnerable code exists in current codebase."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 30,
            "details": {}
        }

        if not self.source_path.exists():
            check["passed"] = None
            check["message"] = "Source path not configured"
            check["penalty"] = 0
            return check

        if contract:
            # Search for contract file
            contract_files = list(self.source_path.rglob(f"*{contract}*.sol"))

            if not contract_files:
                check["passed"] = False
                check["message"] = f"Contract {contract} not found in codebase"
                return check

            check["details"]["contract_files"] = [str(f) for f in contract_files[:5]]

            if function:
                # Check if function exists in any of the files
                function_found = False
                for cf in contract_files:
                    try:
                        content = cf.read_text(encoding='utf-8', errors='ignore')
                        if re.search(rf"function\s+{function}\s*\(", content):
                            function_found = True
                            check["details"]["function_location"] = str(cf)
                            break
                    except Exception:
                        continue

                if not function_found:
                    check["passed"] = False
                    check["message"] = f"Function {function} not found in {contract}"
                    return check

        check["message"] = "Vulnerable code exists in current codebase"
        return check

    def _check_scope_compliance(self, description: str, contract: str) -> Dict:
        """Check if finding is in scope."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 40,
            "details": {}
        }

        finding_dict = {
            "description": description,
            "contract": contract or "",
            "attack_vector": description
        }

        scope_result = self.scope_checker.check_finding(finding_dict)
        check["details"] = scope_result

        if not scope_result["in_scope"]:
            check["passed"] = False
            check["message"] = "; ".join(scope_result["reasons"])
            if scope_result.get("severity_cap"):
                check["message"] += f" (Severity capped at {scope_result['severity_cap']})"
                check["penalty"] = 25  # Lower penalty for capped vs excluded
        else:
            check["message"] = "Finding is in scope"

        if scope_result.get("warnings"):
            check["details"]["warnings"] = scope_result["warnings"]

        return check

    def _check_not_audited(self, description: str, contract: str) -> Dict:
        """Check if finding was already reported in previous audits."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 50,
            "details": {"audits_searched": 0, "potential_matches": []}
        }

        if not self.audits_path or not self.audits_path.exists():
            check["message"] = "No audit reports path configured"
            check["penalty"] = 0
            return check

        # Search audit files
        audit_files = list(self.audits_path.rglob("*.md")) + list(self.audits_path.rglob("*.pdf"))
        check["details"]["audits_searched"] = len(audit_files)

        # Extract key terms from finding
        key_terms = self._extract_key_terms(description)
        if contract:
            key_terms.append(contract.lower())

        # Search for matches (only in text-readable files)
        for audit_file in audit_files:
            if audit_file.suffix == ".md":
                try:
                    content = audit_file.read_text(encoding='utf-8', errors='ignore').lower()
                    matches = sum(1 for term in key_terms if term in content)

                    if matches >= 3:  # Threshold for potential match
                        check["details"]["potential_matches"].append({
                            "file": audit_file.name,
                            "match_count": matches
                        })
                except Exception:
                    continue

        if check["details"]["potential_matches"]:
            # High match count = likely already audited
            max_matches = max(m["match_count"] for m in check["details"]["potential_matches"])
            if max_matches >= 5:
                check["passed"] = False
                check["message"] = f"Finding may be in previous audit (matched {max_matches} terms)"
            else:
                check["message"] = f"Partial match in audits - verify manually"
                check["penalty"] = 15
        else:
            check["message"] = f"Not found in {len(audit_files)} audit reports"

        return check

    def _check_no_recent_fix(self, contract: str, function: str) -> Dict:
        """Check if there's a recent fix for this issue."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 35,
            "details": {"related_commits": []}
        }

        if not self.git_analyzer:
            check["message"] = "Git analysis not available"
            check["penalty"] = 0
            return check

        # Search for fix-related commits
        search_terms = ["fix", "patch", "resolve", "correct"]
        if function:
            search_terms.append(function)

        for term in search_terms:
            commits = self.git_analyzer.search_commits(term)
            for commit in commits[:10]:  # Limit results
                msg = commit.get("message", "").lower()
                # Check if commit is related to the contract/function
                if contract and contract.lower() in msg:
                    check["details"]["related_commits"].append(commit)
                elif function and function.lower() in msg:
                    check["details"]["related_commits"].append(commit)

        if check["details"]["related_commits"]:
            check["passed"] = False
            check["message"] = f"Found {len(check['details']['related_commits'])} potentially related fix commits"
        else:
            check["message"] = "No recent fixes found for this area"

        return check

    def _check_git_sync(self) -> Dict:
        """Check if local code is synced with remote."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 10,
            "details": {}
        }

        if not self.git_analyzer:
            check["message"] = "Git analysis not available"
            check["penalty"] = 0
            return check

        status = self.git_analyzer.get_remote_status()
        check["details"] = status

        if status.get("behind", 0) > 0:
            check["passed"] = False
            check["message"] = f"Local is {status['behind']} commits behind remote"
        elif status.get("ahead", 0) > 0:
            check["message"] = f"Local is {status['ahead']} commits ahead of remote"
        else:
            check["message"] = "Local is synced with remote"

        return check

    def _check_trusted_role(self, description: str) -> Dict:
        """Check if finding depends on trusted role compromise."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 40,
            "details": {"detected_roles": []}
        }

        trusted_patterns = [
            (r"compromised?\s+(\w+)", "compromised"),
            (r"malicious\s+(\w+)", "malicious"),
            (r"(\w+)\s+abuse", "abuse"),
            (r"privileged\s+(\w+)", "privileged"),
        ]

        description_lower = description.lower()

        for pattern, attack_type in trusted_patterns:
            matches = re.findall(pattern, description_lower)
            for match in matches:
                if match in ["admin", "manager", "owner", "guardian", "operator", "hub", "pool"]:
                    check["details"]["detected_roles"].append({
                        "role": match,
                        "attack_type": attack_type
                    })

        if check["details"]["detected_roles"]:
            roles = [r["role"] for r in check["details"]["detected_roles"]]
            check["passed"] = False
            check["message"] = f"Finding requires trusted role compromise: {', '.join(set(roles))}"
        else:
            check["message"] = "No trusted role dependency detected"

        return check

    def _check_known_issues(self, description: str, contract: str) -> Dict:
        """Cross-reference finding against Known Issues KB for escalation."""
        check = {
            "passed": True,
            "message": "",
            "penalty": 0,  # KB match is a BONUS, not a penalty
            "details": {"kb_matches": [], "escalation_hints": []}
        }

        if not self.kb:
            check["message"] = "Known Issues KB not available"
            return check

        matches = self.kb.match_finding(description, contract=contract)

        if matches:
            check["details"]["kb_matches"] = [
                {
                    "id": m["finding_id"],
                    "title": m["title"],
                    "severity": m["severity"],
                    "score": m["score"],
                    "matched_on": m["matched_on"],
                    "prior_audits": m.get("prior_audits", [])
                }
                for m in matches[:3]
            ]
            check["details"]["escalation_hints"] = matches[0].get("escalation_checklist", [])

            top = matches[0]
            auditors = [a["auditor"] for a in top.get("prior_audits", [])]
            audit_str = f" (confirmed by {', '.join(auditors)})" if auditors else ""
            check["message"] = (
                f"Matches known issue {top['finding_id']}: {top['title'][:50]}"
                f"{audit_str} — use 'kb escalate {top['finding_id']}' for strategy"
            )
            # BOOST likelihood instead of penalizing
            check["penalty"] = -15  # negative = bonus
        else:
            check["message"] = "No matching known issues (novel finding)"

        return check

    def _extract_key_terms(self, text: str) -> List[str]:
        """Extract key terms from finding description."""
        # Remove common words
        stop_words = {
            "the", "a", "an", "is", "are", "was", "were", "be", "been",
            "being", "have", "has", "had", "do", "does", "did", "will",
            "would", "could", "should", "may", "might", "must", "shall",
            "can", "need", "to", "of", "in", "for", "on", "with", "at",
            "by", "from", "as", "into", "through", "during", "before",
            "after", "above", "below", "between", "under", "again",
            "further", "then", "once", "here", "there", "when", "where",
            "why", "how", "all", "each", "every", "both", "few", "more",
            "most", "other", "some", "such", "no", "nor", "not", "only",
            "own", "same", "so", "than", "too", "very", "just", "and",
            "but", "if", "or", "because", "until", "while", "this", "that"
        }

        # Extract words
        words = re.findall(r'\b[a-zA-Z]{3,}\b', text.lower())

        # Filter and return unique terms
        terms = [w for w in words if w not in stop_words]
        return list(set(terms))[:20]  # Limit to 20 terms

    def _generate_recommendation(self, result: Dict) -> str:
        """Generate recommendation based on validation results."""
        likelihood = result["likelihood_percent"]

        if likelihood >= 70:
            return "HIGH CONFIDENCE: Finding appears valid. Proceed with submission after final verification."
        elif likelihood >= 50:
            return "MEDIUM CONFIDENCE: Finding may be valid but has concerns. Address flagged issues before submitting."
        elif likelihood >= 30:
            return "LOW CONFIDENCE: Finding has significant issues. Consider pivoting to a different angle or target."
        else:
            return "NOT RECOMMENDED: Finding is likely invalid or out of scope. Do not submit in current form."

    def quick_validate(self, description: str) -> Tuple[bool, str]:
        """Quick validation returning simple pass/fail."""
        result = self.validate(description)
        passed = result["likelihood_percent"] >= 50
        return passed, result["recommendation"]
