"""
Post-Freeze Analyzer Module
===========================
Analyzes commits after frozen snapshot to detect duplicates and patterns.
"""

import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from datetime import datetime

from .git_analyzer import GitAnalyzer


class PostFreezeAnalyzer:
    """Analyzes post-freeze commits to avoid duplicates and find patterns."""

    def __init__(self, repo_path: str, frozen_commit: str):
        self.repo_path = Path(repo_path)
        self.frozen_commit = frozen_commit
        self.git_analyzer = GitAnalyzer(repo_path)

    def analyze_finding_against_fixes(self, finding: Dict) -> Dict:
        """
        Analyze if a finding was already fixed after freeze.

        Returns:
            Dict with:
                - likely_duplicate: bool
                - matching_fixes: List of commits
                - pattern_matches: List of similar fixes
                - recommendation: str
                - eligibility_status: str
        """
        result = {
            "likely_duplicate": False,
            "matching_fixes": [],
            "pattern_matches": [],
            "similar_bugs_found": [],
            "recommendation": "",
            "eligibility_status": "Unknown",
            "confidence": 0.0
        }

        contract = finding.get("contract", "")
        function = finding.get("function", "")
        description = finding.get("description", "")

        # Extract key terms from finding
        key_terms = self._extract_key_terms(description)

        # Step 1: Check if exact contract/function was fixed
        exact_matches = self._find_exact_fixes(contract, function)
        result["matching_fixes"] = exact_matches

        if exact_matches:
            result["likely_duplicate"] = True
            result["confidence"] = 0.9
            result["eligibility_status"] = "Likely duplicate - bug fixed after freeze"
            result["recommendation"] = "DO NOT SUBMIT - Someone likely reported this during competition"
            return result

        # Step 2: Check for pattern matches
        pattern_matches = self._find_pattern_fixes(key_terms, contract)
        result["pattern_matches"] = pattern_matches

        if pattern_matches:
            result["confidence"] = 0.7
            result["recommendation"] = "CAUTION - Similar bug was fixed. Verify your finding is different."

        # Step 3: Find similar bugs in other contracts
        similar = self._find_similar_unfixed_bugs(key_terms, contract)
        result["similar_bugs_found"] = similar

        if similar:
            result["recommendation"] = f"GOOD - Found {len(similar)} similar unfixed bugs. Investigate those!"

        # Step 4: Determine eligibility
        result["eligibility_status"] = self._determine_eligibility(result)

        return result

    def _find_exact_fixes(self, contract: str, function: str) -> List[Dict]:
        """Find commits that fixed the exact contract/function."""
        if not contract:
            return []

        fixes = []

        # Get all commits touching this contract after freeze
        commits = self.git_analyzer.get_file_history(
            f"**/{contract}.sol",
            since_date=None
        )

        for commit in commits:
            # Check if it's after frozen commit
            if not self._is_after_freeze(commit["hash"]):
                continue

            # Check if commit message suggests a fix
            msg = commit["message"].lower()
            is_fix = any(word in msg for word in ["fix", "patch", "resolve", "correct", "address"])

            if is_fix:
                # Check if it mentions the function
                if function and function.lower() in msg:
                    fixes.append({
                        "commit": commit["hash"],
                        "date": commit["date"],
                        "message": commit["message"],
                        "match_type": "exact",
                        "confidence": 0.95
                    })
                else:
                    # Contract match but not function
                    fixes.append({
                        "commit": commit["hash"],
                        "date": commit["date"],
                        "message": commit["message"],
                        "match_type": "contract_only",
                        "confidence": 0.7
                    })

        return fixes

    def _find_pattern_fixes(self, key_terms: List[str], contract: str) -> List[Dict]:
        """Find commits that fixed similar patterns."""
        pattern_fixes = []

        # Get all security-related commits after freeze
        all_commits = self.git_analyzer.get_commits()

        for commit in all_commits:
            if not self._is_after_freeze(commit["hash"]):
                continue

            msg = commit["message"].lower()

            # Check if it's a fix
            if not any(word in msg for word in ["fix", "patch", "resolve"]):
                continue

            # Check for term matches
            matches = sum(1 for term in key_terms if term in msg)

            if matches >= 2:  # At least 2 matching terms
                pattern_fixes.append({
                    "commit": commit["hash"],
                    "date": commit["date"],
                    "message": commit["message"],
                    "matched_terms": [t for t in key_terms if t in msg],
                    "match_count": matches,
                    "confidence": min(0.9, matches * 0.2)
                })

        return sorted(pattern_fixes, key=lambda x: x["match_count"], reverse=True)

    def _find_similar_unfixed_bugs(self, key_terms: List[str],
                                   exclude_contract: str) -> List[Dict]:
        """Find similar patterns in OTHER contracts that weren't fixed."""
        # This would require scanning unfixed contracts
        # For now, return guidance on where to look

        similar = []

        # Common vulnerability patterns based on key terms
        vulnerability_patterns = {
            "underflow": ["ShareClassManager", "BalanceSheet", "Accounting"],
            "overflow": ["PricingLib", "MathLib"],
            "validation": ["AsyncVault", "SyncManager", "VaultRouter"],
            "bounds": ["BatchRequestManager", "AsyncRequestManager"],
            "reentrancy": ["AsyncVault", "VaultRouter", "Gateway"],
        }

        for term in key_terms:
            if term in vulnerability_patterns:
                for contract in vulnerability_patterns[term]:
                    if contract != exclude_contract:
                        similar.append({
                            "contract": contract,
                            "pattern": term,
                            "reason": f"Similar {term} issue may exist",
                            "priority": "High"
                        })

        return similar

    def _is_after_freeze(self, commit_hash: str) -> bool:
        """Check if a commit is after the frozen snapshot."""
        # Use git merge-base to check ancestry
        result = subprocess.run(
            ["git", "merge-base", "--is-ancestor", self.frozen_commit, commit_hash],
            cwd=self.repo_path,
            capture_output=True
        )
        return result.returncode == 0

    def _extract_key_terms(self, text: str) -> List[str]:
        """Extract vulnerability-related key terms."""
        # Focus on security terms
        text_lower = text.lower()

        security_terms = [
            "underflow", "overflow", "bounds", "validation", "check",
            "reentrancy", "callback", "external", "auth", "access",
            "control", "permission", "privilege", "arithmetic",
            "calculation", "negative", "zero", "max", "min",
            "inflate", "manipulate", "bypass", "exploit"
        ]

        found_terms = []
        for term in security_terms:
            if term in text_lower:
                found_terms.append(term)

        # Also extract contract/function names
        contract_pattern = r'\b([A-Z][a-zA-Z]*(?:Manager|Vault|Gateway|Adapter|Guard))\b'
        contracts = re.findall(contract_pattern, text)
        found_terms.extend([c.lower() for c in contracts])

        return list(set(found_terms))

    def _determine_eligibility(self, analysis: Dict) -> str:
        """Determine eligibility status based on analysis."""
        if analysis["likely_duplicate"]:
            return "NOT ELIGIBLE - Duplicate (bug fixed after freeze)"

        if analysis["pattern_matches"]:
            return "UNCERTAIN - Similar bug fixed, verify uniqueness"

        if analysis["similar_bugs_found"]:
            return "POTENTIALLY ELIGIBLE - Focus on similar unfixed bugs"

        return "LIKELY ELIGIBLE - No matching fixes found"

    def generate_duplicate_report(self, finding: Dict, analysis: Dict) -> str:
        """Generate a human-readable duplicate analysis report."""
        lines = ["=" * 70]
        lines.append("POST-FREEZE DUPLICATE ANALYSIS")
        lines.append("=" * 70)
        lines.append("")

        # Summary
        lines.append(f"Finding: {finding.get('description', 'N/A')[:60]}...")
        lines.append(f"Contract: {finding.get('contract', 'N/A')}")
        lines.append(f"Function: {finding.get('function', 'N/A')}")
        lines.append("")

        # Status
        status = "🔴 LIKELY DUPLICATE" if analysis["likely_duplicate"] else "🟢 POTENTIALLY UNIQUE"
        lines.append(f"Status: {status}")
        lines.append(f"Confidence: {analysis['confidence'] * 100:.0f}%")
        lines.append(f"Eligibility: {analysis['eligibility_status']}")
        lines.append("")

        # Exact matches
        if analysis["matching_fixes"]:
            lines.append("❌ EXACT MATCHES FOUND (Post-Freeze Fixes):")
            lines.append("")
            for fix in analysis["matching_fixes"]:
                lines.append(f"  Commit: {fix['commit'][:8]}")
                lines.append(f"  Date: {fix['date']}")
                lines.append(f"  Message: {fix['message']}")
                lines.append(f"  Match Type: {fix['match_type']}")
                lines.append(f"  Confidence: {fix['confidence'] * 100:.0f}%")
                lines.append("")
        else:
            lines.append("✅ NO EXACT MATCHES - Contract/function not fixed after freeze")
            lines.append("")

        # Pattern matches
        if analysis["pattern_matches"]:
            lines.append("⚠️  SIMILAR PATTERNS FOUND:")
            lines.append("")
            for match in analysis["pattern_matches"][:5]:
                lines.append(f"  Commit: {match['commit'][:8]}")
                lines.append(f"  Date: {match['date']}")
                lines.append(f"  Message: {match['message']}")
                lines.append(f"  Matched Terms: {', '.join(match['matched_terms'])}")
                lines.append("")

        # Similar unfixed bugs
        if analysis["similar_bugs_found"]:
            lines.append("🎯 RECOMMENDED: Check These Contracts Instead:")
            lines.append("")
            for bug in analysis["similar_bugs_found"]:
                lines.append(f"  • {bug['contract']}: {bug['reason']}")
            lines.append("")

        # Recommendation
        lines.append("-" * 70)
        lines.append("RECOMMENDATION:")
        lines.append(analysis["recommendation"])
        lines.append("-" * 70)

        return "\n".join(lines)

    def get_post_freeze_stats(self) -> Dict:
        """Get statistics about post-freeze commits."""
        commits = self.git_analyzer.get_commits()

        post_freeze = [c for c in commits if self._is_after_freeze(c["hash"])]

        security_commits = [
            c for c in post_freeze
            if any(word in c["message"].lower() for word in ["fix", "security", "vuln", "exploit"])
        ]

        return {
            "total_post_freeze_commits": len(post_freeze),
            "security_related_commits": len(security_commits),
            "frozen_commit": self.frozen_commit,
            "latest_commit": commits[0]["hash"] if commits else None,
            "time_span": f"{post_freeze[-1]['date']} to {post_freeze[0]['date']}" if post_freeze else "N/A"
        }


class EligibilityChecker:
    """Checks eligibility for bug bounty rewards."""

    PLATFORM_RULES = {
        "cantina_competition": {
            "name": "Cantina Competition (Time-boxed)",
            "eligibility": "Submissions must be during competition period",
            "post_freeze_fix": "Not eligible - competition ended",
            "duplicate_policy": "First valid submission wins"
        },
        "cantina_ongoing": {
            "name": "Cantina Ongoing Bounty",
            "eligibility": "Submissions accepted anytime",
            "post_freeze_fix": "Maybe eligible if bug in current deployed code",
            "duplicate_policy": "First valid submission wins"
        },
        "immunefi": {
            "name": "Immunefi",
            "eligibility": "Based on current production code",
            "post_freeze_fix": "Eligible if bug exists in current deployed contracts",
            "duplicate_policy": "First valid submission wins"
        },
        "code4rena": {
            "name": "Code4rena",
            "eligibility": "Time-boxed audit period only",
            "post_freeze_fix": "Not eligible - submissions close at end date",
            "duplicate_policy": "First valid submission wins"
        }
    }

    def check_eligibility(self, platform: str, finding_date: str,
                         competition_end: str = None,
                         bug_fixed_date: str = None) -> Dict:
        """Check eligibility based on platform and dates."""
        rules = self.PLATFORM_RULES.get(platform, {})

        result = {
            "platform": platform,
            "rules": rules,
            "eligible": "Unknown",
            "reason": "",
            "confidence": 0.0
        }

        if platform == "cantina_competition":
            if competition_end and finding_date > competition_end:
                result["eligible"] = "No"
                result["reason"] = "Submitted after competition ended"
                result["confidence"] = 1.0
            elif bug_fixed_date and bug_fixed_date < finding_date:
                result["eligible"] = "Likely No"
                result["reason"] = "Bug likely already reported (fixed before your submission)"
                result["confidence"] = 0.8

        elif platform == "immunefi":
            result["eligible"] = "Yes"
            result["reason"] = "Immunefi judges on current code, not frozen snapshots"
            result["confidence"] = 0.9

        return result
