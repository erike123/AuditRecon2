"""
Scope Checker Module
====================
Validates findings against bug bounty scope rules.
"""

import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class ScopeChecker:
    """Checks if findings are in-scope for bug bounty programs."""

    def __init__(self, scope_config: Dict):
        self.config = scope_config
        self.trusted_roles = scope_config.get("trusted_roles", [])
        self.out_of_scope_keywords = scope_config.get("out_of_scope_keywords", [])
        self.in_scope_contracts = scope_config.get("in_scope_contracts", [])
        self.out_of_scope_contracts = scope_config.get("out_of_scope_contracts", [])
        self.severity_caps = scope_config.get("severity_caps", {})
        self.known_issues = scope_config.get("known_issues", [])

    def check_finding(self, finding: Dict) -> Dict:
        """
        Check if a finding is in scope.

        Returns:
            Dict with:
                - in_scope: bool
                - reasons: List of reasons
                - severity_cap: Optional severity cap
                - warnings: List of warnings
        """
        result = {
            "in_scope": True,
            "reasons": [],
            "warnings": [],
            "severity_cap": None,
            "checks_performed": []
        }

        description = finding.get("description", "").lower()
        contract = finding.get("contract", "")
        function = finding.get("function", "")
        attack_vector = finding.get("attack_vector", "").lower()

        # Check 1: Trusted role dependency
        trusted_check = self._check_trusted_roles(description, attack_vector)
        result["checks_performed"].append(trusted_check)
        if not trusted_check["passed"]:
            result["in_scope"] = False
            result["reasons"].append(trusted_check["reason"])
            result["severity_cap"] = trusted_check.get("severity_cap")

        # Check 2: Out-of-scope keywords
        keyword_check = self._check_keywords(description)
        result["checks_performed"].append(keyword_check)
        if not keyword_check["passed"]:
            result["in_scope"] = False
            result["reasons"].append(keyword_check["reason"])

        # Check 3: Contract in scope
        contract_check = self._check_contract(contract)
        result["checks_performed"].append(contract_check)
        if not contract_check["passed"]:
            result["in_scope"] = False
            result["reasons"].append(contract_check["reason"])

        # Check 4: Known issues
        known_check = self._check_known_issues(description)
        result["checks_performed"].append(known_check)
        if not known_check["passed"]:
            result["in_scope"] = False
            result["reasons"].append(known_check["reason"])

        # Generate warnings
        result["warnings"] = self._generate_warnings(finding)

        return result

    def _check_trusted_roles(self, description: str, attack_vector: str) -> Dict:
        """Check if finding relies on trusted role abuse."""
        check = {
            "name": "trusted_role_check",
            "passed": True,
            "reason": None,
            "severity_cap": None
        }

        # Common patterns indicating trusted role dependency
        trusted_patterns = [
            r"compromised?\s+(admin|manager|owner|guardian|operator)",
            r"malicious\s+(admin|manager|owner|guardian|operator|hub|pool)",
            r"(admin|manager|owner|guardian)\s+(abuse|exploit|attack)",
            r"privileged\s+(role|access|actor)",
            r"trusted\s+(role|actor|component)\s+(compromise|abuse)",
        ]

        combined = f"{description} {attack_vector}"

        for pattern in trusted_patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                check["passed"] = False
                check["reason"] = "Finding relies on trusted role compromise/abuse"
                check["severity_cap"] = "Medium"
                break

        # Also check against explicit trusted roles
        for role in self.trusted_roles:
            if role.lower() in combined:
                if any(word in combined for word in ["compromise", "malicious", "abuse", "attack"]):
                    check["passed"] = False
                    check["reason"] = f"Finding relies on trusted {role} abuse"
                    check["severity_cap"] = "Medium"
                    break

        return check

    def _check_keywords(self, description: str) -> Dict:
        """Check for out-of-scope keywords."""
        check = {
            "name": "keyword_check",
            "passed": True,
            "reason": None
        }

        for keyword in self.out_of_scope_keywords:
            if keyword.lower() in description:
                check["passed"] = False
                check["reason"] = f"Contains out-of-scope keyword: {keyword}"
                break

        return check

    def _check_contract(self, contract: str) -> Dict:
        """Check if contract is in scope."""
        check = {
            "name": "contract_scope_check",
            "passed": True,
            "reason": None
        }

        if not contract:
            return check  # Can't check without contract name

        # Check explicit out-of-scope
        for pattern in self.out_of_scope_contracts:
            if self._match_pattern(contract, pattern):
                check["passed"] = False
                check["reason"] = f"Contract {contract} is explicitly out of scope"
                return check

        # If in_scope_contracts is defined, contract must match
        if self.in_scope_contracts:
            in_scope = any(
                self._match_pattern(contract, pattern)
                for pattern in self.in_scope_contracts
            )
            if not in_scope:
                check["passed"] = False
                check["reason"] = f"Contract {contract} is not in the scope list"

        return check

    def _check_known_issues(self, description: str) -> Dict:
        """Check if finding matches known issues."""
        check = {
            "name": "known_issues_check",
            "passed": True,
            "reason": None
        }

        for issue in self.known_issues:
            # Simple substring matching for now
            if isinstance(issue, str) and issue.lower() in description:
                check["passed"] = False
                check["reason"] = f"Matches known issue: {issue[:50]}..."
                break
            elif isinstance(issue, dict):
                keywords = issue.get("keywords", [])
                if all(kw.lower() in description for kw in keywords):
                    check["passed"] = False
                    check["reason"] = f"Matches known issue: {issue.get('name', 'Unknown')}"
                    break

        return check

    def _match_pattern(self, text: str, pattern: str) -> bool:
        """Match text against a pattern (supports wildcards)."""
        # Convert glob-like pattern to regex
        regex_pattern = pattern.replace("*", ".*").replace("?", ".")
        return bool(re.match(regex_pattern, text, re.IGNORECASE))

    def _generate_warnings(self, finding: Dict) -> List[str]:
        """Generate warnings about potential scope issues."""
        warnings = []
        description = finding.get("description", "").lower()

        # Warning patterns
        warning_checks = [
            {
                "pattern": r"theoretical|hypothetical|edge.?case",
                "warning": "Finding may be considered theoretical without PoC"
            },
            {
                "pattern": r"gas\s+(cost|limit|optimization)",
                "warning": "Gas-related issues may be low priority"
            },
            {
                "pattern": r"(dos|denial.of.service)\s+(?!.*fund)",
                "warning": "DoS without fund loss may be lower severity"
            },
            {
                "pattern": r"centralization|admin.key|multi.?sig",
                "warning": "Centralization risks may be acknowledged by design"
            },
            {
                "pattern": r"front.?run|sandwich|mev",
                "warning": "MEV-related issues may require specific conditions"
            },
        ]

        for check in warning_checks:
            if re.search(check["pattern"], description, re.IGNORECASE):
                warnings.append(check["warning"])

        return warnings

    def get_summary(self) -> Dict:
        """Get summary of scope configuration."""
        return {
            "trusted_roles_count": len(self.trusted_roles),
            "out_of_scope_keywords_count": len(self.out_of_scope_keywords),
            "in_scope_contracts_count": len(self.in_scope_contracts),
            "out_of_scope_contracts_count": len(self.out_of_scope_contracts),
            "known_issues_count": len(self.known_issues),
            "severity_caps": self.severity_caps,
            "in_scope_count": len(self.in_scope_contracts),
            "out_of_scope_count": len(self.out_of_scope_contracts) + len(self.out_of_scope_keywords)
        }

    def explain_scope(self) -> str:
        """Generate human-readable scope explanation."""
        lines = ["=== Scope Configuration ===\n"]

        if self.trusted_roles:
            lines.append("Trusted Roles (issues involving these are capped/excluded):")
            for role in self.trusted_roles:
                lines.append(f"  - {role}")
            lines.append("")

        if self.out_of_scope_keywords:
            lines.append("Out-of-Scope Keywords:")
            for kw in self.out_of_scope_keywords:
                lines.append(f"  - {kw}")
            lines.append("")

        if self.known_issues:
            lines.append("Known Issues (already acknowledged):")
            for issue in self.known_issues[:10]:  # Limit display
                if isinstance(issue, str):
                    lines.append(f"  - {issue[:60]}...")
                elif isinstance(issue, dict):
                    lines.append(f"  - {issue.get('name', 'Unknown')}")
            if len(self.known_issues) > 10:
                lines.append(f"  ... and {len(self.known_issues) - 10} more")
            lines.append("")

        if self.severity_caps:
            lines.append("Severity Caps:")
            for condition, cap in self.severity_caps.items():
                lines.append(f"  - {condition}: Max {cap}")

        return '\n'.join(lines)
