"""
Threat Analyzer Module
======================
Generates and analyzes threat models from Solidity source code.
"""

import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum


class Severity(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class ThreatCategory(Enum):
    REENTRANCY = "Reentrancy"
    ACCESS_CONTROL = "Access Control"
    ARITHMETIC = "Arithmetic"
    ORACLE = "Oracle Manipulation"
    FRONTRUNNING = "Front-running/MEV"
    DOS = "Denial of Service"
    LOGIC = "Business Logic"
    UPGRADE = "Upgrade Safety"
    CROSS_CHAIN = "Cross-chain"


@dataclass
class Threat:
    id: str
    category: str
    title: str
    description: str
    severity: str
    contract: str
    function: str
    line: int = 0
    mitigation: str = ""


@dataclass
class ContractInfo:
    name: str
    file: str
    functions: List[Dict]
    state_variables: List[Dict]
    modifiers: List[str]
    inherits: List[str]
    is_abstract: bool = False


class ThreatAnalyzer:
    """Analyzes Solidity code for potential security threats."""

    # Vulnerability detection patterns
    PATTERNS = {
        "reentrancy": [
            (r"\.call\{value:", "External call with value transfer"),
            (r"\.call\(", "Low-level call"),
            (r"\.delegatecall\(", "Delegatecall"),
            (r"\.transfer\(|\.send\(", "ETH transfer"),
        ],
        "access_control": [
            (r"function\s+\w+\s*\([^)]*\)\s+external(?!\s+view|\s+pure)", "External state-changing function"),
            (r"onlyOwner|onlyAdmin|auth\b", "Access control modifier"),
            (r"msg\.sender\s*==", "Sender check"),
        ],
        "arithmetic": [
            (r"[\+\-\*\/]\s*=", "Arithmetic operation"),
            (r"unchecked\s*\{", "Unchecked block"),
            (r"type\(\w+\)\.max", "Max value usage"),
        ],
        "oracle": [
            (r"price|oracle|feed|chainlink", "Price/Oracle reference"),
            (r"latestRoundData|latestAnswer", "Chainlink call"),
        ],
        "frontrunning": [
            (r"deadline|expiry|timeout", "Timing parameter"),
            (r"slippage|minAmount|maxAmount", "Slippage protection"),
        ],
        "upgrade": [
            (r"initializer|initialize\b", "Initializer function"),
            (r"upgradeTo|upgradeToAndCall", "Upgrade function"),
            (r"_disableInitializers", "Initializer protection"),
        ],
    }

    def __init__(self, source_path: str):
        self.source_path = Path(source_path)
        self.contracts: List[ContractInfo] = []
        self.threats: List[Threat] = []

    def analyze(self) -> Dict:
        """Run full threat analysis on the codebase."""
        # Find all Solidity files
        sol_files = list(self.source_path.rglob("*.sol"))

        # Parse each file
        for sol_file in sol_files:
            try:
                self._analyze_file(sol_file)
            except Exception as e:
                print(f"Warning: Could not analyze {sol_file}: {e}")

        # Generate summary
        summary = {
            "contract_count": len(self.contracts),
            "threat_count": len(self.threats),
            "critical_count": sum(1 for t in self.threats if t.severity == Severity.CRITICAL.value),
            "high_count": sum(1 for t in self.threats if t.severity == Severity.HIGH.value),
            "medium_count": sum(1 for t in self.threats if t.severity == Severity.MEDIUM.value),
            "low_count": sum(1 for t in self.threats if t.severity == Severity.LOW.value),
            "by_category": self._count_by_category(),
            "contracts": [asdict(c) for c in self.contracts],
            "threats": [asdict(t) for t in self.threats],
        }

        return summary

    def _analyze_file(self, file_path: Path):
        """Analyze a single Solidity file."""
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            return

        # Skip test and mock files
        if any(x in str(file_path).lower() for x in ['/test/', '/mock/', '/script/']):
            return

        # Extract contracts from file
        contracts = self._extract_contracts(content, file_path)

        for contract in contracts:
            self.contracts.append(contract)

            # Analyze each function for threats
            for func in contract.functions:
                self._analyze_function(contract, func, content)

    def _extract_contracts(self, content: str, file_path: Path) -> List[ContractInfo]:
        """Extract contract information from source code."""
        contracts = []

        # Match contract declarations
        contract_pattern = r"(abstract\s+)?contract\s+(\w+)(?:\s+is\s+([^{]+))?\s*\{"
        matches = re.finditer(contract_pattern, content)

        for match in matches:
            is_abstract = match.group(1) is not None
            name = match.group(2)
            inherits_str = match.group(3) or ""
            inherits = [i.strip() for i in inherits_str.split(',') if i.strip()]

            # Find contract body
            start_pos = match.end()
            body = self._extract_body(content, start_pos - 1)

            # Extract functions
            functions = self._extract_functions(body)

            # Extract state variables
            state_vars = self._extract_state_variables(body)

            # Extract modifiers used
            modifiers = self._extract_modifiers(body)

            contracts.append(ContractInfo(
                name=name,
                file=str(file_path),
                functions=functions,
                state_variables=state_vars,
                modifiers=modifiers,
                inherits=inherits,
                is_abstract=is_abstract
            ))

        return contracts

    def _extract_body(self, content: str, start_pos: int) -> str:
        """Extract body content between matching braces."""
        depth = 0
        end_pos = start_pos

        for i, char in enumerate(content[start_pos:], start_pos):
            if char == '{':
                depth += 1
            elif char == '}':
                depth -= 1
                if depth == 0:
                    end_pos = i
                    break

        return content[start_pos:end_pos + 1]

    def _extract_functions(self, body: str) -> List[Dict]:
        """Extract function definitions from contract body."""
        functions = []

        func_pattern = r"function\s+(\w+)\s*\(([^)]*)\)\s*((?:external|public|internal|private)?)\s*((?:view|pure)?)\s*((?:payable)?)\s*((?:\w+\s*)*)"

        for match in re.finditer(func_pattern, body):
            name = match.group(1)
            params = match.group(2)
            visibility = match.group(3) or "internal"
            state_mutability = match.group(4) or "nonpayable"
            payable = "payable" in (match.group(5) or "")
            modifiers_str = match.group(6) or ""

            # Extract modifier names
            modifiers = re.findall(r'\b(\w+)\b', modifiers_str)
            modifiers = [m for m in modifiers if m not in ['returns', 'override', 'virtual']]

            functions.append({
                "name": name,
                "visibility": visibility,
                "state_mutability": state_mutability,
                "payable": payable,
                "modifiers": modifiers,
                "parameters": params.strip()
            })

        return functions

    def _extract_state_variables(self, body: str) -> List[Dict]:
        """Extract state variable declarations."""
        variables = []

        # Match variable declarations
        var_pattern = r"(mapping\s*\([^)]+\)|[\w\[\]]+)\s+(public|private|internal)?\s*(\w+)\s*;"

        for match in re.finditer(var_pattern, body):
            var_type = match.group(1)
            visibility = match.group(2) or "internal"
            name = match.group(3)

            variables.append({
                "name": name,
                "type": var_type,
                "visibility": visibility
            })

        return variables

    def _extract_modifiers(self, body: str) -> List[str]:
        """Extract modifier names from contract body."""
        modifiers = []

        mod_pattern = r"modifier\s+(\w+)"
        for match in re.finditer(mod_pattern, body):
            modifiers.append(match.group(1))

        return modifiers

    def _analyze_function(self, contract: ContractInfo, func: Dict, content: str):
        """Analyze a function for potential threats."""
        func_name = func["name"]

        # Skip view/pure functions for most checks
        is_view = func.get("state_mutability") in ["view", "pure"]

        # Check each pattern category
        for category, patterns in self.PATTERNS.items():
            # Skip some checks for view functions
            if is_view and category in ["reentrancy", "arithmetic"]:
                continue

            for pattern, description in patterns:
                if self._check_pattern(contract, func, pattern, category, description):
                    pass  # Threat already added in _check_pattern

        # Additional logic checks
        self._check_access_control(contract, func)
        self._check_external_calls(contract, func, content)

    def _check_pattern(self, contract: ContractInfo, func: Dict,
                      pattern: str, category: str, description: str) -> bool:
        """Check if a pattern exists and create threat if found."""
        # This is simplified - in a real implementation, we'd parse the function body
        # For now, we create threats based on function characteristics

        func_name = func["name"]
        has_auth = any(m in ["auth", "onlyOwner", "onlyAdmin"] for m in func.get("modifiers", []))

        # Example: External functions without auth
        if category == "access_control":
            if func["visibility"] == "external" and not has_auth:
                if func.get("state_mutability") not in ["view", "pure"]:
                    threat = Threat(
                        id=f"{contract.name}-{func_name}-AC-1",
                        category=ThreatCategory.ACCESS_CONTROL.value,
                        title="External function without access control",
                        description=f"Function {func_name} is external and state-changing without explicit access control",
                        severity=Severity.MEDIUM.value,
                        contract=contract.name,
                        function=func_name,
                        mitigation="Add appropriate access control modifier"
                    )
                    self.threats.append(threat)
                    return True

        # Example: Payable functions
        if func.get("payable"):
            threat = Threat(
                id=f"{contract.name}-{func_name}-PAY-1",
                category=ThreatCategory.LOGIC.value,
                title="Payable function",
                description=f"Function {func_name} accepts ETH - verify proper handling",
                severity=Severity.INFO.value,
                contract=contract.name,
                function=func_name,
                mitigation="Ensure ETH is properly accounted for"
            )
            self.threats.append(threat)
            return True

        return False

    def _check_access_control(self, contract: ContractInfo, func: Dict):
        """Check for access control issues."""
        privileged_patterns = ["admin", "owner", "manager", "guardian", "operator"]

        func_name = func["name"].lower()

        # Check if function name suggests privileged operation
        for pattern in privileged_patterns:
            if pattern in func_name:
                has_auth = bool(func.get("modifiers"))
                if not has_auth:
                    threat = Threat(
                        id=f"{contract.name}-{func['name']}-AC-PRIV",
                        category=ThreatCategory.ACCESS_CONTROL.value,
                        title="Potentially privileged function without modifier",
                        description=f"Function {func['name']} name suggests privileged operation",
                        severity=Severity.HIGH.value,
                        contract=contract.name,
                        function=func["name"],
                        mitigation="Verify access control is implemented"
                    )
                    self.threats.append(threat)
                break

    def _check_external_calls(self, contract: ContractInfo, func: Dict, content: str):
        """Check for external call patterns."""
        # This would require parsing function body - simplified for now
        pass

    def _count_by_category(self) -> Dict[str, int]:
        """Count threats by category."""
        counts = {}
        for threat in self.threats:
            category = threat.category
            counts[category] = counts.get(category, 0) + 1
        return counts

    def get_threats_for_contract(self, contract_name: str) -> List[Threat]:
        """Get all threats for a specific contract."""
        return [t for t in self.threats if t.contract == contract_name]

    def get_threats_by_severity(self, severity: str) -> List[Threat]:
        """Get all threats of a specific severity."""
        return [t for t in self.threats if t.severity == severity]

    def export_json(self, output_path: Path):
        """Export threat model to JSON file."""
        data = {
            "generated": str(Path.cwd()),
            "contracts": [asdict(c) for c in self.contracts],
            "threats": [asdict(t) for t in self.threats],
            "summary": {
                "total_contracts": len(self.contracts),
                "total_threats": len(self.threats),
                "by_severity": {
                    sev.value: sum(1 for t in self.threats if t.severity == sev.value)
                    for sev in Severity
                }
            }
        }

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)

    def load_existing_model(self, model_path: Path) -> Dict:
        """Load an existing threat model JSON file."""
        if not model_path.exists():
            return {}

        with open(model_path, 'r', encoding='utf-8') as f:
            return json.load(f)

    def compare_with_finding(self, finding_description: str,
                            target_contract: str = None) -> List[Threat]:
        """Find threats that match a finding description."""
        matches = []

        # Extract key terms from finding
        key_terms = set(re.findall(r'\b\w{4,}\b', finding_description.lower()))

        for threat in self.threats:
            # Filter by contract if specified
            if target_contract and threat.contract.lower() != target_contract.lower():
                continue

            # Check for term overlap
            threat_terms = set(re.findall(r'\b\w{4,}\b',
                                         f"{threat.title} {threat.description}".lower()))

            overlap = key_terms & threat_terms
            if len(overlap) >= 2:
                matches.append(threat)

        return matches
