#!/usr/bin/env python3
"""
AuditRecon - Unified Bug Bounty Research & Validation Tool
===========================================================

A comprehensive CLI tool for:
1. Threat model generation and analysis
2. Bug bounty finding validation
3. Scope compliance checking
4. Git history analysis
5. Audit report cross-referencing
6. Post-freeze duplicate detection (NEW in v1.1.0)

Usage:
    python audit_recon.py --help
    python audit_recon.py init <program_name>
    python audit_recon.py analyze <program_name>
    python audit_recon.py check-duplicate <program_name> --finding "..." --contract ContractName
    python audit_recon.py validate <program_name> --finding "description"
    python audit_recon.py report <program_name>
"""

import os
import sys
import json
import argparse
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any

# Add modules to path
SCRIPT_DIR = Path(__file__).parent
sys.path.insert(0, str(SCRIPT_DIR / "modules"))

from modules.config_manager import ConfigManager
from modules.git_analyzer import GitAnalyzer
from modules.scope_checker import ScopeChecker
from modules.threat_analyzer import ThreatAnalyzer
from modules.finding_validator import FindingValidator
from modules.report_generator import ReportGenerator
from modules.post_freeze_analyzer import PostFreezeAnalyzer

VERSION = "1.1.0"
BANNER = f"""
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║     █████╗ ██╗   ██╗██████╗ ██╗████████╗██████╗ ███████╗      ║
║    ██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝██╔══██╗██╔════╝      ║
║    ███████║██║   ██║██║  ██║██║   ██║   ██████╔╝█████╗        ║
║    ██╔══██║██║   ██║██║  ██║██║   ██║   ██╔══██╗██╔══╝        ║
║    ██║  ██║╚██████╔╝██████╔╝██║   ██║   ██║  ██║███████╗      ║
║    ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝      ║
║                                                               ║
║    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗                ║
║    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║                ║
║    ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║                ║
║    ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║                ║
║    ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║                ║
║    ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝                ║
║                                                               ║
║         Bug Bounty Research & Validation Tool v{VERSION}         ║
║             NEW: Post-Freeze Duplicate Detection              ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"""


class AuditRecon:
    """Main AuditRecon application class."""

    def __init__(self, config_dir: Path = None):
        self.config_dir = config_dir or SCRIPT_DIR / "configs"
        self.reports_dir = SCRIPT_DIR / "reports"
        self.config_manager = ConfigManager(self.config_dir)

    def init_program(self, program_name: str, interactive: bool = True) -> Dict:
        """Initialize a new bug bounty program configuration."""
        print(f"\n[*] Initializing program: {program_name}")

        if interactive:
            config = self._interactive_init(program_name)
        else:
            config = self._default_config(program_name)

        self.config_manager.save_config(program_name, config)
        print(f"[+] Configuration saved to: {self.config_dir}/{program_name}.json")
        return config

    def _interactive_init(self, program_name: str) -> Dict:
        """Interactive configuration setup."""
        print("\n=== Program Configuration ===\n")

        # Basic info
        source_path = input("Source code path: ").strip()
        git_remote = input("Git remote URL (optional): ").strip() or None
        bounty_url = input("Bug bounty URL (e.g., Cantina/Immunefi): ").strip() or None
        audits_path = input("Path to audit reports (optional): ").strip() or None

        # Scope configuration
        print("\n=== Scope Configuration ===")
        print("Enter trusted roles (comma-separated, e.g., 'admin,manager,guardian'):")
        trusted_roles = [r.strip() for r in input("> ").split(",") if r.strip()]

        print("\nEnter out-of-scope keywords (comma-separated):")
        out_of_scope = [k.strip() for k in input("> ").split(",") if k.strip()]

        # Frozen commit (for audit competitions)
        frozen_commit = input("\nFrozen commit hash (for contests, optional): ").strip() or None

        return {
            "name": program_name,
            "created": datetime.now().isoformat(),
            "source_path": source_path,
            "git_remote": git_remote,
            "bounty_url": bounty_url,
            "audits_path": audits_path,
            "frozen_commit": frozen_commit,
            "scope": {
                "trusted_roles": trusted_roles,
                "out_of_scope_keywords": out_of_scope,
                "in_scope_contracts": [],
                "out_of_scope_contracts": []
            },
            "threat_model": None,
            "last_analyzed": None
        }

    def _default_config(self, program_name: str) -> Dict:
        """Create default configuration."""
        return {
            "name": program_name,
            "created": datetime.now().isoformat(),
            "source_path": "",
            "git_remote": None,
            "bounty_url": None,
            "audits_path": None,
            "frozen_commit": None,
            "scope": {
                "trusted_roles": [],
                "out_of_scope_keywords": [],
                "in_scope_contracts": [],
                "out_of_scope_contracts": []
            },
            "threat_model": None,
            "last_analyzed": None
        }

    def analyze(self, program_name: str, full: bool = True) -> Dict:
        """Run full analysis on a program."""
        print(f"\n[*] Analyzing program: {program_name}")

        config = self.config_manager.load_config(program_name)
        if not config:
            print(f"[-] Config not found. Run 'init {program_name}' first.")
            return None

        results = {
            "program": program_name,
            "timestamp": datetime.now().isoformat(),
            "git_analysis": None,
            "threat_model": None,
            "scope_analysis": None
        }

        # Git analysis
        if config.get("source_path"):
            print("\n[1/3] Running Git analysis...")
            git_analyzer = GitAnalyzer(config["source_path"])
            results["git_analysis"] = git_analyzer.analyze(
                since_commit=config.get("frozen_commit")
            )

        # Threat model generation
        if full and config.get("source_path"):
            print("\n[2/3] Generating threat model...")
            threat_analyzer = ThreatAnalyzer(config["source_path"])
            results["threat_model"] = threat_analyzer.analyze()

            # Save threat model
            config["threat_model"] = results["threat_model"]

        # Scope analysis
        print("\n[3/3] Analyzing scope compliance...")
        scope_checker = ScopeChecker(config["scope"])
        results["scope_analysis"] = scope_checker.get_summary()

        # Update config
        config["last_analyzed"] = datetime.now().isoformat()
        self.config_manager.save_config(program_name, config)

        # Print summary
        self._print_analysis_summary(results)

        return results

    def check_duplicate(self, program_name: str, finding: str,
                       contract: str = None, function: str = None) -> Dict:
        """Check if finding is a post-freeze duplicate."""
        print(f"\n[*] Checking for post-freeze duplicates: {program_name}")

        config = self.config_manager.load_config(program_name)
        if not config:
            print(f"[-] Config not found. Run 'init {program_name}' first.")
            return None

        if not config.get("frozen_commit"):
            print("[-] No frozen_commit configured. This check requires a frozen snapshot.")
            print("[!] Add 'frozen_commit' to your config or use 'validate' instead.")
            return None

        # Initialize post-freeze analyzer
        pf_analyzer = PostFreezeAnalyzer(
            config["source_path"],
            config["frozen_commit"]
        )

        # Prepare finding data
        finding_dict = {
            "description": finding,
            "contract": contract,
            "function": function,
            "key_terms": finding.lower().split()
        }

        # Run duplicate analysis
        result = pf_analyzer.analyze_finding_against_fixes(finding_dict)

        # Print detailed summary
        self._print_duplicate_check_summary(result, finding, contract, function)

        return result

    def validate_finding(self, program_name: str, finding: str,
                        contract: str = None, function: str = None,
                        skip_duplicate_check: bool = False) -> Dict:
        """Validate a specific finding against the program."""
        print(f"\n[*] Validating finding for: {program_name}")

        config = self.config_manager.load_config(program_name)
        if not config:
            print(f"[-] Config not found. Run 'init {program_name}' first.")
            return None

        # Auto-run duplicate check if frozen_commit exists
        duplicate_result = None
        if config.get("frozen_commit") and not skip_duplicate_check:
            print("\n[*] Running automatic post-freeze duplicate check...")
            duplicate_result = self.check_duplicate(program_name, finding, contract, function)

        # Run standard validation
        validator = FindingValidator(config)

        result = validator.validate(
            finding_description=finding,
            target_contract=contract,
            target_function=function
        )

        # Add duplicate check result
        if duplicate_result:
            result["duplicate_check"] = duplicate_result

        # Generate and save report
        report_gen = ReportGenerator(self.reports_dir)
        report_path = report_gen.generate_validation_report(
            program_name, finding, result
        )

        print(f"\n[+] Validation report saved to: {report_path}")

        # Print summary
        self._print_validation_summary(result)

        return result

    def generate_report(self, program_name: str, report_type: str = "full") -> str:
        """Generate a comprehensive report."""
        print(f"\n[*] Generating {report_type} report for: {program_name}")

        config = self.config_manager.load_config(program_name)
        if not config:
            print(f"[-] Config not found. Run 'init {program_name}' first.")
            return None

        report_gen = ReportGenerator(self.reports_dir)

        if report_type == "full":
            report_path = report_gen.generate_full_report(program_name, config)
        elif report_type == "threats":
            report_path = report_gen.generate_threat_report(program_name, config)
        elif report_type == "scope":
            report_path = report_gen.generate_scope_report(program_name, config)
        else:
            print(f"[-] Unknown report type: {report_type}")
            return None

        print(f"[+] Report saved to: {report_path}")
        return report_path

    def list_programs(self) -> List[str]:
        """List all configured programs."""
        programs = self.config_manager.list_configs()

        print("\n=== Configured Programs ===\n")
        if not programs:
            print("No programs configured. Run 'init <program_name>' to add one.")
        else:
            for prog in programs:
                config = self.config_manager.load_config(prog)
                status = "analyzed" if config.get("last_analyzed") else "not analyzed"
                print(f"  - {prog} ({status})")

        return programs

    def _print_analysis_summary(self, results: Dict):
        """Print analysis summary to console."""
        print("\n" + "="*60)
        print("ANALYSIS SUMMARY")
        print("="*60)

        if results.get("git_analysis"):
            git = results["git_analysis"]
            print(f"\nGit Analysis:")
            print(f"  - Current commit: {git.get('current_commit', 'N/A')[:8]}")
            print(f"  - Commits analyzed: {git.get('commit_count', 0)}")
            print(f"  - Files changed: {git.get('files_changed', 0)}")

        if results.get("threat_model"):
            tm = results["threat_model"]
            print(f"\nThreat Model:")
            print(f"  - Contracts analyzed: {tm.get('contract_count', 0)}")
            print(f"  - Threats identified: {tm.get('threat_count', 0)}")
            print(f"  - Critical: {tm.get('critical_count', 0)}")
            print(f"  - High: {tm.get('high_count', 0)}")

        if results.get("scope_analysis"):
            scope = results["scope_analysis"]
            print(f"\nScope Analysis:")
            print(f"  - In-scope contracts: {scope.get('in_scope_count', 0)}")
            print(f"  - Out-of-scope items: {scope.get('out_of_scope_count', 0)}")

    def _print_duplicate_check_summary(self, result: Dict, finding: str,
                                       contract: str = None, function: str = None):
        """Print duplicate check summary to console."""
        print("\n" + "="*70)
        print("POST-FREEZE DUPLICATE ANALYSIS")
        print("="*70)

        # Truncate finding for display
        finding_display = finding[:60] + "..." if len(finding) > 60 else finding
        print(f"\nFinding: {finding_display}")
        if contract:
            print(f"Contract: {contract}")
        if function:
            print(f"Function: {function}")

        print(f"\nStatus: {result.get('status', 'UNKNOWN')}")
        print(f"Confidence: {result.get('confidence_percent', 0)}%")
        print(f"Eligibility: {result.get('eligibility', 'UNKNOWN')}")

        # Exact matches
        if result.get("exact_matches"):
            print(f"\n🚨 EXACT MATCHES FOUND ({len(result['exact_matches'])}):")
            for match in result["exact_matches"][:3]:  # Show top 3
                print(f"\n  Commit: {match['hash'][:8]}")
                print(f"  Date: {match['date']}")
                print(f"  Message: {match['message'][:70]}")
        else:
            print("\n✅ NO EXACT MATCHES - Contract/function not fixed after freeze")

        # Pattern matches
        if result.get("pattern_matches"):
            print(f"\n⚠️  SIMILAR PATTERNS FOUND ({len(result['pattern_matches'])}):")
            for match in result["pattern_matches"][:3]:  # Show top 3
                print(f"\n  Commit: {match['hash'][:8]}")
                print(f"  Date: {match['date']}")
                print(f"  Message: {match['message'][:70]}")
                if match.get("matched_terms"):
                    print(f"  Matched Terms: {', '.join(match['matched_terms'][:5])}")

        # Recommendations
        if result.get("similar_unfixed_contracts"):
            print(f"\n🎯 RECOMMENDED: Check These Contracts Instead:")
            for item in result["similar_unfixed_contracts"][:5]:
                print(f"\n  • {item['contract']}: {item['reason']}")

        print("\n" + "-"*70)
        print("RECOMMENDATION:")
        print(result.get("recommendation", "N/A"))
        print("-"*70)

    def _print_validation_summary(self, result: Dict):
        """Print validation summary to console."""
        print("\n" + "="*60)
        print("VALIDATION SUMMARY")
        print("="*60)

        likelihood = result.get("likelihood_percent", 0)
        status = "LIKELY VALID" if likelihood >= 50 else "UNLIKELY VALID"

        print(f"\nOverall Likelihood: {likelihood}% ({status})")
        print(f"\nChecks Performed:")

        checks = result.get("checks", {})
        for check_name, check_result in checks.items():
            icon = "[PASS]" if check_result.get("passed") else "[FAIL]"
            print(f"  {icon} {check_name}: {check_result.get('message', '')}")

        print(f"\nRecommendation: {result.get('recommendation', 'N/A')}")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="AuditRecon - Bug Bounty Research & Validation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python audit_recon.py init centrifuge-v3
  python audit_recon.py analyze centrifuge-v3
  python audit_recon.py check-duplicate centrifuge-v3 --finding "Unbounded fulfillment" --contract AsyncRequestManager
  python audit_recon.py validate centrifuge-v3 --finding "Unbounded fulfillment in AsyncRequestManager"
  python audit_recon.py report centrifuge-v3 --type full
  python audit_recon.py list
        """
    )

    parser.add_argument("--version", action="version", version=f"AuditRecon v{VERSION}")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress banner")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Init command
    init_parser = subparsers.add_parser("init", help="Initialize a new program")
    init_parser.add_argument("program", help="Program name")
    init_parser.add_argument("--non-interactive", "-n", action="store_true",
                            help="Use default config without prompts")

    # Analyze command
    analyze_parser = subparsers.add_parser("analyze", help="Analyze a program")
    analyze_parser.add_argument("program", help="Program name")
    analyze_parser.add_argument("--quick", "-q", action="store_true",
                               help="Quick analysis (skip threat model)")

    # Check-duplicate command (NEW in v1.1.0)
    duplicate_parser = subparsers.add_parser("check-duplicate",
                                            help="Check for post-freeze duplicates")
    duplicate_parser.add_argument("program", help="Program name")
    duplicate_parser.add_argument("--finding", "-f", required=True,
                                 help="Finding description")
    duplicate_parser.add_argument("--contract", "-c", help="Target contract")
    duplicate_parser.add_argument("--function", "-fn", help="Target function")

    # Validate command
    validate_parser = subparsers.add_parser("validate", help="Validate a finding")
    validate_parser.add_argument("program", help="Program name")
    validate_parser.add_argument("--finding", "-f", required=True,
                                help="Finding description")
    validate_parser.add_argument("--contract", "-c", help="Target contract")
    validate_parser.add_argument("--function", "-fn", help="Target function")
    validate_parser.add_argument("--skip-duplicate", action="store_true",
                                help="Skip automatic duplicate check")

    # Report command
    report_parser = subparsers.add_parser("report", help="Generate report")
    report_parser.add_argument("program", help="Program name")
    report_parser.add_argument("--type", "-t", default="full",
                              choices=["full", "threats", "scope"],
                              help="Report type")

    # List command
    subparsers.add_parser("list", help="List configured programs")

    # Interactive mode
    subparsers.add_parser("interactive", help="Run in interactive mode")

    args = parser.parse_args()

    if not args.quiet:
        print(BANNER)

    recon = AuditRecon()

    if args.command == "init":
        recon.init_program(args.program, interactive=not args.non_interactive)

    elif args.command == "analyze":
        recon.analyze(args.program, full=not args.quick)

    elif args.command == "check-duplicate":
        recon.check_duplicate(
            args.program,
            args.finding,
            contract=args.contract,
            function=args.function
        )

    elif args.command == "validate":
        recon.validate_finding(
            args.program,
            args.finding,
            contract=args.contract,
            function=args.function,
            skip_duplicate_check=args.skip_duplicate
        )

    elif args.command == "report":
        recon.generate_report(args.program, args.type)

    elif args.command == "list":
        recon.list_programs()

    elif args.command == "interactive":
        run_interactive(recon)

    else:
        parser.print_help()


def run_interactive(recon: AuditRecon):
    """Run interactive menu mode."""
    while True:
        print("\n=== AuditRecon Menu ===")
        print("1. Initialize new program")
        print("2. Analyze program")
        print("3. Check for post-freeze duplicates (NEW)")
        print("4. Validate finding")
        print("5. Generate report")
        print("6. List programs")
        print("7. Exit")

        choice = input("\nSelect option [1-7]: ").strip()

        if choice == "1":
            name = input("Program name: ").strip()
            if name:
                recon.init_program(name)

        elif choice == "2":
            name = input("Program name: ").strip()
            if name:
                recon.analyze(name)

        elif choice == "3":
            name = input("Program name: ").strip()
            finding = input("Finding description: ").strip()
            contract = input("Target contract (optional): ").strip() or None
            function = input("Target function (optional): ").strip() or None
            if name and finding:
                recon.check_duplicate(name, finding, contract, function)

        elif choice == "4":
            name = input("Program name: ").strip()
            finding = input("Finding description: ").strip()
            contract = input("Target contract (optional): ").strip() or None
            function = input("Target function (optional): ").strip() or None
            if name and finding:
                recon.validate_finding(name, finding, contract, function)

        elif choice == "5":
            name = input("Program name: ").strip()
            rtype = input("Report type [full/threats/scope]: ").strip() or "full"
            if name:
                recon.generate_report(name, rtype)

        elif choice == "6":
            recon.list_programs()

        elif choice == "7":
            print("\nGoodbye!")
            break

        else:
            print("Invalid option. Try again.")


if __name__ == "__main__":
    main()
