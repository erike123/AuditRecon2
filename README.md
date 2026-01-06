# AuditRecon

**Bug Bounty Research & Validation Tool**

A comprehensive CLI tool for security researchers to analyze codebases, generate threat models, and validate bug bounty findings before submission.

---

## Features

- **Program Configuration**: Store and manage multiple bug bounty program configs
- **Threat Model Generation**: Automatically analyze Solidity code for vulnerabilities
- **Finding Validation**: Validate findings against scope, audits, and git history
- **Git Analysis**: Track security-relevant commits and recent changes
- **Scope Checking**: Verify findings against program rules and trusted roles
- **Report Generation**: Create detailed markdown reports

---

## Installation

```bash
# Clone or copy to your machine
cd AuditRecon

# No external dependencies required (uses Python 3.8+ standard library)
python audit_recon.py --help
```

---

## Quick Start

### 1. Initialize a Program

```bash
# Interactive setup
python audit_recon.py init centrifuge-v3

# Or use pre-configured (if config exists)
python audit_recon.py list
```

### 2. Analyze the Codebase

```bash
# Full analysis (includes threat model generation)
python audit_recon.py analyze centrifuge-v3

# Quick analysis (skip threat model)
python audit_recon.py analyze centrifuge-v3 --quick
```

### 3. Validate a Finding

```bash
python audit_recon.py validate centrifuge-v3 \
  --finding "Unbounded fulfillment amounts in fulfillDepositRequest enable share inflation" \
  --contract AsyncRequestManager \
  --function fulfillDepositRequest
```

### 4. Generate Reports

```bash
# Full report
python audit_recon.py report centrifuge-v3 --type full

# Threat model report
python audit_recon.py report centrifuge-v3 --type threats

# Scope compliance report
python audit_recon.py report centrifuge-v3 --type scope
```

---

## Directory Structure

```
AuditRecon/
├── audit_recon.py        # Main CLI entry point
├── modules/
│   ├── __init__.py
│   ├── config_manager.py # Program configuration
│   ├── git_analyzer.py   # Git history analysis
│   ├── scope_checker.py  # Scope compliance
│   ├── threat_analyzer.py# Threat model generation
│   ├── finding_validator.py # Finding validation
│   └── report_generator.py  # Report generation
├── configs/              # Program configurations
│   └── centrifuge-v3.json
├── reports/              # Generated reports
└── templates/            # Report templates
```

---

## Program Configuration

Each program has a JSON configuration file with:

```json
{
  "name": "program-name",
  "source_path": "/path/to/source",
  "git_remote": "https://github.com/org/repo.git",
  "bounty_url": "https://cantina.xyz/...",
  "audits_path": "/path/to/audits",
  "frozen_commit": "abc123...",
  "scope": {
    "trusted_roles": ["admin", "manager"],
    "out_of_scope_keywords": ["theoretical"],
    "known_issues": ["..."]
  }
}
```

---

## Validation Checks

When validating a finding, AuditRecon performs:

| Check | Description | Penalty |
|-------|-------------|---------|
| Code Exists | Verify vulnerable code is in codebase | -30% |
| Scope Compliance | Check against scope rules | -40% |
| Not Previously Audited | Search audit reports | -50% |
| No Recent Fix | Check git for related fixes | -35% |
| Git Sync Status | Verify code is up to date | -10% |
| Trusted Role Dependency | Check for trusted role abuse | -40% |

**Likelihood Score**: Starts at 100%, penalties are subtracted.

---

## Example: Centrifuge V3

The included `centrifuge-v3.json` config is ready to use:

```bash
# Validate a finding
python audit_recon.py validate centrifuge-v3 \
  --finding "Cross-chain token loss in Gateway adapter" \
  --contract Gateway

# Output: Likelihood score and recommendation
```

---

## Interactive Mode

For a menu-driven experience:

```bash
python audit_recon.py interactive
```

---

## Extending AuditRecon

### Add Custom Threat Patterns

Edit `modules/threat_analyzer.py`:

```python
PATTERNS = {
    "custom_category": [
        (r"pattern_regex", "Description"),
    ],
    # ...
}
```

### Add Scope Rules

Edit your program config's `scope` section:

```json
{
  "scope": {
    "trusted_roles": ["new_role"],
    "known_issues": [
      {"name": "Issue Name", "description": "..."}
    ]
  }
}
```

---

## Best Practices

1. **Always sync code first**: Run `git pull` before analyzing
2. **Check frozen commits**: For contests, use the frozen commit
3. **Validate before submitting**: Run validation on every finding
4. **Focus on high-likelihood**: Prioritize findings with 50%+ likelihood
5. **Avoid trusted role issues**: These are usually out of scope

---

## Workflow for Bug Bounty Hunting

```
1. Initialize program config
   └── audit_recon.py init <program>

2. Analyze codebase
   └── audit_recon.py analyze <program>

3. Review threat model
   └── audit_recon.py report <program> --type threats

4. For each potential finding:
   └── audit_recon.py validate <program> --finding "..."

5. If likelihood >= 50%:
   └── Write PoC and submit

6. If likelihood < 50%:
   └── Pivot to different angle or target
```

---

## License

MIT License - Free for personal and commercial use.

---

## Contributing

Contributions welcome! Areas for improvement:
- PDF audit report parsing
- More Solidity analysis patterns
- Integration with other threat modeling tools
- Web UI for interactive analysis

---

*Built for security researchers by security researchers.*
