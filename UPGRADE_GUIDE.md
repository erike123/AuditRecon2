# AuditRecon v1.1.0 - Upgrade Guide
## NEW: Post-Freeze Duplicate Detection

**What's New:** Automatically detect if your finding was already fixed after the frozen snapshot!

---

## New Feature: `check-duplicate` Command

### Usage

```bash
python audit_recon.py check-duplicate centrifuge-v3 \
  --finding "Unbounded fulfillment amounts in fulfillDepositRequest" \
  --contract AsyncRequestManager \
  --function fulfillDepositRequest
```

### What It Does

1. **Finds exact matches** - Checks if contract/function was fixed after freeze
2. **Pattern matching** - Finds similar bugs that were fixed
3. **Suggests alternatives** - Recommends unfixed contracts to check
4. **Eligibility analysis** - Tells you if you're eligible for rewards

---

## Example Output

```
======================================================================
POST-FREEZE DUPLICATE ANALYSIS
======================================================================

Finding: Unbounded fulfillment amounts in fulfillDepositRequ...
Contract: AsyncRequestManager
Function: fulfillDepositRequest

Status: 🟢 POTENTIALLY UNIQUE
Confidence: 30%
Eligibility: LIKELY ELIGIBLE - No matching fixes found

✅ NO EXACT MATCHES - Contract/function not fixed after freeze

⚠️  SIMILAR PATTERNS FOUND:

  Commit: 27ebe5c8
  Date: 2025-10-17
  Message: fix: ShareClassManager and SimplePriceManager - transfer shares underflow
  Matched Terms: underflow, validation, bounds

🎯 RECOMMENDED: Check These Contracts Instead:

  • ShareClassManager: Similar underflow issue may exist
  • BalanceSheet: Similar validation issue may exist

----------------------------------------------------------------------
RECOMMENDATION:
GOOD - Found 3 similar unfixed bugs. Investigate those!
----------------------------------------------------------------------
```

---

## Updated Validation Workflow

### Before (v1.0)
```bash
python audit_recon.py validate centrifuge-v3 --finding "..."
```

### After (v1.1)
```bash
# Step 1: Check for duplicates FIRST
python audit_recon.py check-duplicate centrifuge-v3 --finding "..." --contract AsyncRequestManager

# Step 2: If unique, do full validation
python audit_recon.py validate centrifuge-v3 --finding "..." --contract AsyncRequestManager
```

**The validate command now automatically runs duplicate check if frozen_commit is configured!**

---

## Installation

No additional dependencies! Just use the updated `audit_recon.py` and new `post_freeze_analyzer.py` module.

---

## For Centrifuge V3 Users

Your config already has `frozen_commit` set, so duplicate detection works automatically:

```bash
python audit_recon.py check-duplicate centrifuge-v3 \
  --finding "Your finding here" \
  --contract ContractName
```

---

## What Gets Checked

| Check | Description |
|-------|-------------|
| **Exact Fixes** | Contract + function fixed after freeze |
| **Pattern Matches** | Similar vulnerability keywords in fixes |
| **Related Commits** | Security commits touching same area |
| **Unfixed Alternatives** | Similar contracts NOT yet fixed |

---

## Confidence Levels

| Confidence | Meaning | Action |
|------------|---------|--------|
| 90-100% | Exact match found | DON'T SUBMIT - Duplicate |
| 70-89% | Strong pattern match | VERIFY - May be duplicate |
| 30-69% | Weak pattern match | INVESTIGATE - Probably unique |
| 0-29% | No matches | SUBMIT - Likely unique |

---

## Eligibility Answers

The tool now answers: "Am I eligible if bug was fixed after freeze?"

```bash
python audit_recon.py check-duplicate centrifuge-v3 --finding "..."
```

Output includes:
```
Eligibility: NOT ELIGIBLE - Duplicate (bug fixed after freeze)
or
Eligibility: LIKELY ELIGIBLE - No matching fixes found
```

---

Enjoy the upgrade! 🎉
