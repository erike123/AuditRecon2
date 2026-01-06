# AuditRecon v1.1.0 - Quick Start Guide

## What's New in v1.1.0

**Post-Freeze Duplicate Detection** - Automatically check if your finding was already fixed after the frozen snapshot!

---

## Installation

No new dependencies needed! Just use the updated files:
- `audit_recon.py` (v1.1.0)
- `modules/post_freeze_analyzer.py` (NEW)

---

## Quick Usage

### 1. Check if Your Finding is a Duplicate

```bash
python audit_recon.py check-duplicate centrifuge-v3 \
  --finding "Unbounded fulfillment amounts in fulfillDepositRequest" \
  --contract AsyncRequestManager \
  --function fulfillDepositRequest
```

**What it does:**
- ✅ Checks if contract/function was fixed after freeze
- ⚠️ Finds similar patterns in post-freeze fixes
- 🎯 Suggests alternative contracts to investigate
- 📊 Calculates eligibility for rewards

---

### 2. Full Validation (Now with Auto-Duplicate Check)

```bash
python audit_recon.py validate centrifuge-v3 \
  --finding "Unbounded fulfillment amounts" \
  --contract AsyncRequestManager
```

**New behavior:**
- Automatically runs duplicate check FIRST (if frozen_commit is configured)
- Then runs full validation
- Combines both results in one report

To skip auto-duplicate check:
```bash
python audit_recon.py validate centrifuge-v3 \
  --finding "..." \
  --skip-duplicate
```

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

⚠️  SIMILAR PATTERNS FOUND (3):

  Commit: 27ebe5c8
  Date: 2025-10-17
  Message: fix: ShareClassManager and SimplePriceManager - transfer shares underflow
  Matched Terms: underflow, validation, bounds, check

🎯 RECOMMENDED: Check These Contracts Instead:

  • ShareClassManager: Similar underflow issue may exist
  • BalanceSheet: Similar validation issue may exist
  • NAVManager: Similar bounds checking issue may exist

----------------------------------------------------------------------
RECOMMENDATION:
GOOD - Found 3 similar unfixed bugs. Investigate those!
----------------------------------------------------------------------
```

---

## Understanding Results

### Status Indicators

| Status | Meaning | Action |
|--------|---------|--------|
| 🟢 POTENTIALLY UNIQUE | No exact match found | Submit with confidence |
| 🟡 POSSIBLY DUPLICATE | Pattern matches found | Review matches carefully |
| 🔴 LIKELY DUPLICATE | Exact fix found | DON'T submit - already fixed |

### Confidence Levels

| Confidence | Meaning | What to Do |
|------------|---------|------------|
| 0-29% | No matches | ✅ SUBMIT |
| 30-69% | Weak pattern match | ⚠️ INVESTIGATE |
| 70-89% | Strong pattern match | ⚠️ VERIFY carefully |
| 90-100% | Exact match | ❌ DON'T SUBMIT |

### Eligibility Status

```
LIKELY ELIGIBLE - No matching fixes found
```
Your finding likely exists in frozen snapshot and hasn't been fixed yet.

```
NOT ELIGIBLE - Duplicate (bug fixed after freeze)
```
Someone already reported this during the competition.

```
REQUIRES VERIFICATION - Similar patterns exist
```
Check if your finding is different enough from what was fixed.

---

## Workflow Recommendation

### Before v1.1.0
```bash
# Step 1: Validate
python audit_recon.py validate centrifuge-v3 --finding "..."

# Step 2: Submit
# Hope it's not a duplicate!
```

### After v1.1.0
```bash
# Step 1: Check for duplicates FIRST
python audit_recon.py check-duplicate centrifuge-v3 \
  --finding "..." \
  --contract ContractName

# Step 2: If unique, do full validation
python audit_recon.py validate centrifuge-v3 \
  --finding "..." \
  --contract ContractName

# Step 3: Use recommendations to find MORE bugs
# Check the suggested alternative contracts!
```

---

## For Centrifuge V3 Specifically

Your config already has `frozen_commit` configured:
```json
{
  "frozen_commit": "abaf52ed12e4cafdb1a42475b71b4b8e3b6566f6"
}
```

So duplicate detection works automatically!

### Known Post-Freeze Fixes (Use as hints!)

1. **ShareClassManager** - Share transfer underflow fixed (Oct 17)
2. **PoolEscrow** - Reserve underflow fixed (Oct 15)
3. **SyncManager** - maxDeposit bounds fixed (Oct 14)
4. **NAVManager** - Negative return value fixed (Oct 14)
5. **Accounting** - Negative account handling fixed (Oct 14)

**Strategy:** Look for SIMILAR patterns in OTHER contracts!

---

## Interactive Mode

```bash
python audit_recon.py interactive
```

New menu option:
```
3. Check for post-freeze duplicates (NEW)
```

---

## CLI Reference

### New Command: check-duplicate

```bash
python audit_recon.py check-duplicate <program> \
  --finding "description" \
  [--contract ContractName] \
  [--function functionName]
```

### Enhanced Command: validate

```bash
python audit_recon.py validate <program> \
  --finding "description" \
  [--contract ContractName] \
  [--function functionName] \
  [--skip-duplicate]
```

**New flag:** `--skip-duplicate` - Skip automatic duplicate check

---

## Configuration Required

For duplicate detection to work, your config needs:
```json
{
  "frozen_commit": "abaf52ed...",
  "source_path": "C:\\path\\to\\repo"
}
```

If missing, the tool will warn you:
```
[-] No frozen_commit configured. This check requires a frozen snapshot.
[!] Add 'frozen_commit' to your config or use 'validate' instead.
```

---

## What Gets Analyzed

| Check Type | Description |
|------------|-------------|
| **Exact Fixes** | Contract + function fixed after freeze |
| **Pattern Matches** | Similar vulnerability keywords in fixes |
| **Related Commits** | Security commits in same area |
| **Unfixed Alternatives** | Similar contracts NOT yet fixed |

---

## Platform-Specific Eligibility

The tool checks eligibility based on platform:

### Cantina Competition
- ❌ NOT ELIGIBLE if fixed after freeze
- Likely someone else reported it

### Cantina Ongoing
- ⚠️ MAYBE - Check if bug is in deployed code

### Immunefi
- ✅ ELIGIBLE if in current deployed code
- Historical fixes don't matter

### Code4rena
- ❌ NOT ELIGIBLE if fixed after contest end

---

## Tips for Finding More Bugs

1. **Use pattern matches as hints**
   - If "underflow" was fixed, search for similar issues elsewhere

2. **Check recommended contracts**
   - Tool suggests where SIMILAR bugs might exist

3. **Compare frozen vs current**
   ```bash
   git diff abaf52ed..HEAD -- src/contracts/
   ```

4. **Focus on unchanged files**
   - If a contract had NO security fixes, it might have issues

---

## Troubleshooting

### "No frozen_commit configured"
Add to your config:
```json
{
  "frozen_commit": "abaf52ed..."
}
```

### "Unable to access git repository"
Check `source_path` points to valid git repo

### "No commits found after freeze"
Either:
- frozen_commit is wrong
- No commits exist after freeze
- Git repository not up to date

---

## Version History

- **v1.0.0** - Initial release with validation
- **v1.1.0** - Added post-freeze duplicate detection

---

**Upgrade from v1.0.0:** Just replace files - no config changes needed!

Enjoy finding unique bugs! 🎯
