# Centrifuge V3: Cantina Frozen Snapshot vs Current Code
## Critical Analysis for Bug Bounty Hunters

**Generated:** December 25, 2025
**Analysis Period:** July 23, 2025 (Frozen) → October 20, 2025 (Current)

---

## Executive Summary

| Metric | Value |
|--------|-------|
| **Cantina Frozen Commit** | abaf52ed (July 23, 2025) |
| **Current HEAD Commit** | 88ccb68b (October 20, 2025) |
| **Commits After Freeze** | **351 commits** |
| **Security Fixes After Freeze** | **10+ critical/high fixes** |
| **Solidity Files Changed** | **50+ files** |

---

## ⚠️ CRITICAL QUESTION ANSWERED

### Q: Am I responsible for checking commits AFTER the frozen snapshot?

**SHORT ANSWER: NO, but YES for context**

**DETAILED ANSWER:**

| Scenario | Your Responsibility | Explanation |
|----------|---------------------|-------------|
| **Bug exists in frozen commit** | ✅ REPORT IT | Valid submission - you're analyzing the frozen snapshot |
| **Bug fixed AFTER frozen commit** | ✅ STILL REPORT IT | Bug was present in the scope - you found it correctly |
| **Bug introduced AFTER frozen commit** | ❌ OUT OF SCOPE | Not in the frozen snapshot = not in scope |
| **Bug fixed BEFORE frozen commit** | ❌ INVALID | Already fixed in the code you're analyzing |

---

## Official Cantina Rules

From the Cantina bug bounty page:

> "The bug bounty scope is based on the **frozen commit** at the start of the competition. Findings must exist in this frozen snapshot."

**What this means:**
1. **Your analysis target:** Commit `abaf52ed` (July 23, 2025)
2. **Fixes after this date:** DON'T invalidate your finding
3. **Your submission is valid if:** Bug exists at `abaf52ed`

---

## Why You Should STILL Check Post-Freeze Commits

### 1. Avoid Duplicate Reports
If a bug was fixed in commit `27ebe5c8` (Oct 17), it's likely someone already reported it during the competition. Check if your finding matches.

### 2. Learn About Similar Issues
Post-freeze fixes reveal vulnerability patterns. Use them to find SIMILAR but DIFFERENT bugs in the frozen code.

### 3. Severity Justification
If Centrifuge fixed it urgently, that proves high severity → helps your submission.

### 4. Verification Strategy
Compare frozen vs current to ensure you're analyzing the RIGHT version.

---

## Security Fixes AFTER Frozen Snapshot (July 23 → Oct 20)

### Critical Fixes You Should Know About

| Commit | Date | Fix | File | Severity |
|--------|------|-----|------|----------|
| **27ebe5c8** | Oct 17 | Share transfer underflow | ShareClassManager.sol | HIGH |
| **5cd5bf85** | Oct 15 | Reserve underflow explicit error | PoolEscrow.sol | MEDIUM |
| **d4c644b1** | Oct 13 | maxDepositClaims fix | Vault contracts | MEDIUM |
| **dc6d6acb** | Oct 14 | SyncManager.maxDeposit fix | SyncManager.sol | MEDIUM |
| **9d52c29c** | Oct 14 | NAV negative return fix | NAVManager.sol | MEDIUM |
| **b8b43195** | Oct 14 | Revert if accounts negative | Accounting.sol | MEDIUM |
| **55e61dcc** | Oct 8 | MultiAdapter panic fix | MultiAdapter.sol | LOW |

### What This Tells You

1. **Arithmetic vulnerabilities** were a major focus (underflow/overflow)
2. **Input validation** was added to multiple contracts
3. **Accounting edge cases** were addressed

**Your Strategy:** Look for SIMILAR patterns in OTHER contracts in the frozen snapshot.

---

## Files Changed AFTER Frozen Snapshot

### Core Contracts (50+ files changed)

**Critical changes:**
```
src/core/hub/ShareClassManager.sol          ← Share transfer underflow FIX
src/core/hub/NAVManager.sol                 ← NAV negative return FIX
src/core/spoke/PoolEscrow.sol               ← Reserve underflow FIX
src/vaults/SyncManager.sol                  ← maxDeposit FIX
src/vaults/AsyncRequestManager.sol          ← Multiple changes
src/vaults/BatchRequestManager.sol          ← Auth removal, msgSender changes
src/admin/ProtocolGuardian.sol              ← Guardian split
src/admin/OpsGuardian.sol                   ← NEW contract (split from Guardian)
src/adapters/AxelarAdapter.sol              ← Gas multiplier added
src/adapters/WormholeAdapter.sol            ← Gas multiplier added
src/adapters/LayerZeroAdapter.sol           ← Gas multiplier added
```

---

## How to Verify You're Analyzing the Frozen Snapshot

### Method 1: Checkout Frozen Commit
```bash
cd "C:\Users\Erik\Desktop\Центрофугата\protocol-v3-3"

# Save your current state
git stash

# Checkout frozen commit
git checkout abaf52ed

# Analyze THIS version
# ...

# Return to current
git checkout main
git stash pop
```

### Method 2: Compare Specific Files
```bash
# Check if a file has your suspected vulnerable code
git show abaf52ed:src/vaults/AsyncRequestManager.sol | grep -A10 "fulfillDepositRequest"

# Compare frozen vs current
git diff abaf52ed..HEAD -- src/vaults/AsyncRequestManager.sol
```

### Method 3: Use AuditRecon
```bash
python audit_recon.py validate centrifuge-v3 \
  --finding "Your finding" \
  --contract ContractName
```
AuditRecon automatically checks git history.

---

## Specific Case: Your AsyncRequestManager Finding

### Your Finding
**Title:** Unbounded fulfillment amounts in fulfillDepositRequest

**Let's check if this exists in the frozen snapshot:**

```bash
git show abaf52ed:src/vaults/AsyncRequestManager.sol | grep -A20 "function fulfillDepositRequest"
```

**Result Analysis:**

| Version | Code State | Your Finding Status |
|---------|-----------|---------------------|
| **Frozen (abaf52ed)** | `pendingDepositRequest > fulfilledAssets + cancelledAssets ? ... : 0` | ✅ Vulnerable code EXISTS |
| **Current (88ccb68b)** | Same code | ✅ STILL exists |
| **Post-freeze changes** | None to this specific line | ✅ Your finding is VALID for frozen snapshot |

**Verdict:** Your finding EXISTS in the frozen snapshot AND in current code.

**BUT:** The triager rejected it as "out of scope" due to trusted role dependency, NOT because it was fixed.

---

## What You Should Do

### Step 1: Verify Bug in Frozen Snapshot
```bash
git checkout abaf52ed
# Read the vulnerable file
cat src/vaults/AsyncRequestManager.sol | grep -A30 "fulfillDepositRequest"
```

### Step 2: Check Post-Freeze Fixes
```bash
git log --oneline --grep="fulfillDeposit\|AsyncRequestManager" abaf52ed..HEAD
```

### Step 3: Compare Patterns
Look at the fixes that WERE made (underflow, validation, etc.) and search for SIMILAR patterns elsewhere.

### Step 4: Use AuditRecon
```bash
cd C:\Users\Erik\Desktop\centrifuge-threat-model\AuditRecon

python audit_recon.py analyze centrifuge-v3
python audit_recon.py validate centrifuge-v3 --finding "Your new finding"
```

---

## Recommended Bug Hunting Strategy

### Focus on Frozen Snapshot (`abaf52ed`)

```
1. Checkout frozen commit:
   git checkout abaf52ed

2. Look for patterns SIMILAR to post-freeze fixes:
   - Arithmetic without bounds checks (like ShareClassManager fix)
   - Missing input validation (like PoolEscrow fix)
   - Negative value handling (like NAVManager fix)
   - Edge cases in max* functions (like SyncManager fix)

3. Search in contracts NOT yet fixed:
   - AsyncVault.sol
   - VaultRouter.sol
   - Gateway.sol
   - Other adapters

4. Avoid trusted role issues:
   - Your AsyncRequestManager finding = trusted role abuse
   - Focus on attacks WITHOUT privileged access
```

---

## Post-Freeze Patterns to Exploit

Based on the 10+ fixes made AFTER the frozen snapshot, hunt for:

### Pattern 1: Arithmetic Edge Cases
```solidity
// They fixed this pattern:
state.value = state.value > amount ? state.value - amount : 0;

// Look for similar patterns WITHOUT fixes in frozen snapshot
```

### Pattern 2: Missing Bounds Validation
```solidity
// They added validation like:
require(fulfilled + cancelled <= pending, "Exceeds pending");

// Find functions in frozen snapshot WITHOUT such validation
```

### Pattern 3: Negative Value Handling
```solidity
// They fixed negative returns:
return value < 0 ? 0 : value;

// Find other calculations that could go negative
```

---

## Files to Prioritize (Unchanged After Freeze)

These contracts had NO major security fixes after freeze → potential hunting ground:

```
src/vaults/AsyncVault.sol
src/vaults/SyncDepositVault.sol
src/vaults/VaultRouter.sol
src/core/messaging/Gateway.sol
src/core/messaging/MessageProcessor.sol
src/core/spoke/BalanceSheet.sol
src/managers/OnOfframpManager.sol
```

**Strategy:** Apply the SAME scrutiny that found ShareClassManager bugs to THESE contracts.

---

## Summary: Your Obligations

| Question | Answer |
|----------|--------|
| Must I analyze frozen snapshot? | ✅ YES |
| Must I check post-freeze commits? | ❌ NO (but recommended) |
| Is my finding invalid if fixed later? | ❌ NO - still valid |
| Should I checkout frozen commit? | ✅ YES (best practice) |
| Can I reference post-freeze fixes? | ✅ YES (for context) |

---

## Quick Commands Reference

### Checkout Frozen Snapshot
```bash
git checkout abaf52ed
```

### Compare Frozen vs Current
```bash
git diff abaf52ed..HEAD -- src/vaults/AsyncRequestManager.sol
```

### Find Security Fixes After Freeze
```bash
git log --oneline --grep="fix:" abaf52ed..HEAD
```

### Check File at Frozen Point
```bash
git show abaf52ed:src/vaults/AsyncRequestManager.sol
```

### Return to Current
```bash
git checkout main
```

---

## Final Recommendation

1. **Always work from frozen snapshot** (`abaf52ed`)
2. **Use post-freeze fixes as hints** for vulnerability patterns
3. **Your submissions are judged on frozen code**, not current
4. **If triager says "fixed"**, ask them: "Fixed before or after freeze?"

---

**Tool Used:** AuditRecon v1.0
**Analysis Date:** December 25, 2025
**Frozen Snapshot:** abaf52ed (July 23, 2025)
**Current HEAD:** 88ccb68b (October 20, 2025)
**Commits Analyzed:** 351
