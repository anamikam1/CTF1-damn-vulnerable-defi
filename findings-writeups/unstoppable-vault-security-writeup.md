# Security Finding: Unstoppable Vault – Flash Loan Denial of Service Through Direct Token Transfer

## 1. Summary

The `UnstoppableVault` contract contains a denial-of-service vulnerability in its `flashLoan()` function. The vulnerability is caused by an incorrect assumption that the vault's underlying token balance will always equal the value derived from its ERC4626 share supply.

The contract enforces this assumption through an equality check between `convertToShares(totalSupply)` and `totalAssets()`. totalSupply is the total number of shares issued. And totalAssets is the amount of underlying DVT tokens held by the vault. 

However, `totalAssets()` retrieves the vault's actual ERC20 token balance using `asset.balanceOf(address(this))`. Since ERC20 tokens can be transferred directly to a contract without invoking its deposit functionality, an attacker can manipulate the vault's balance without modifying its share supply.

By transferring a minimal amount of DVT tokens directly to the vault, an attacker breaks the accounting invariant. Consequently, every subsequent flash loan reverts with `InvalidBalance()`, making the flash loan functionality unavailable.

## 2. Severity

**High – Denial of Service**

The attack requires no privileged access and can be executed by any address holding the underlying DVT token.

The impact is the disruption of the vault's flash loan functionality. In this implementation, the mismatch persists unless the contract's state or implementation can be repaired.

## 3. Affected Contract

**Contract:** `UnstoppableVault.sol`

**Affected function:** `flashLoan()`

Vulnerable code:

```solidity
function flashLoan(
    IERC3156FlashBorrower receiver,
    address _token,
    uint256 amount,
    bytes calldata data
) external returns (bool) {
    if (amount == 0) revert InvalidAmount(0);
    if (address(asset) != _token) revert UnsupportedCurrency();

    uint256 balanceBefore = totalAssets();

    if (convertToShares(totalSupply) != balanceBefore)
        revert InvalidBalance();

    // Flash loan execution continues...
}
```

The `totalAssets()` function is implemented as follows:

```solidity
function totalAssets()
    public
    view
    override
    nonReadReentrant
    returns (uint256)
{
    return asset.balanceOf(address(this));
}
```

## 4. Root Cause Analysis

The root cause is the reliance on an externally mutable ERC20 token balance to enforce an exact accounting invariant.

The vault assumes:

```solidity
convertToShares(totalSupply) == totalAssets()
```

Under the initial challenge conditions, the vault has 1,000,000 DVT and 1,000,000 shares, so the check passes.

However, ERC20 tokens can be transferred directly to the vault without calling `deposit()`. Such a transfer increases the vault's actual token balance but does not mint additional vault shares.

Therefore, the relationship between the token balance and share supply becomes inconsistent.

## 5. Attack Scenario

An attacker can exploit this issue through the following steps:

### Step 1: Obtain DVT tokens

The attacker needs a small amount of the underlying DVT token.

### Step 2: Transfer tokens directly to the vault

The attacker executes:

```solidity
token.transfer(address(vault), 1);
```

This transfers one wei of DVT directly to the vault.

### Step 3: Break the accounting invariant

The vault's balance increases by one wei, while its total share supply remains unchanged.

| Parameter | Before attack | After attack |
|---|---:|---:|
| Vault DVT balance | 1,000,000 DVT | 1,000,000 DVT + 1 wei |
| Total share supply | 1,000,000 shares | 1,000,000 shares |
| Accounting invariant | Valid | Invalid |

### Step 4: Trigger flash loan failure

When the next flash loan is requested, the vault executes:

```solidity
if (convertToShares(totalSupply) != balanceBefore)
    revert InvalidBalance();
```

Because the two values no longer match, the transaction reverts with:

```solidity
revert InvalidBalance();
```

The flash loan functionality becomes unavailable.

## 6. Impact

The vulnerability allows an unprivileged attacker to cause a denial of service against the vault's flash loan functionality.

The consequences include:

- Legitimate users cannot obtain flash loans.
- Flash loan integrations relying on the vault fail.
- The disruption persists across subsequent transactions.
- The attacker does not need ownership privileges or a large token balance.

The vulnerability does not directly allow theft of deposited assets. Its primary impact is the loss of availability of the flash loan service.

## 7. Proof of Concept

The vulnerability can be demonstrated with the following exploit:

```solidity
    function test_unstoppable() public checkSolvedByPlayer {
       token.transfer(address(vault), 1);
    }

```

The test demonstrates that an attacker can disrupt flash loan functionality through a direct token transfer.

## 8. Recommended Remediation

The contract should not rely on exact equality between the actual ERC20 balance and the value derived from share accounting.

A direct token transfer is a normal and permitted ERC20 operation, so the vault must be designed to tolerate unsolicited token transfers.

Possible remediation approaches include:

### Option 1: Remove the strict equality check

Remove the following validation:

```solidity
if (convertToShares(totalSupply) != balanceBefore)
    revert InvalidBalance();
```

The flash loan implementation should instead validate the conditions necessary to safely execute and repay a loan.

### Option 2: Use internal accounting

Maintain a separate accounting mechanism for tracked assets rather than treating the raw ERC20 balance as an exact representation of deposited assets.



## 9. Conclusion

The Unstoppable vulnerability demonstrates how seemingly harmless assumptions about ERC20 token balances can introduce serious availability issues in DeFi protocols.

The underlying issue is the use of an exact equality check between an externally mutable token balance and internal ERC4626 share accounting.

Because anyone can transfer ERC20 tokens directly to a contract, the invariant can be broken without interacting with the vault's intended deposit or withdrawal functionality.

**Key Security Lesson:** Smart contracts should never assume that their ERC20 balances can only change through their own deposit and withdrawal functions. Accounting invariants must account for unsolicited token transfers.
