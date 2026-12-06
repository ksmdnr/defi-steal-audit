# Audit Methodology: The Direct-Steal Taxonomy

This document defines what this toolkit looks for, what it deliberately
ignores, and how an audit built on it runs from scope to report.

## The direct-steal criterion

A flaw is in scope only if an attacker can use it to **take funds directly**:
value moves from the protocol or its users to the attacker as a consequence
of the flaw itself, without needing a favourable market, a careless honest
user, or a second independent bug. Every detector in this toolkit encodes
one such class. The question asked of every finding is: *who can call this,
what state does it trust, and where does the money go?*

## In-scope classes

### 1. Unprotected mint / burn / withdraw (`unprotected-mint`, critical)

A value-moving function reachable by any account. If `mint`, `burn`,
`withdraw`, `sweep`, `rescue`, or `drain` is public or external with no
access-control modifier and no `msg.sender` guard, the first caller takes
the funds. Self-service withdrawals that debit the caller's own balance and
self-burns are exempt — the caller can only touch their own funds.

### 2. Unbounded mint (`unbounded-mint`, high)

A mint path with no supply-cap comparison. Even a correctly gated minter is
a single point of catastrophic failure if nothing bounds it: a compromised
key or a governance mistake inflates supply until every market pricing the
token is drained. The cap must be enforced inside the mint path, not by
policy.

### 3. Reentrancy (`reentrancy`, critical)

An external call made before the state it depends on is updated, with no
reentrancy guard. The receiver re-enters while the stale state still
authorises payment and repeats the withdrawal until the contract is empty.
The defence is checks-effects-interactions plus a guard; the detector
checks the ordering against the contract's actual state variables.

### 4. Signature replay (`signature-replay`, high)

`ecrecover` verification bound to no nonce, deadline, or EIP-712 domain
separator. A captured signature becomes a bearer instrument: replayable
repeatedly, across chains, and across deployments. Correct verification
binds chain id, contract address, a per-account nonce that increments on
use, and an expiry.

### 5. Unchecked low-level call (`unchecked-call`, medium)

A `.call`, `.delegatecall`, or `.send` whose success flag is never checked.
Failure is silently treated as success, so internal accounting diverges
from real balances; later withdrawals pay out against phantom credits.
Medium severity on its own, it is frequently the accounting crack that a
direct-steal chain is built on.

### 6. Proxy initialisation (`proxy-init`, critical)

An `initialize`/`reinitialize` function without the initializer guard can
be re-run by anyone to overwrite owners and roles. An upgradeable
implementation whose constructor never calls `_disableInitializers()` can
be initialised directly and taken over. Both are one-call takeovers of
everything the contract holds.

### 7. Spot-price oracle (`spot-price-oracle`, high)

Pricing derived from `getReserves()` or `slot0()` with no TWAP or Chainlink
reference in the contract. Spot reserves are settable within a single
transaction by a flash-loaned swap, so any borrow, liquidation, or mint
priced from them executes at an attacker-chosen price. This is in scope
because the manipulation and the theft happen atomically — it is not
"market risk", it is a missing price-integrity control.

### 8. Share inflation / donation attack (`share-inflation`, high)

Share pricing computed from `token.balanceOf(address(this))`. A direct
transfer inflates the balance without minting shares and skews the
exchange rate; in the first-depositor variant the victim's deposit rounds
to zero shares and the attacker redeems it. Internal asset accounting and
virtual-share offsets close the hole.

### 9. tx.origin authorisation (`tx-origin-auth`, high)

Authorisation by comparing `tx.origin`. Any contract the victim can be
tricked into calling relays the call with `tx.origin` still equal to the
victim, so a phishing contract passes the check and drains whatever the
function protects. Authorise on `msg.sender`, never `tx.origin`.

### 10. Dangerous delegatecall (`dangerous-delegatecall`, critical)

`delegatecall` into a caller-supplied address. Foreign code executes with
the victim contract's storage and balance: it rewrites the owner slot,
approves itself the treasury, or selfdestructs the contract.
Delegatecall targets must be immutable and fixed at deployment.

### Accounting-integrity review (manual, beyond the detectors)

Some direct-steal flaws are accounting asymmetries no single-function
pattern captures: an add path and a remove path that update a shared
counter under different predicates, or rounding directions that disagree
between deposit and withdrawal. The Biswap case study
(`case-studies/biswap-iziswap-phantom-liquidity.md`) is the worked example.
Manual review therefore always checks the invariant *pool counter equals
sum of position records* across every add/remove pair, and audits rounding
direction wherever a guard depends on a rounded amount being non-zero.

## Out of scope

The following are explicitly **not** reported by this toolkit, however
interesting they may be:

- **Arbitrage and MEV** — value extracted by ordering or pricing against
  honest flow, not by breaking an invariant.
- **Economic-model and tokenomics issues** — emission schedules, fee
  splits, incentive design.
- **Governance and centralisation opinions** — who *should* hold a key is
  a trust question, not a code flaw. (A privileged function with *no*
  access control is in scope; a privileged function held by a multisig is
  not a finding.)
- **Gas optimisation and code style** — no linting, no formatting rules.
- **Key management** — how operators store keys is out of scope for a
  source-code audit.

## Audit workflow

1. **Scope.** Fix the target: contracts in scope, deployment addresses,
   compiler versions, and the value at risk (TVL, mint authority, upgrade
   authority). Record what is excluded and why.
2. **Code acquisition.** Obtain verified source where it exists. For
   closed-source targets, recover what is recoverable: ABIs and IDLs from
   explorers and registries, bytecode for decompilation (see
   `docs/decompiling-closed-source-solana.md` for the Solana playbook).
   Unrecoverable code is recorded as an audit blind spot, never silently
   skipped.
3. **Detector pass.** Run `steal-audit scan` over the full source tree.
   Every hit is a lead, not a verdict.
4. **Manual review.** For each lead, trace the call path and the money:
   who can reach it, what state it trusts, what an attacker nets after
   costs. Then review the accounting invariants the detectors cannot see
   (add/remove symmetry, rounding direction, counter-versus-positions).
   Confirm or kill each lead with a local reproduction where feasible.
5. **Report.** Confirmed findings are written up in the format below,
   sorted by stealable amount. Killed leads are listed briefly so the
   reader can see they were considered.

## Report format

Each confirmed finding carries:

- **Location** — file, line, function.
- **Severity** — from the rubric below.
- **Scenario** — the concrete attack: caller, preconditions, sequence.
- **Stealable-amount estimate** — the value reachable, bounded by reserves,
  caps, or per-call limits, with the bounding arithmetic shown.
- **Cost-benefit** — what the attack costs (gas, flash-loan fees, capital)
  against what it nets; an attack that costs more than it steals is
  downgraded.
- **Fix** — the minimal change that closes the class, not just the instance.

Findings are sorted by stealable amount, largest first. The report closes
with a summary table and a blind-spot list naming any code that could not
be obtained or fully analysed.

## Severity rubric

| Severity | Meaning |
|---|---|
| Critical | Unprivileged, repeatable, direct drain of contract or user funds. |
| High | Direct steal requiring a modest precondition (a captured signature, a flash loan, a phishing click) or a privileged-key compromise with unbounded blast radius. |
| Medium | Accounting divergence or partial loss; exploitable in composition with another flaw, or bounded to a single victim per call. |
| Low | Defence-in-depth gap with no demonstrated path to funds. |
