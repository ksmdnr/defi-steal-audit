# defi-steal-audit

A static-analysis toolkit that scans Solidity source for **direct-steal**
vulnerability classes — flaws that let an attacker take funds directly,
without needing a favourable market or an honest counterparty's mistake.

Most audit tooling reports everything: gas golf, style nits, centralisation
opinions, economic-model critiques. This toolkit reports one thing. Every
detector encodes a class where value moves from the protocol or its users
to an attacker as a consequence of the flaw itself: unprotected minting,
reentrancy drains, replayable signatures, spot-price manipulation surfaces,
hijackable initialisers. Findings are leads for manual review, ranked so
the money-moving flaws surface first.

Explicitly out of scope: arbitrage and MEV, economic-model and tokenomics
issues, governance opinions, gas and style linting. See
[`docs/methodology.md`](docs/methodology.md) for the full taxonomy and the
reasoning behind the boundary.

## Install

Requires Python 3.9+. No third-party dependencies.

```bash
git clone https://github.com/ksmdnr/defi-steal-audit.git
cd defi-steal-audit
pip install .
```

## Quickstart

```bash
# Scan a directory of contracts (Markdown report on stdout)
steal-audit scan contracts/

# Machine-readable output for CI
steal-audit scan contracts/ --json

# Fail the build on high-severity findings or above
steal-audit scan contracts/ --fail-on high
```

`scan` accepts files and directories (directories are walked recursively
for `*.sol`). The exit code is non-zero when a finding at or above the
`--fail-on` severity exists (default: `critical`), so the tool drops into
CI as a gate. Try it on the bundled samples:

```bash
steal-audit scan samples/vulnerable   # 12 findings, exit 1
steal-audit scan samples/fixed        # 0 findings, exit 0
```

## Detectors

| Detector | Severity | What it catches |
|---|---|---|
| `unprotected-mint` | critical | Public/external mint, burn, withdraw, sweep, rescue, or drain with no access-control modifier and no `msg.sender` guard |
| `unbounded-mint` | high | Mint function with no supply-cap comparison in the mint path |
| `reentrancy` | critical | External call before a state-variable update, with no `nonReentrant` guard |
| `signature-replay` | high | `ecrecover` verification bound to no nonce, deadline, or domain separator |
| `unchecked-call` | medium | Low-level `.call` / `.delegatecall` / `.send` whose success flag is never checked |
| `proxy-init` | critical | `initialize`/`reinitialize` without the initializer guard, or an upgradeable implementation that never calls `_disableInitializers()` |
| `spot-price-oracle` | high | Pricing derived from `getReserves()` or `slot0()` with no TWAP or Chainlink reference in the contract |
| `share-inflation` | high | Share pricing from `token.balanceOf(address(this))` in deposit logic (donation / first-depositor attack) |
| `tx-origin-auth` | high | Authorisation decided by comparing `tx.origin` |
| `dangerous-delegatecall` | critical | `delegatecall` into a caller-supplied address |

Detectors are conservative by design: each ships with a vulnerable and a
fixed sample contract under [`samples/`](samples/), and the test suite
asserts that every detector fires on its vulnerable sample and stays
silent on its fixed counterpart. The fixed sample set scans completely
clean.

## Sample output

Real output from `steal-audit scan samples/vulnerable/reentrancy.sol samples/vulnerable/unprotected_mint.sol`:

```markdown
# Direct-Steal Audit Report

- Files scanned: 2
- Findings: 2
- Critical: 2

## Findings

### 1. [CRITICAL] External call before state update in 'withdraw'

- **Detector:** `reentrancy`
- **Location:** `samples/vulnerable/reentrancy.sol:17` in `withdraw`
- **Severity:** critical
- **Scenario:** 'withdraw' performs an external call and only then updates state, with no nonReentrant guard. A receiver contract can re-enter the function during the call, while the pre-call state still shows a balance to withdraw, and repeat the payout until the contract is drained.
- **Fix:** Apply checks-effects-interactions: write all state (zero the balance, mark the claim) before the external call, and add a nonReentrant guard as defence in depth.

### 2. [CRITICAL] Unprotected mint function 'mint'

- **Detector:** `unprotected-mint`
- **Location:** `samples/vulnerable/unprotected_mint.sol:18` in `mint`
- **Severity:** critical
- **Scenario:** 'mint' is external and moves value, but has no access-control modifier and no msg.sender guard. Any account can call it and mint, burn, or withdraw funds that are not theirs.
- **Fix:** Gate the function with an access-control modifier (onlyOwner, onlyRole) or an explicit require(msg.sender == <privileged>) check, and remove the function entirely if it is not needed in production.
```

## How it works

The toolkit is a lightweight parser plus ten detectors, in pure Python
with no dependencies:

1. **Parse** (`steal_audit.solidity`) — comments and string literals are
   stripped (line numbers preserved), then contracts, functions
   (visibility, modifiers, parameters, body), and state variables are
   extracted with regexes and brace matching.
2. **Detect** (`steal_audit.detectors`) — each detector inspects the
   parsed structure for one direct-steal class and emits findings with
   location, severity, attack scenario, and fix.
3. **Report** (`steal_audit.report`) — findings render as a Markdown
   audit report sorted by severity, or as JSON for tooling.

Static analysis has limits, and the methodology is explicit about them:
detectors produce leads, manual review confirms them, and the
accounting-integrity checks that catch add/remove asymmetries (the class
behind the Biswap exploit) are a documented manual step. Read
[`docs/methodology.md`](docs/methodology.md) for the audit workflow —
scope, code acquisition, detector pass, manual review, report format
with stealable-amount estimates and cost-benefit analysis.

## Case study

[`case-studies/biswap-iziswap-phantom-liquidity.md`](case-studies/biswap-iziswap-phantom-liquidity.md)
reconstructs the 2026-11-24 Biswap V3 exploit (50,553.92 BUSD) from the
upstream iZiSwap liquidity module: mint raised the pool's
active-liquidity counter under a ceiling-rounded guard, burn lowered it
under a floor-rounded one, and the divergence — phantom liquidity —
let a swap drain the pool. A runnable simulation of the accounting
divergence is in
[`case-studies/sim/phantom_liquidity_sim.py`](case-studies/sim/phantom_liquidity_sim.py):

```bash
python3 case-studies/sim/phantom_liquidity_sim.py
```

For closed-source targets, [`docs/decompiling-closed-source-solana.md`](docs/decompiling-closed-source-solana.md)
is the playbook: recover the Anchor IDL, dump the program, harvest
instruction names from strings, decompile with Ghidra's eBPF processor
or sol-azy, and audit handler by handler for authority checks, account
validation, and CPI pinning.

## Development

```bash
python3 -m unittest discover -s tests
```

The suite (13 tests) covers every detector against its sample pair,
parser edge cases (comments and strings must not trigger detectors),
and the CLI's exit codes, JSON output, and severity gating. CI runs it
on Python 3.11 and 3.12 for every push and pull request.

## Disclaimer

This is a defensive research tool. It finds candidate flaws in source
code so they can be reviewed and fixed; a finding is not proof of
exploitability, and a clean scan is not proof of safety. Use it on code
you own or are authorised to audit.

## License

MIT. See [LICENSE](LICENSE).
