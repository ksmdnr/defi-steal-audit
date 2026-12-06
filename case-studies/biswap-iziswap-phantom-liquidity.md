# Case Study: Biswap V3 Phantom Liquidity (2026-11-24)

A concentrated-liquidity pool lost **50,553.92 BUSD** in a single
transaction because its add-liquidity and remove-liquidity paths updated
the pool's active-liquidity counter under different predicates. The
counter drifted above the sum of live positions — phantom liquidity —
and a swap priced against the inflated counter paid out reserves the
pool did not have. This study reconstructs the mechanism from the
upstream iZiSwap code, shows how the accounting checks in this toolkit's
methodology catch the class, and gives the fix pattern.

## Incident facts

| Item | Value |
|---|---|
| Date | 2026-11-24 20:24:58 UTC |
| Transaction | `0x13b8310513cc7ff91ad24a966f6ced99aa535d2aef8a231e38737401c8e7f78c` |
| Block | 135526420 (BNB Chain) |
| Pool | Biswap V3 WBNB/BUSD, fee tier 800 — `0xc83F96f87f586A858a14C89e16434460BAc0B643` |
| Attacker | `0x1Ec9D79d1A7c47c3887D8fC322C88e56b16e90A5` |
| Attack contract | `0x6161a9ca16F213c3373c07Bcc0c4b4A4705340Be` (entry `go()`, selector `0x0f59f83a`) |
| Flash loan | 11,283 WBNB |
| Profit | 50,553.92 BUSD |

Biswap V3 is built on the iZiSwap concentrated-liquidity design, in
which pool logic is split across modules reached by delegatecall. The
liquidity module owns position accounting: a per-position record
(`liquidities`), per-point endpoint data (`points`), and a pool-wide
counter, `state.liquidity`, representing liquidity active at the
current price point. Swaps price against that counter.

## The asymmetry in the upstream code

The mechanism below is grounded in the upstream iZiSwap
`LiquidityModule` (`contracts/liquidity.sol`). Three facts, read
directly from that source, combine into the bug.

**1. Mint raises the counter on a ceiling-rounded amount.**
`mint` records the position via `_updateLiquidity`, computes the deposit
with `_computeDepositXY`, and then:

```solidity
if (yc > 0) {
    state.liquidity = currentState.liquidity + liquidDelta;
}
```

`yc` is the token-Y amount owed at the current price point, produced by
`_computeDepositYc` with `MulDivMath.mulDivCeil` — it rounds **up**.
For any in-range position `yc` is therefore at least 1, the guard
passes, and the counter rises by the full `liquidDelta`.

**2. Burn lowers the counter on floor-rounded amounts.**
`burn` removes the position via `_updateLiquidity` with a negative
delta, computes the withdrawal with `_computeWithdrawXY`, and then:

```solidity
if (withRet.yc > 0 || withRet.xc > 0) {
    state.liquidity = liquidity - liquidDelta;
    state.liquidityX = withRet.liquidityX;
}
```

Here `yc` is computed with `MulDivMath.mulDivFloor` and `xc` with a
truncating division — both round **down**. The split between them is
capped by the pool's current Y-side active liquidity
(`originLiquidityY = currentState.liquidity - currentState.liquidityX`).
At an extreme price, both rounded amounts can be zero for a non-zero
`liquidDelta`: `yc` floors to zero when the Y-side share times the
square-root price is below one unit, and `xc` is zero whenever the
Y-side cap absorbs the whole delta. The guard then fails and
`state.liquidity` is **not** decremented.

**3. The payout does not depend on the guard.**
Regardless of the counter update, `burn` credits the withdrawer:

```solidity
if (withRet.x > 0 || withRet.y > 0) {
    Liquidity.Data storage lq = liquidities.get(msg.sender, leftPt, rightPt);
    lq.tokenOwedX += withRet.x;
    lq.tokenOwedY += withRet.y;
}
```

`withRet.x`/`withRet.y` include the below- and above-range components
(`yl`, `xr`) computed over the position's full range, so the credit is
substantial even when the current-point amounts `yc`/`xc` round to
zero. `collect` later pays the credit out of real reserves.

The invariant the design relies on — *`state.liquidity` equals the sum
of active position liquidities* — is thus maintained by two guards that
disagree exactly where rounding bites: mint's guard is almost always
true (ceiling), burn's guard can be false (floor). Each
mint-then-burn-at-an-extreme-price cycle leaves `liquidDelta` of
phantom liquidity in the counter while returning the attacker's
capital through `tokenOwed`.

## Attack sequence

1. Flash-borrow 11,283 WBNB for working capital.
2. Mint an in-range position. `yc` rounds up, the guard passes,
   `state.liquidity` rises by `liquidDelta`.
3. Swap the pool price to an extreme point where the position's
   current-point withdrawal amounts floor to zero.
4. Burn the position. The position record is removed and `tokenOwed`
   is credited in full, but `yc == 0 && xc == 0`, so
   `state.liquidity` keeps the phantom `liquidDelta`.
5. Repeat to inflate the counter well beyond the real position sum.
6. Swap against the inflated counter. Swap math treats the pool as
   deeper than it is, so the attacker receives more BUSD per WBNB
   than the reserves justify, up to the reserve cap.
7. Collect, repay the flash loan, keep 50,553.92 BUSD.

A runnable model of steps 2–6, with the guards and rounding directions
reproduced exactly, is in
[`sim/phantom_liquidity_sim.py`](sim/phantom_liquidity_sim.py). In the
model, five cycles of 200,000 liquidity against a 1,000,000-liquidity
pool double the counter, and a 1,000,000-unit swap extracts 166,666
units more than fair pricing — the same convergence on the full
reserve observed on-chain.

## Caveat on sources

Biswap's deployed module source was not read for this study. The
mechanism above is inferred from the upstream iZiSwap code — the
design Biswap V3 follows — together with the on-chain transaction and
its events. The guard asymmetry, rounding directions, and payout path
are quoted from the upstream source; that the deployed Biswap module
contains the identical lines is an inference from the observed
behaviour, not a direct reading. Any production audit must verify the
deployed bytecode before treating the mechanism as confirmed.

## How this toolkit's methodology catches the class

No single-function detector sees this bug: every function is
individually plausible. It is caught by the accounting-integrity
review in `docs/methodology.md`:

- **Add/remove symmetry.** Every counter updated on an add path must be
  updated on the corresponding remove path under the *same predicate*.
  Here mint keys on `yc > 0` (ceiling) and burn on `yc > 0 || xc > 0`
  (floor) — different predicates over differently rounded quantities.
  That mismatch is the finding.
- **Invariant statement.** Write the invariant down —
  `state.liquidity == Σ active positions` — and check each mutating
  function against it. `burn` violates it on the `yc == xc == 0`
  branch while still crediting `tokenOwed`.
- **Rounding-direction audit.** Whenever a guard tests a rounded
  amount for non-zero, ask which way it rounds and whether the
  opposite path rounds the other way. Ceiling on the way in and floor
  on the way out is a classic divergence generator.
- **Payout independence.** A credit (`tokenOwed`) that does not depend
  on the guard protecting the counter is a red flag: value leaves the
  accounting system while the counter stays.

The automated detectors still contribute: `unchecked-call` and
`reentrancy` passes clear the surrounding surface so manual review can
concentrate on the accounting, and the report format's
stealable-amount estimate (bounded by pool reserves, minus flash-loan
cost) is what ranks this finding critical.

## Fix pattern

Decrement the counter based on the position's **active status**, not on
rounded token amounts, and use one predicate on both paths:

```solidity
// mint and burn share this predicate:
bool active = leftPt <= currentPoint && currentPoint < rightPt;
if (active) {
    state.liquidity = active
        ? currentState.liquidity + liquidDelta   // mint
        : liquidity - liquidDelta;               // burn
}
```

Concretely:

1. Compute `active` from the range and the current point — the same
   condition that determines whether the position contributes to
   `state.liquidity` — and update the counter whenever `active` holds,
   irrespective of `yc`/`xc` rounding.
2. Keep `yc`/`xc` for what they are: token amounts for the
   current-point split and for `state.liquidityX`, never as guards for
   the counter.
3. Add a debug invariant in tests: after every mint/burn/swap
   sequence, `state.liquidity` equals the sum of active position
   liquidities. Fuzz the price to extremes, where floor rounding
   produces zeros.
4. As defence in depth, cap `collect` payouts by the position's
   recorded contribution as well as by reserves, so a counter
   divergence cannot convert directly into reserve loss.

## References

- Incident transaction:
  `0x13b8310513cc7ff91ad24a966f6ced99aa535d2aef8a231e38737401c8e7f78c`
- Upstream code: iZiSwap core, `contracts/liquidity.sol`
  (`LiquidityModule.mint`, `LiquidityModule.burn`,
  `_computeDepositYc`, `_computeWithdrawXY`)
- Simulation: [`sim/phantom_liquidity_sim.py`](sim/phantom_liquidity_sim.py)
- Methodology: [`../docs/methodology.md`](../docs/methodology.md)
