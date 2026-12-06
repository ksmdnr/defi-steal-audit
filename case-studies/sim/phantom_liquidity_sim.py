#!/usr/bin/env python3
"""Numerical simulation of the iZiSwap-style phantom-liquidity divergence.

This models the accounting asymmetry in the upstream iZiSwap
``LiquidityModule`` (``contracts/liquidity.sol``) that the Biswap V3
case study in ``../biswap-iziswap-phantom-liquidity.md`` analyses:

* ``mint`` adds the new position's liquidity to the pool-wide active
  counter (``state.liquidity``) when the current-point deposit ``yc`` is
  positive. ``yc`` comes from ``_computeDepositYc``, which rounds **up**
  (``mulDivCeil``), so any in-range mint raises the counter.
* ``burn`` removes the position unconditionally (``_updateLiquidity``) and
  credits the withdrawer from ``_computeWithdrawXY``, but only decrements
  ``state.liquidity`` when the current-point amounts ``yc`` or ``xc`` are
  positive. Those are computed with **floor** rounding
  (``mulDivFloor`` and a truncating division), so at an extreme price a
  burn can credit the withdrawer while leaving the active counter
  untouched.

The counter then exceeds the sum of live position liquidities — phantom
liquidity — and swaps priced against the inflated counter pay out more
than the real reserves justify.

Simplifications (stated so the model is not mistaken for the protocol):
positions are treated as single in-range segments; the below/above-range
components of a withdrawal are folded into one payout equal to the
position's value; price moves between steps are exogenous; the final
swap is priced with a constant-product approximation scaled by the
liquidity ratio. The accounting guards, rounding directions, and the
divergence invariant are modelled exactly.

Run: python3 phantom_liquidity_sim.py
"""

POW96 = 1 << 96
SQRT_PRICE_NORMAL = POW96          # price 1.0
SQRT_PRICE_CRASHED = 1 << 70       # extreme price: floor rounding bites


class Pool:
    """Minimal model of LiquidityModule accounting."""

    def __init__(self) -> None:
        self.state_liquidity = 0     # state.liquidity: active counter
        self.liquidity_x = 0         # state.liquidityX
        self.positions: dict[str, int] = {}
        self.reserve_x = 0
        self.reserve_y = 0
        self.sqrt_price = SQRT_PRICE_NORMAL

    # -- helpers mirroring liquidity.sol --------------------------------
    def _deposit_yc(self, liquid_delta: int) -> int:
        """_computeDepositYc: mulDivCeil(liquidDelta, sqrtPrice, 2^96)."""
        return -(-liquid_delta * self.sqrt_price // POW96)

    def _withdraw_yc_xc(self, liquid_delta: int) -> tuple[int, int]:
        """Current-point split in _computeWithdrawXY (floor rounding)."""
        origin_y = self.state_liquidity - self.liquidity_x
        withdrawn_y = min(origin_y, liquid_delta)
        withdrawn_x = liquid_delta - withdrawn_y
        yc = withdrawn_y * self.sqrt_price // POW96
        xc = withdrawn_x * POW96 // self.sqrt_price
        return yc, xc

    # -- pool operations --------------------------------------------------
    def mint(self, owner: str, liquid_delta: int) -> int:
        """Mint an in-range position. Returns the Y deposit paid."""
        yc = self._deposit_yc(liquid_delta)
        self.positions[owner] = self.positions.get(owner, 0) + liquid_delta
        if yc > 0:  # mint guard: if (yc > 0) state.liquidity += liquidDelta
            self.state_liquidity += liquid_delta
        self.reserve_y += yc
        self.reserve_x += liquid_delta  # paired X deposit, simplified 1:1
        return yc

    def burn(self, owner: str, liquid_delta: int) -> int:
        """Burn a position. Returns the Y-equivalent payout credited."""
        assert self.positions.get(owner, 0) >= liquid_delta
        yc, xc = self._withdraw_yc_xc(liquid_delta)
        self.positions[owner] -= liquid_delta
        if yc > 0 or xc > 0:  # burn guard: if (yc > 0 || xc > 0) state -= delta
            self.state_liquidity -= liquid_delta
        payout = liquid_delta  # full position value credited via tokenOwed
        self.reserve_y -= payout
        self.reserve_x -= liquid_delta
        return payout

    def real_liquidity(self) -> int:
        return sum(self.positions.values())

    def divergence(self) -> int:
        return self.state_liquidity - self.real_liquidity()

    def swap_x_for_y(self, amount_x: int, use_state_counter: bool) -> int:
        """Constant-product swap; optionally priced off the (inflated) counter."""
        scale = self.state_liquidity / self.real_liquidity() if use_state_counter else 1.0
        eff_x = self.reserve_x * scale
        eff_y = self.reserve_y * scale
        out = eff_y * amount_x / (eff_x + amount_x)
        return int(min(out, self.reserve_y))


def fmt(n: int) -> str:
    return f"{n:,}"


def main() -> None:
    pool = Pool()
    print("=== Phantom-liquidity simulation (iZiSwap LiquidityModule model) ===")
    print()

    print("[1] Honest LP mints 1,000,000 liquidity in-range at price 1.0")
    pool.mint("honest-lp", 1_000_000)
    print(f"    state.liquidity={fmt(pool.state_liquidity)}  "
          f"sum(positions)={fmt(pool.real_liquidity())}  divergence={fmt(pool.divergence())}")

    print()
    print("[2] Sanity check: an honest burn at the normal price decrements the counter")
    pool.mint("honest-lp", 100_000)
    pool.burn("honest-lp", 100_000)
    print(f"    state.liquidity={fmt(pool.state_liquidity)}  "
          f"sum(positions)={fmt(pool.real_liquidity())}  divergence={fmt(pool.divergence())}")

    print()
    print("[3] Attack loop: mint in-range, crash the price, burn where yc/xc floor to 0")
    rounds = 5
    delta = 200_000
    for i in range(1, rounds + 1):
        pool.sqrt_price = SQRT_PRICE_NORMAL
        deposit = pool.mint("attacker", delta)
        pool.sqrt_price = SQRT_PRICE_CRASHED
        yc, xc = pool._withdraw_yc_xc(delta)
        payout = pool.burn("attacker", delta)
        print(f"    round {i}: deposit={fmt(deposit)}  yc={yc} xc={xc}  "
              f"payout={fmt(payout)}  state.liquidity={fmt(pool.state_liquidity)}  "
              f"sum(positions)={fmt(pool.real_liquidity())}  divergence={fmt(pool.divergence())}")
    pool.sqrt_price = SQRT_PRICE_NORMAL

    divergence = pool.divergence()
    inflation = pool.state_liquidity / pool.real_liquidity()
    print()
    print(f"[4] Result: phantom liquidity = {fmt(divergence)} "
          f"(counter is {inflation:.2f}x the real position sum)")

    print()
    print("[5] Swap drain: attacker swaps X for Y against the inflated counter")
    for amount_x in (250_000, 500_000, 1_000_000):
        fair = pool.swap_x_for_y(amount_x, use_state_counter=False)
        inflated = pool.swap_x_for_y(amount_x, use_state_counter=True)
        print(f"    swap {fmt(amount_x)} X -> fair output {fmt(fair)} Y, "
              f"inflated output {fmt(inflated)} Y, excess extracted {fmt(inflated - fair)} Y")

    drainable = pool.swap_x_for_y(1_000_000, use_state_counter=True) - pool.swap_x_for_y(
        1_000_000, use_state_counter=False
    )
    print()
    print(f"Drainable excess on a 1,000,000 X swap: {fmt(drainable)} Y")
    print("Repeated swaps against the phantom counter converge on the full Y reserve,")
    print("which is the drain observed in the Biswap incident (50,553.92 BUSD).")


if __name__ == "__main__":
    main()
