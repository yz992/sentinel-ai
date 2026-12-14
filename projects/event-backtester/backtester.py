"""Moving-average research backtester with next-bar execution and trading costs."""
from __future__ import annotations
import argparse
import csv
from dataclasses import dataclass
from pathlib import Path

@dataclass(frozen=True)
class Bar:
    date: str
    close: float


def load_bars(path: str) -> list[Bar]:
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"date", "close"}.issubset(reader.fieldnames):
            raise ValueError("CSV must contain date and close columns")
        bars = [Bar(row["date"], float(row["close"])) for row in reader]
    if len(bars) < 3 or any(bar.close <= 0 for bar in bars):
        raise ValueError("need at least 3 bars with positive closing prices")
    if any(a.date >= b.date for a, b in zip(bars, bars[1:])):
        raise ValueError("dates must be strictly increasing")
    return bars


def backtest(bars: list[Bar], fast: int = 5, slow: int = 20,
             fee_bps: float = 5, slippage_bps: float = 2) -> dict[str, float | int]:
    if fast < 1 or slow <= fast or slow >= len(bars):
        raise ValueError("require 1 <= fast < slow < number of bars")
    if fee_bps < 0 or slippage_bps < 0:
        raise ValueError("costs cannot be negative")
    cash, shares, trades = 1.0, 0.0, 0
    equity_curve: list[float] = []
    cost_rate = (fee_bps + slippage_bps) / 10_000
    # A signal observed at close t is executed at close t+1: no same-bar look-ahead.
    for i in range(slow, len(bars) - 1):
        fast_ma = sum(b.close for b in bars[i - fast + 1:i + 1]) / fast
        slow_ma = sum(b.close for b in bars[i - slow + 1:i + 1]) / slow
        target = 1.0 if fast_ma > slow_ma else 0.0
        price = bars[i + 1].close
        equity = cash + shares * price
        target_shares = equity / price * target
        delta = target_shares - shares
        if abs(delta) > 1e-12:
            notional = abs(delta * price)
            cash -= delta * price + notional * cost_rate
            shares = target_shares
            trades += 1
        equity_curve.append(cash + shares * price)
    if not equity_curve:
        raise ValueError("not enough usable observations")
    peak = equity_curve[0]
    max_drawdown = 0.0
    for equity in equity_curve:
        peak = max(peak, equity)
        if peak > 0:
            max_drawdown = max(max_drawdown, (peak - equity) / peak)
    return {"total_return": equity_curve[-1] - 1.0, "max_drawdown": max_drawdown,
            "trades": trades, "final_equity": equity_curve[-1], "observations": len(equity_curve)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="CSV with date,close columns")
    parser.add_argument("--fast", type=int, default=5)
    parser.add_argument("--slow", type=int, default=20)
    parser.add_argument("--fee-bps", type=float, default=5)
    parser.add_argument("--slippage-bps", type=float, default=2)
    args = parser.parse_args()
    result = backtest(load_bars(str(args.csv)), args.fast, args.slow, args.fee_bps, args.slippage_bps)
    print(f"Bars used: {result['observations']} | Position changes: {result['trades']}")
    print(f"Final equity: {result['final_equity']:.4f} | Total return: {result['total_return']:.2%}")
    print(f"Maximum drawdown: {result['max_drawdown']:.2%}")
    print("Historical research output only; no future performance is implied.")

if __name__ == "__main__":
    main()
