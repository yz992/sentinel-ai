"""Educational stochastic market-making simulation; standard library only."""
from __future__ import annotations
import argparse
import math
import random
from dataclasses import dataclass

@dataclass
class Config:
    steps: int = 20_000
    seed: int = 42
    arrival_rate: float = 2.0
    volatility: float = 0.0008
    half_spread: float = 0.015
    inventory_skew: float = 0.002
    max_inventory: int = 20

@dataclass
class Result:
    fills: int
    final_mid: float
    inventory: int
    cash: float
    marked_pnl: float
    max_drawdown: float
    return_volatility: float
    sharpe_like: float


def run(config: Config) -> Result:
    if config.steps < 2 or config.arrival_rate <= 0 or config.max_inventory < 1:
        raise ValueError("steps must be >= 2, arrival_rate > 0 and max_inventory >= 1")
    rng = random.Random(config.seed)
    mid, cash, inventory = 100.0, 0.0, 0
    equity_path: list[float] = []
    fills = 0
    for _ in range(config.steps):
        mid *= math.exp(rng.gauss(0.0, config.volatility))
        skewed_mid = mid - config.inventory_skew * inventory
        bid, ask = skewed_mid - config.half_spread, skewed_mid + config.half_spread
        # Poisson arrivals over unit time; every arrival is a marketable client order.
        arrivals = 0
        t = 0.0
        while (t := t + rng.expovariate(config.arrival_rate)) < 1.0:
            arrivals += 1
        for _ in range(arrivals):
            buy = rng.random() < 0.5
            if buy and inventory < config.max_inventory:
                cash -= ask
                inventory += 1
                fills += 1
            elif not buy and inventory > -config.max_inventory:
                cash += bid
                inventory -= 1
                fills += 1
        equity_path.append(cash + inventory * mid)
    pnl = cash + inventory * mid
    peak = equity_path[0]
    max_dd = 0.0
    for equity in equity_path:
        peak = max(peak, equity)
        if peak > 0:
            max_dd = max(max_dd, (peak - equity) / peak)
    changes = [b - a for a, b in zip(equity_path, equity_path[1:])]
    mean = sum(changes) / len(changes)
    variance = sum((x - mean) ** 2 for x in changes) / max(1, len(changes) - 1)
    vol = math.sqrt(variance)
    return Result(fills, mid, inventory, cash, pnl, max_dd, vol,
                  mean / vol * math.sqrt(len(changes)) if vol else 0.0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--steps", type=int, default=20_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--arrival-rate", type=float, default=2.0)
    args = parser.parse_args()
    result = run(Config(steps=args.steps, seed=args.seed, arrival_rate=args.arrival_rate))
    print(f"Seed: {args.seed} | Steps: {args.steps} | Fills: {result.fills}")
    print(f"Final mid: ${result.final_mid:.4f} | Inventory: {result.inventory} shares")
    print(f"Cash: ${result.cash:.2f} | Mark-to-market P&L: ${result.marked_pnl:.2f}")
    print(f"Max drawdown: {result.max_drawdown:.2%} | P&L change volatility: {result.return_volatility:.4f}")
    print(f"In-simulation Sharpe-like statistic: {result.sharpe_like:.3f}")
    print("Synthetic model output only; not a forecast or evidence of a tradable edge.")

if __name__ == "__main__":
    main()
