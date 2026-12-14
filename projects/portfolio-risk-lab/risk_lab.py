"""Monte Carlo portfolio-risk demonstration using Python's standard library."""
from __future__ import annotations
import argparse
import math
import random
from statistics import mean, stdev


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("values cannot be empty")
    position = (len(ordered) - 1) * q
    low = math.floor(position)
    high = math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def simulate(paths: int = 20_000, horizon: int = 20, seed: int = 23,
             weights: tuple[float, ...] = (0.50, 0.30, 0.20)) -> dict[str, float]:
    if paths < 100 or horizon < 1 or not math.isclose(sum(weights), 1.0):
        raise ValueError("use >=100 paths, horizon >=1 and weights summing to 1")
    rng = random.Random(seed)
    # Illustrative annualised assumptions converted to daily; not fitted to market data.
    vols = (0.20 / math.sqrt(252), 0.28 / math.sqrt(252), 0.12 / math.sqrt(252))
    correlations = (0.65, 0.15, 0.10)
    portfolio_returns: list[float] = []
    path_drawdowns: list[float] = []
    for _ in range(paths):
        wealth, peak, max_dd = 1.0, 1.0, 0.0
        for _ in range(horizon):
            market = rng.gauss(0, 1)
            returns = [vols[i] * (correlations[i] * market + math.sqrt(1 - correlations[i] ** 2) * rng.gauss(0, 1)) for i in range(3)]
            daily = sum(w * r for w, r in zip(weights, returns))
            wealth *= max(0.0, 1 + daily)
            peak = max(peak, wealth)
            if peak:
                max_dd = max(max_dd, (peak - wealth) / peak)
        portfolio_returns.append(wealth - 1.0)
        path_drawdowns.append(max_dd)
    losses = [-r for r in portfolio_returns]
    var95 = percentile(losses, 0.95)
    tail = [loss for loss in losses if loss >= var95]
    daily_vol = stdev(portfolio_returns) / math.sqrt(horizon)
    return {
        "mean_horizon_return": mean(portfolio_returns),
        "horizon_volatility": stdev(portfolio_returns),
        "daily_volatility": daily_vol,
        "var_95": var95,
        "expected_shortfall_95": mean(tail),
        "median_max_drawdown": percentile(path_drawdowns, 0.50),
        "p95_max_drawdown": percentile(path_drawdowns, 0.95),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paths", type=int, default=20_000)
    parser.add_argument("--horizon", type=int, default=20, help="trading days")
    parser.add_argument("--seed", type=int, default=23)
    args = parser.parse_args()
    result = simulate(args.paths, args.horizon, args.seed)
    print(f"Synthetic 3-asset portfolio | {args.paths:,} paths | {args.horizon} days | seed {args.seed}")
    for key, value in result.items():
        print(f"{key.replace('_', ' ').title():28s} {value: .2%}")
    print("Illustrative assumptions only; these estimates are not forecasts or investment advice.")

if __name__ == "__main__":
    main()
