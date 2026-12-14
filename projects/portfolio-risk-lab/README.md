# Portfolio Risk Lab

A reproducible Monte Carlo demonstration of portfolio return risk and drawdown. Three synthetic assets are combined with configurable weights (in code); correlated daily shocks are generated from a shared market factor plus asset-specific noise.

## Run

```bash
python3 risk_lab.py
python3 risk_lab.py --paths 50000 --horizon 60 --seed 5
```

The script reports mean horizon return, horizon and daily volatility, 95% Value at Risk, 95% expected shortfall, and median / 95th-percentile maximum drawdown across simulated paths.

## Assumptions

The default annualised volatilities and correlations are illustrative, converted to daily values using 252 trading days. Returns are Gaussian, weights are fixed, and there are no fees, rebalancing, taxes or changing correlations. A fixed seed makes runs reproducible.

## Interpretation

VaR is the 95th percentile of simulated loss; expected shortfall is the average loss in the tail at or beyond that threshold. Results depend entirely on the chosen model assumptions. They are educational outputs, not risk forecasts, investment advice or estimates based on historical market data.
