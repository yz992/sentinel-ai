# Market Maker Simulator

A reproducible, discrete-time market-making toy model written in Python. It uses a geometric random walk for the mid-price, Poisson client arrivals, a fixed quoted spread and inventory-skewed quotes. A hard inventory limit prevents unconstrained accumulation.

## Run

```bash
python3 market_maker.py
python3 market_maker.py --steps 50000 --seed 7 --arrival-rate 3.0
```

The output includes fills, terminal inventory, cash, marked-to-market P&L, maximum drawdown and a Sharpe-like statistic computed from simulated equity changes.

## Model choices

- Price changes are generated from zero-drift Gaussian log returns.
- Client buy and sell directions are independent and equally likely.
- Each fill earns or pays the relevant quote; inventory is marked at the simulated mid.
- Quotes are skewed linearly against current inventory.
- The seed makes a run reproducible.

## Limitations

This is a learning simulation, not a realistic exchange model. It omits queue position, adverse selection, latency, fees, market impact, volatility clustering and calibrated order-flow data. The reported statistic is not comparable to a live Sharpe ratio and does not show a tradable edge. All prices and orders are synthetic.
