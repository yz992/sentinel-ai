# Event-Driven Backtester

A small research tool for testing a long-or-cash moving-average crossover on user-supplied closing-price CSV data. It includes next-bar execution, configurable fees and slippage, position-change counts and maximum drawdown.

## Run the included sample

```bash
python3 backtester.py sample_prices.csv
python3 backtester.py sample_prices.csv --fast 3 --slow 8 --fee-bps 8 --slippage-bps 3
```

Input CSV format:

```csv
date,close
2026-01-01,100.00
2026-01-02,101.25
```

Prices must be positive and dates strictly increasing. Python's standard library is sufficient.

## Research safeguards

The signal uses information available at a bar close and executes at the next bar's close, avoiding same-bar execution on the signal. Fee and slippage assumptions are charged on every position change. The included sample is fictional and deliberately small; it demonstrates mechanics, not strategy quality.

Limitations include close-only prices, long-or-cash positions, no dividends or financing costs, and no parameter-selection safeguards. A positive sample result is not evidence of future performance.
