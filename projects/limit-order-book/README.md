# Limit Order Book

A compact Python matching engine that demonstrates continuous limit-order matching with price-time priority. It supports limit orders, marketable orders, partial fills, cancellations, best bid/ask and aggregated depth snapshots.

## Quick start

```python
from order_book import LimitOrderBook

book = LimitOrderBook()
book.submit("sell", 5, 101.00)       # resting ask
order_id, trades = book.submit("buy", 3, 102.00)  # crosses at resting price
print(trades)
print(book.snapshot())
```

Run the module directly to import it from a Python REPL or another script. No packages are required.

## Matching rules

- Bids sort by highest price then earliest arrival.
- Asks sort by lowest price then earliest arrival.
- Incoming orders execute at the resting order's price.
- Remaining quantity rests only for limit orders; market orders never enter the book.
- Order IDs are unique within a book instance.

## Scope

This is a single-instrument in-memory teaching model. It does not implement exchange protocols, self-trade prevention, hidden orders, auction phases, persistence, concurrency or fees. It is not production trading software.
