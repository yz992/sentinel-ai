"""Minimal price-time-priority limit order book for learning exchange mechanics."""
from __future__ import annotations
from dataclasses import dataclass
from itertools import count

@dataclass
class Order:
    order_id: int
    side: str
    price: float | None
    quantity: int
    timestamp: int

@dataclass(frozen=True)
class Trade:
    buy_order_id: int
    sell_order_id: int
    price: float
    quantity: int

class LimitOrderBook:
    def __init__(self) -> None:
        self.bids: list[Order] = []
        self.asks: list[Order] = []
        self.orders: dict[int, Order] = {}
        self._ids = count(1)
        self._clock = count(1)

    def submit(self, side: str, quantity: int, price: float | None = None) -> tuple[int, list[Trade]]:
        side = side.lower()
        if side not in {"buy", "sell"}:
            raise ValueError("side must be 'buy' or 'sell'")
        if quantity <= 0:
            raise ValueError("quantity must be positive")
        if price is not None and price <= 0:
            raise ValueError("price must be positive")
        incoming = Order(next(self._ids), side, price, quantity, next(self._clock))
        trades: list[Trade] = []
        contra = self.asks if side == "buy" else self.bids
        while incoming.quantity and contra:
            resting = contra[0]
            crosses = price is None or (price >= resting.price if side == "buy" else price <= resting.price)
            if not crosses:
                break
            matched = min(incoming.quantity, resting.quantity)
            buy_id, sell_id = (incoming.order_id, resting.order_id) if side == "buy" else (resting.order_id, incoming.order_id)
            trades.append(Trade(buy_id, sell_id, resting.price, matched))
            incoming.quantity -= matched
            resting.quantity -= matched
            if resting.quantity == 0:
                contra.pop(0)
                self.orders.pop(resting.order_id, None)
        if incoming.quantity and price is not None:
            book = self.bids if side == "buy" else self.asks
            book.append(incoming)
            book.sort(key=lambda o: ((-o.price if side == "buy" else o.price), o.timestamp))
            self.orders[incoming.order_id] = incoming
        return incoming.order_id, trades

    def cancel(self, order_id: int) -> bool:
        order = self.orders.pop(order_id, None)
        if order is None:
            return False
        book = self.bids if order.side == "buy" else self.asks
        book.remove(order)
        return True

    def best_bid(self) -> float | None:
        return self.bids[0].price if self.bids else None

    def best_ask(self) -> float | None:
        return self.asks[0].price if self.asks else None

    def snapshot(self, depth: int = 5) -> dict[str, list[tuple[float, int]]]:
        def levels(orders: list[Order]) -> list[tuple[float, int]]:
            totals: dict[float, int] = {}
            for order in orders:
                totals[order.price] = totals.get(order.price, 0) + order.quantity
            return list(totals.items())[:depth]
        return {"bids": levels(self.bids), "asks": levels(self.asks)}
