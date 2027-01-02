# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Integer pricing, certified funding and per-market session transitions."""

from dataclasses import dataclass, replace
from fractions import Fraction

from .perp_catalog import CATALOG, ROLL_SECONDS
from .perp_format3 import (FEED_HALTED, MAX_FUND, MAX_PRICE, Q32, SESSION_OPEN,
                           MarketLeaf, check_int)
from .perp_quorum import check_step

E8 = 10**8
PRICE_FLOOR = 10**6


def _integer(value):
    if type(value) is not int:
        raise ValueError("expected an integer")
    return value


def _clamp(value, low, high):
    return min(high, max(low, _integer(value)))


def round_half_away(u, v):
    if _integer(v) <= 0:
        raise ValueError("denominator must be positive")
    result = (2 * abs(_integer(u)) + v) // (2 * v)
    return -result if u < 0 else result


def twap60(samples, step):
    """Average exactly the twelve (UTC second, mark) pairs in [step-55, step]."""
    check_step(step)
    window = {}
    for time, price in samples:
        if step - 55 <= _integer(time) <= step:
            if time % 5 or time in window:
                raise ValueError("duplicate or misaligned sample")
            check_int("mark", price, 1, MAX_PRICE)
            window[time] = price
    if len(window) != 12:
        raise ValueError("incomplete 60-second window")
    return round_half_away(sum(window.values()), 12)


@dataclass(frozen=True)
class Sigma:
    factor: Fraction = Fraction(1)
    terminal: bool = False

    def __post_init__(self):
        if not isinstance(self.factor, Fraction) or self.factor <= 0:
            raise ValueError("sigma must be a positive fraction")

    def split(self, new, old):
        if self.terminal or _integer(new) <= 0 or _integer(old) <= 0:
            raise ValueError("invalid split")
        return Sigma(self.factor * Fraction(new, old))

    def dividend(self, cum, cash):
        if self.terminal or _integer(cum) <= 0 or _integer(cash) <= 0:
            raise ValueError("invalid cash dividend")
        if cash >= cum:
            return replace(self, terminal=True)
        return Sigma(self.factor * Fraction(cum, cum - cash))

    def index(self, exchange_atoms):
        if self.terminal:
            raise ValueError("permanently halted")
        return max(1, round_half_away(_integer(exchange_atoms) * self.factor.numerator,
                                      self.factor.denominator))


def premium_ema(previous, index, impact_bid, impact_ask):
    """One five-second update. Keep the half atom in the impact mid."""
    check_int("index", index, 1, MAX_PRICE)
    spread = _integer(impact_bid) + _integer(impact_ask) - 2 * index
    premium = round_half_away(spread * E8, 2 * index)
    return round_half_away(59 * _integer(previous) + premium, 60)


def mark_price(index, premium_e8):
    return round_half_away(_integer(index) * (E8 + _clamp(premium_e8, -2_000_000, 2_000_000)), E8)


def futures_index(f1, f2, seconds):
    s = _clamp(seconds, 0, ROLL_SECONDS)
    if min(_integer(f1), _integer(f2)) <= PRICE_FLOOR:
        return PRICE_FLOOR
    # Both legs exceed the floor, so their convex combination does too.
    return round_half_away((ROLL_SECONDS - s) * f1 + s * f2, ROLL_SECONDS)


def roll_delta(anchor, seconds, *, cycle=None):
    """Difference of two independently rounded marks at identical certified prices."""
    if not CATALOG[anchor.market_id].roll_seconds:
        return 0
    check_int("roll_seconds", seconds, 0, ROLL_SECONDS)
    next_cycle = anchor.cycle if cycle is None else cycle
    check_int("cycle", next_cycle, 0, 2**32 - 1)
    if next_cycle == anchor.cycle:
        if seconds < anchor.roll_seconds:
            raise ValueError("roll progress cannot decrease within a contract cycle")
        before = futures_index(anchor.f1, anchor.f2, anchor.roll_seconds)
        after = futures_index(anchor.f1, anchor.f2, seconds)
        if before == PRICE_FLOOR:
            if seconds == anchor.roll_seconds:
                return 0
            raise ValueError("cannot advance from halted futures prices")
        return mark_price(after, anchor.premium_e8) - mark_price(before, anchor.premium_e8)
    if next_cycle == anchor.cycle + 1:
        if anchor.roll_seconds != ROLL_SECONDS or seconds != 0:
            raise ValueError("contract cycle handoff requires completed prior roll and zero open_seconds")
        return 0
    raise ValueError("invalid contract cycle transition")


def funding_rate(premium_e8):
    """Clamped hourly funding rate in 10^-8 units, in [-50_000, 50_000]."""
    inner = _clamp(1250 - _integer(premium_e8), -50_000, 50_000)
    return _clamp(premium_e8 + inner, -50_000, 50_000)


def base_funding(index, premium_e8):
    """One minute of ordinary funding, in Q32 sub-atoms."""
    return round_half_away(_integer(index) * funding_rate(premium_e8) * 60 * Q32, 3600 * E8)


@dataclass(frozen=True)
class MarketState:
    """Last published leaf plus the local state needed for the next minute."""
    leaf: MarketLeaf
    roll_seconds: int = 0
    premium_e8: int = 0
    sigma: Sigma = Sigma()
    certified: tuple[int, int, int] | None = None  # (i_fund, roll_seconds, cycle) before local increment
    cycle: int = 0
    pending_open: bool = False
    pending_dividend: bool = False

    def __post_init__(self):
        check_int("market_id", self.leaf.market_id, 0, len(CATALOG) - 1)
        market = CATALOG[self.leaf.market_id]
        if not self.leaf.matches(market.descriptor(self.leaf.base)):
            raise ValueError("market identity disagrees with catalog")
        check_int("roll_seconds", self.roll_seconds, 0, market.roll_seconds)
        check_int("cycle", self.cycle, 0, 2**32 - 1)
        if not market.roll_seconds and self.cycle:
            raise ValueError("only rolling markets have contract cycles")
        if type(self.pending_open) is not bool or type(self.pending_dividend) is not bool:
            raise ValueError("pending flags must be booleans")
        if self.certified is not None:
            if not isinstance(self.certified, tuple) or len(self.certified) != 3:
                raise ValueError("certified anchor must be (i_fund, roll_seconds, cycle)")
            fund, seconds, cert_cycle = self.certified
            check_int("certified funding", fund, -MAX_FUND, MAX_FUND)
            check_int("certified roll_seconds", seconds, 0, market.roll_seconds)
            check_int("certified cycle", cert_cycle, 0, 2**32 - 1)
            if not market.roll_seconds and cert_cycle:
                raise ValueError("only rolling markets have certified contract cycles")
        if market.category != "Equity" and self.sigma.factor != 1:
            raise ValueError("only equities have corporate adjustments")

    @classmethod
    def halted_futures(cls, descriptor):
        """Bootstrap when a floor breach precedes the first good print."""
        check_int("market_id", descriptor.market_id, 0, len(CATALOG) - 1)
        if not CATALOG[descriptor.market_id].roll_seconds:
            raise ValueError("expected a futures market")
        return cls(descriptor.leaf(PRICE_FLOOR, PRICE_FLOOR, 0, SESSION_OPEN | FEED_HALTED))

    def advance(self, step, flags, *, price=None, futures=None, open_seconds=None,
                premium_e8=0, samples=(), split=None, dividend=None, delisted=False,
                cert=None, committee=(), chain_id=None, epoch=None, market_ids=(),
                cycle=None):
        """Supply the first eleven marks and the final spot or futures observation.

        open_seconds is cumulative open-session progress in the committed cycle.
        A missing certificate holds the last certified funding, weight and cycle.
        """
        check_step(step)
        check_int("flags", flags, 0, SESSION_OPEN | FEED_HALTED)
        mid = self.leaf.market_id
        market = CATALOG[mid]
        next_cycle = self.cycle if cycle is None else cycle
        check_int("cycle", next_cycle, 0, 2**32 - 1)
        if not market.roll_seconds and next_cycle:
            raise ValueError("only rolling markets have contract cycles")
        sigma = self.sigma
        session_opening = not (self.leaf.flags & SESSION_OPEN) and bool(flags & SESSION_OPEN)
        if delisted:
            sigma = replace(sigma, terminal=True)
        if split is not None or dividend is not None:
            if market.category != "Equity" or not session_opening:
                raise ValueError("corporate actions require an equity session open")
            if split is not None:
                sigma = sigma.split(*split)
            if dividend is not None:
                sigma = sigma.dividend(*dividend)
        if sigma.terminal:
            flags |= FEED_HALTED
        if flags == SESSION_OPEN and market.roll_seconds:
            if futures is None or len(futures) != 2:
                raise ValueError("two futures legs required")
            if min(_integer(futures[0]), _integer(futures[1])) <= PRICE_FLOOR:
                flags |= FEED_HALTED
        anchor = None
        held_anchor = None
        certified = self.certified
        if cert is not None:
            cert_step = getattr(getattr(cert, "checkpoint", None), "step", None)
            if type(cert_step) is not int or cert_step > step - 60:
                raise ValueError("invalid quorum step certificate")
            if cert_step == step - 60:
                anchor = cert.anchor_for(mid, committee=committee, chain_id=chain_id,
                                         epoch=epoch, next_step=step, market_ids=market_ids)
                certified = (anchor.i_fund, anchor.roll_seconds, anchor.cycle)
            else:
                if not cert.verify(committee, chain_id=chain_id, epoch=epoch,
                                   step=cert_step, market_ids=market_ids):
                    raise ValueError("invalid quorum step certificate")
                held_anchor = next((a for a in cert.checkpoint.anchors if a.market_id == mid), None)
                if held_anchor is None:
                    raise ValueError("market missing from checkpoint")
                certified = (held_anchor.i_fund, held_anchor.roll_seconds, held_anchor.cycle)
        cert_anchor = anchor if anchor is not None else held_anchor
        if cycle is None and held_anchor is not None and held_anchor.cycle > self.cycle:
            next_cycle = held_anchor.cycle
        if flags != SESSION_OPEN:
            if anchor is not None:
                if cycle is not None and cycle != anchor.cycle:
                    raise ValueError("invalid contract cycle transition")
                kept_cycle = anchor.cycle
            elif held_anchor is not None:
                handoff_held = ((self.cycle == held_anchor.cycle + 1
                                 or cycle == held_anchor.cycle + 1)
                                and held_anchor.roll_seconds == ROLL_SECONDS)
                expected_cycle = held_anchor.cycle + 1 if handoff_held else held_anchor.cycle
                if cycle is not None and cycle != expected_cycle:
                    raise ValueError("invalid contract cycle transition")
                kept_cycle = expected_cycle
            else:
                if next_cycle != self.cycle:
                    raise ValueError("invalid contract cycle transition without certificate")
                kept_cycle = self.cycle
            if flags & SESSION_OPEN:
                next_pending_open = (self.pending_open or session_opening) and not sigma.terminal
                next_pending_dividend = (self.pending_dividend or (dividend is not None)) and not sigma.terminal
            else:
                next_pending_open = False
                next_pending_dividend = self.pending_dividend and not sigma.terminal
            kept_premium = self.premium_e8 if cert_anchor is None else cert_anchor.premium_e8
            return replace(self, leaf=replace(self.leaf, flags=flags),
                           premium_e8=kept_premium, sigma=sigma,
                           certified=certified, cycle=kept_cycle,
                           pending_open=next_pending_open,
                           pending_dividend=next_pending_dividend)

        fund, held_seconds, held_cycle = certified or (self.leaf.i_fund, self.roll_seconds, self.cycle)
        seconds = held_seconds
        delta_roll = 0
        if market.roll_seconds:
            if anchor is not None:
                seconds = _clamp(open_seconds, 0, ROLL_SECONDS)
                delta_roll = roll_delta(anchor, seconds, cycle=next_cycle)
            elif next_cycle == held_cycle:
                seconds = held_seconds
            elif (next_cycle == held_cycle + 1 and held_seconds == ROLL_SECONDS
                  and (held_anchor is not None or next_cycle == self.cycle)):
                seconds = 0
            else:
                raise ValueError("invalid contract cycle transition without certificate")
            index = futures_index(*futures, seconds)
        else:
            check_int("price", price, 1, MAX_PRICE)
            index = sigma.index(price)
        effective_opening = session_opening or self.pending_open
        dividend_open = (dividend is not None) or self.pending_dividend
        premium = 0 if effective_opening else premium_e8
        mark = mark_price(index, premium)
        if effective_opening:
            twap = mark
        else:
            twap = twap60((*samples, (step, mark)), step)
        if dividend_open:
            fund = self.leaf.i_fund
        elif anchor is not None:
            fund += base_funding(index, premium) + delta_roll * Q32
        leaf = replace(self.leaf, mark=mark, twap60=twap, i_fund=fund, flags=flags)
        return MarketState(leaf, seconds, premium, sigma, certified,
                           cycle=next_cycle, pending_open=False, pending_dividend=False)
