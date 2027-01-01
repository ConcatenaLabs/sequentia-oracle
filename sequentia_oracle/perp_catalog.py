# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Launch markets in Merkle index order. SEQ uses the chain's issued asset id."""

from dataclasses import dataclass
from fractions import Fraction
from struct import Struct

from . import attestation as A
from .perp_format3 import MarketLeaf, check_bytes, check_int, check_market

CRYPTO_24_7 = 0
SESSION_TRADFI = 1
SESSION_ROLL_COMMODITY = 2
ROLL_SECONDS = 432_000
USD = A.unit_id("USD")
_DESCRIPTOR = Struct("<H32s32sBHHHHB")


@dataclass(frozen=True)
class Descriptor:
    market_id: int
    base: bytes
    quote: bytes
    decimals: int
    imr_bps: int
    mmr_bps: int
    liq_pen_bps: int
    beta_closed_bps: int
    regime_class: int

    def __post_init__(self):
        check_market(self.market_id, self.base, self.quote, self.decimals)
        if self.quote != USD:
            raise ValueError("the catalog quotes in USD")
        check_int("imr_bps", self.imr_bps, 3, 5000)
        check_int("mmr_bps", self.mmr_bps, 2, self.imr_bps - 1)
        check_int("liq_pen_bps", self.liq_pen_bps, 1, self.mmr_bps - 1)
        check_int("beta_closed_bps", self.beta_closed_bps, 0, 65535)
        check_int("regime_class", self.regime_class, 0, 2)

    def message(self):
        return _DESCRIPTOR.pack(self.market_id, self.base, self.quote, self.decimals,
                                self.imr_bps, self.mmr_bps, self.liq_pen_bps,
                                self.beta_closed_bps, self.regime_class)

    @classmethod
    def decode(cls, data):
        check_bytes("descriptor", data, _DESCRIPTOR.size)
        return cls(*_DESCRIPTOR.unpack(data))

    def preimage(self):
        return b"\x00" + self.message()

    def leaf(self, mark, twap60, i_fund, flags):
        return MarketLeaf(self.market_id, self.base, self.quote, mark, twap60, i_fund,
                          self.decimals, flags)


@dataclass(frozen=True)
class Market:
    market_id: int
    symbol: str
    unit: str | None
    category: str
    decimals: int
    max_leverage: int
    imr_bps: int
    mmr_bps: int
    liq_pen_bps: int
    beta_closed_bps: int
    regime_class: int

    # Oracle price and position granularity, in USD and whole contracts.
    tick = Fraction(1, 10**8)

    @property
    def lot(self):
        return Fraction(1, 10**self.decimals)

    @property
    def roll_seconds(self):
        return ROLL_SECONDS if self.regime_class == SESSION_ROLL_COMMODITY else 0

    def descriptor(self, seq_asset):
        base = seq_asset if self.unit is None else A.tagged_hash(A.UNIT_TAG, self.unit.encode("ascii"))
        return Descriptor(self.market_id, base, USD, self.decimals, self.imr_bps, self.mmr_bps,
                          self.liq_pen_bps, self.beta_closed_bps, self.regime_class)


# Leverage is approximate for IMR 667. The descriptor commits the exact bps.
CATALOG = (
    Market(0, "BTC-USD", "BTC", "Crypto", 8, 40, 250, 125, 50, 0, CRYPTO_24_7),
    Market(1, "ETH-USD", "CRYPTO:ETH:v1", "Crypto", 8, 25, 400, 200, 60, 0, CRYPTO_24_7),
    Market(2, "SOL-USD", "CRYPTO:SOL:v1", "Crypto", 6, 20, 500, 250, 75, 0, CRYPTO_24_7),
    Market(3, "SEQ-USD", None, "Crypto", 8, 10, 1000, 500, 100, 0, CRYPTO_24_7),
    Market(4, "XRP-USD", "CRYPTO:XRP:v1", "Crypto", 6, 20, 500, 250, 75, 0, CRYPTO_24_7),
    Market(5, "HYPE-USD", "CRYPTO:HYPE:v1", "Crypto", 6, 10, 1000, 500, 100, 0, CRYPTO_24_7),
    Market(6, "ZEC-USD", "CRYPTO:ZEC:v1", "Crypto", 8, 10, 1000, 500, 100, 0, CRYPTO_24_7),
    Market(7, "DOGE-USD", "CRYPTO:DOGE:v1", "Crypto", 4, 10, 1000, 500, 100, 0, CRYPTO_24_7),
    Market(8, "NVDA-USD", "EQ:NVDA:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(9, "TSLA-USD", "EQ:TSLA:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(10, "MSTR-USD", "EQ:MSTR:v1", "Equity", 6, 15, 667, 333, 90, 500, SESSION_TRADFI),
    Market(11, "AAPL-USD", "EQ:AAPL:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(12, "AMZN-USD", "EQ:AMZN:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(13, "GOOGL-USD", "EQ:GOOGL:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(14, "META-USD", "EQ:META:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(15, "MSFT-USD", "EQ:MSFT:v1", "Equity", 6, 20, 500, 250, 75, 500, SESSION_TRADFI),
    Market(16, "COIN-USD", "EQ:COIN:v1", "Equity", 6, 15, 667, 333, 90, 500, SESSION_TRADFI),
    Market(17, "HOOD-USD", "EQ:HOOD:v1", "Equity", 6, 15, 667, 333, 90, 500, SESSION_TRADFI),
    Market(18, "SP500-USD", "IDX:SP500:v1", "Index", 6, 40, 250, 125, 50, 300, SESSION_TRADFI),
    Market(19, "US100-USD", "IDX:US100:v1", "Index", 6, 40, 250, 125, 50, 300, SESSION_TRADFI),
    Market(20, "XAU-USD", "COM:XAU:v1", "Metal", 6, 25, 400, 200, 60, 300, SESSION_TRADFI),
    Market(21, "XAG-USD", "COM:XAG:v1", "Metal", 6, 20, 500, 250, 75, 300, SESSION_TRADFI),
    Market(22, "WTI-USD", "COM:WTI:v1", "Energy", 6, 20, 500, 250, 75, 300, SESSION_ROLL_COMMODITY),
    Market(23, "BRENT-USD", "COM:BRENT:v1", "Energy", 6, 20, 500, 250, 75, 300, SESSION_ROLL_COMMODITY),
    Market(24, "COPPER-USD", "COM:COPPER:v1", "Metal", 6, 15, 667, 333, 90, 300, SESSION_ROLL_COMMODITY),
)


def descriptors(seq_asset):
    """Pass the 32-byte SEQ asset id in internal byte order."""
    return tuple(m.descriptor(seq_asset) for m in CATALOG)
