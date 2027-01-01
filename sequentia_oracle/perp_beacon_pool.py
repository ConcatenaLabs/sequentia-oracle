# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""One signer's parallel one-atom beacon coins: leases and staggered rotation.

The pool is bookkeeping only. It holds no key, reads no chain and broadcasts
nothing: the caller reports what confirmed. A coin is

    ACTIVE     free to lease
    LEASED     reserved for one co-spend until released, committed or due
    ROTATING   handed to the caller to move to a new program
    SPENT      gone, and never accepted back while retained; drop_spent() forgets
               spent records once buried too deep to be reported again

A co-spend at input k recreates the coin at output 2k under the same program,
so the successor keeps its predecessor's rotation time. Otherwise anyone could
postpone a rotation by recreating the coin, which needs no key.
"""

from dataclasses import dataclass, replace

from .attestation import NO_BEACON
from .perp_format3 import check_bytes, check_int

MIN_POOL = 64
TAU_ROT = 180
BATCHES = 6
QUORUM_INPUTS = 5

ACTIVE = "ACTIVE"
LEASED = "LEASED"
ROTATING = "ROTATING"
SPENT = "SPENT"


class PoolExhausted(ValueError):
    """No free coin sits at the attested beacon program."""


def check_outpoint(outpoint):
    """(txid, vout), with the txid in the hex form an RPC prints."""
    if not isinstance(outpoint, tuple) or len(outpoint) != 2:
        raise ValueError("an outpoint is a (txid, vout) tuple")
    txid, vout = outpoint
    if not isinstance(txid, str) or len(txid) != 64 or set(txid) - set("0123456789abcdef"):
        raise ValueError("a txid is 64 lower case hex digits")
    check_int("vout", vout, 0, 2**32 - 1)


def check_program(program):
    check_bytes("program", program)
    if program == NO_BEACON:
        raise ValueError("a pool coin needs a live beacon program")


@dataclass(frozen=True)
class BeaconCoin:
    outpoint: tuple[str, int]
    program: bytes
    batch: int
    due: int
    state: str = ACTIVE


@dataclass(frozen=True)
class Lease:
    """A coin reserved at one input. It lapses when the coin's rotation begins,
    which is never before `expires`."""
    serial: int
    outpoint: tuple[str, int]
    program: bytes
    input_index: int
    expires: int

    @property
    def output_index(self):
        return 2 * self.input_index


class BeaconPool:
    def __init__(self, coins, start, *, batches=BATCHES, tau_rot=TAU_ROT, min_size=MIN_POOL):
        """`coins` are (txid, vout, program). Coins join batches round robin in
        outpoint order, and batch b first rotates at start + tau_rot*(b+1)/batches."""
        check_int("start", start, 0, 2**32 - 1)
        check_int("min_size", min_size, 1, 2**32 - 1)
        check_int("tau_rot", tau_rot, 2, 2**32 - 1)
        programs = {}
        for txid, vout, program in coins:
            check_outpoint((txid, vout))
            check_program(program)
            if (txid, vout) in programs:
                raise ValueError("duplicate beacon outpoint")
            programs[txid, vout] = program
        if len(programs) < min_size:
            raise ValueError(f"the pool needs at least {min_size} coins, not {len(programs)}")
        # Distinct offsets need one second per batch, and no batch may be empty.
        check_int("batches", batches, 2, min(tau_rot, len(programs)))
        self.tau_rot = tau_rot
        self._coins = {}
        for i, outpoint in enumerate(sorted(programs)):
            batch = i % batches
            due = start + tau_rot * (batch + 1) // batches
            check_int("due", due, 0, 2**32 - 1)
            self._coins[outpoint] = BeaconCoin(outpoint, programs[outpoint], batch, due)
        self._leases = {}
        self._retired = set()
        self._serial = 0

    def coins(self, state=None):
        """Coins in outpoint order, optionally in one state."""
        return tuple(c for _, c in sorted(self._coins.items()) if state in (None, c.state))

    def coin(self, outpoint):
        if outpoint not in self._coins:
            raise ValueError("unknown beacon outpoint")
        return self._coins[outpoint]

    # ------------------------------------------------------------- leases

    def lease(self, program, input_index, now):
        """Reserve one coin at the attested program for input 1 through 5.

        The choice is the coin whose rotation is furthest away, then the lowest
        outpoint, so equal pools given equal calls reserve equal coins."""
        check_program(program)
        check_int("input_index", input_index, 1, QUORUM_INPUTS)
        check_int("now", now, 0, 2**32 - 1)
        free = [c for c in self._coins.values()
                if c.state == ACTIVE and c.program == program and c.due > now]
        if not free:
            raise PoolExhausted("no free beacon coin at this program")
        coin = min(free, key=lambda c: (-c.due, c.outpoint))
        self._serial += 1
        lease = Lease(self._serial, coin.outpoint, program, input_index, coin.due)
        self._coins[coin.outpoint] = replace(coin, state=LEASED)
        self._leases[coin.outpoint] = lease
        return lease

    def _check_lease(self, lease):
        if not isinstance(lease, Lease) or self._leases.get(lease.outpoint) != lease:
            raise ValueError("the lease is not live")

    def release(self, lease):
        """Return an unused coin. Call this only if its co-spend cannot confirm."""
        self._check_lease(lease)
        del self._leases[lease.outpoint]
        self._coins[lease.outpoint] = replace(self._coins[lease.outpoint], state=ACTIVE)

    def commit(self, lease, txid):
        """The leased co-spend confirmed in `txid`. Returns the recreated coin."""
        self._check_lease(lease)
        return self.recreated(lease.outpoint, txid, lease.input_index)

    def recreated(self, outpoint, txid, input_index):
        """Any confirmed recreate spend, leased here or not. It ends a lease or
        an unfinished rotation of the coin it spent."""
        coin = self.coin(outpoint)
        if coin.state == SPENT:
            raise ValueError("the beacon coin is already spent")
        return self._succeed(coin, txid, input_index)

    def _succeed(self, coin, txid, input_index, **changes):
        check_int("input_index", input_index, 0, 2**31 - 1)
        outpoint = (txid, 2 * input_index)
        check_outpoint(outpoint)
        if outpoint in self._coins:
            raise ValueError("the successor outpoint is already known")
        self._leases.pop(coin.outpoint, None)
        self._coins[coin.outpoint] = replace(coin, state=SPENT)
        self._coins[outpoint] = replace(coin, outpoint=outpoint, state=ACTIVE, **changes)
        return self._coins[outpoint]

    # ----------------------------------------------------------- rotation

    def due(self, now):
        """Coins whose rotation time has come, oldest first, leased ones included:
        an abandoned lease must not keep an old program alive."""
        check_int("now", now, 0, 2**32 - 1)
        return tuple(sorted((c for c in self._coins.values()
                             if c.state in (ACTIVE, LEASED) and c.due <= now),
                            key=lambda c: (c.due, c.batch, c.outpoint)))

    def begin_rotation(self, now):
        """Mark the longest overdue batch ROTATING and return its coins.

        Each call takes one batch, so after an outage the caller decides how
        many batches to have in flight. Leases on the returned coins end."""
        due = self.due(now)
        picked = tuple(replace(c, state=ROTATING) for c in due if c.batch == due[0].batch)
        for coin in picked:
            self._leases.pop(coin.outpoint, None)
            self._coins[coin.outpoint] = coin
        return picked

    def _rotating(self, outpoint):
        coin = self.coin(outpoint)
        if coin.state != ROTATING:
            raise ValueError("the beacon coin is not rotating")
        return coin

    def abort_rotation(self, outpoint):
        """The rotation cannot confirm. The coin is active and still due."""
        self._coins[outpoint] = replace(self._rotating(outpoint), state=ACTIVE)

    def rotated(self, outpoint, txid, input_index, program, now):
        """The rotation confirmed. The next one falls on the batch's own grid,
        so late confirmations never pull two batches together."""
        coin = self._rotating(outpoint)
        check_program(program)
        check_int("now", now, coin.due, 2**32 - 1)
        if program == coin.program or program in self._retired:
            raise ValueError("a rotation moves the beacon to a new program")
        due = coin.due + self.tau_rot * ((now - coin.due) // self.tau_rot + 1)
        check_int("due", due, 0, 2**32 - 1)
        successor = self._succeed(coin, txid, input_index, program=program, due=due)
        self._retired.add(coin.program)
        return successor

    def drop_spent(self):
        """Forget spent coins once they are buried too deep to be reported again."""
        self._coins = {o: c for o, c in self._coins.items() if c.state != SPENT}
