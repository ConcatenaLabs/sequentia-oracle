# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Assemble 5-of-7 bundles and step certificates, and find equivocations.

Neither class holds a key. Signer indices run from 1 to 7 in committee order.
"""

from dataclasses import dataclass

from . import attestation as A
from .perp_format3 import (AttestationV3, MarketLeaf, check_bytes, check_int, check_key,
                           median_leaf, verify_proof)
from .perp_quorum import (COMMITTEE_SIZE, THRESHOLD, Checkpoint, QuorumStepCert, check_step,
                          committee_digest)

DELTA_SYNC = 120


@dataclass(frozen=True)
class Observation:
    """One authenticated root and its (leaf, proof) openings in market order."""
    attestation: AttestationV3
    openings: tuple


@dataclass(frozen=True)
class Bundle:
    """Five observations in ascending signer order and their medians."""
    indices: tuple[int, ...]
    observations: tuple[Observation, ...]
    medians: tuple[MarketLeaf, ...]

    def beacon_slots(self):
        """(signer index, beacon program, input k, output 2k) for each co-spend."""
        return tuple((r, obs.attestation.beacon, k, 2 * k) for k, (r, obs)
                     in enumerate(zip(self.indices, self.observations), start=1))


class QuorumCoordinator:
    def __init__(self, committee, descriptors, *, chain_id, epoch):
        """`descriptors` are the trusted catalog entries of every market served,
        in market order. Checkpoints must cover exactly these markets."""
        self.committee = tuple(committee)
        self.committee_hash = committee_digest(self.committee)
        self.descriptors = tuple(descriptors)
        self.market_ids = tuple(d.market_id for d in self.descriptors)
        if not self.market_ids or any(a >= b for a, b in zip(self.market_ids, self.market_ids[1:])):
            raise ValueError("descriptors must have strictly increasing market ids")
        check_bytes("chain_id", chain_id)
        check_int("epoch", epoch, 0, 2**64 - 1)
        self.chain_id = chain_id
        self.epoch = epoch
        self.step = None
        self.certified = None
        self._certs = {}
        self._observations = {}
        self._votes = {}

    # ------------------------------------------------------------ bundles

    def observe(self, index, attestation, openings, *, beacon):
        """Authenticate and keep a signer's newest observation.

        `beacon` is the signer's live program, read from the chain. `openings`
        maps every served market id to its (leaf, proof)."""
        check_int("signer index", index, 1, COMMITTEE_SIZE)
        if not isinstance(attestation, AttestationV3):
            raise ValueError("expected a format-3 attestation")
        check_bytes("beacon", beacon)
        if not isinstance(openings, dict) or set(openings) != set(self.market_ids):
            raise ValueError("expected one opening for every served market")
        ordered = tuple(openings[mid] for mid in self.market_ids)
        for descriptor, opening in zip(self.descriptors, ordered):
            if (not isinstance(opening, tuple) or len(opening) != 2
                    or not isinstance(opening[0], MarketLeaf)
                    or not opening[0].matches(descriptor)
                    or not verify_proof(*opening, attestation.markets_root)):
                raise ValueError(f"invalid opening for market {descriptor.market_id}")
        prior = self._observations.get(index)
        last = None if prior is None else prior.attestation.seq_no
        if not attestation.verify(self.committee[index - 1], last_seq_no=last, beacon=beacon):
            raise ValueError("wrong signer, beacon or signature, or a stale sequence")
        self._observations[index] = Observation(attestation, ordered)

    def bundle(self, indices, *, time_floor):
        """Build from exactly these signers, or refuse."""
        check_int("time_floor", time_floor, 0, 2**32 - 1)
        indices = tuple(indices)
        if len(indices) != THRESHOLD:
            raise ValueError("expected five signer indices")
        for index in indices:
            check_int("signer index", index, 1, COMMITTEE_SIZE)
        if any(a >= b for a, b in zip(indices, indices[1:])):
            raise ValueError("signer indices must be strictly ascending")
        missing = [r for r in indices if r not in self._observations]
        if missing:
            raise ValueError(f"no observation from signers {missing}")
        chosen = tuple(self._observations[r] for r in indices)
        times = [obs.attestation.time for obs in chosen]
        if min(times) < time_floor:
            raise ValueError("an observation is older than the time floor")
        # The extremes bound every pair.
        if max(times) - min(times) > DELTA_SYNC:
            raise ValueError("observations are more than 120 seconds apart")
        medians = tuple(median_leaf([leaf for leaf, _ in column])
                        for column in zip(*(obs.openings for obs in chosen)))
        return Bundle(indices, chosen, medians)

    def assemble(self, *, time_floor):
        """Bundle the freshest five that agree in time, or return None.

        Trying every signer's time as the newest keeps one far-future timestamp
        from hiding an honest quorum behind it."""
        check_int("time_floor", time_floor, 0, 2**32 - 1)
        ranked = sorted((-obs.attestation.time, r) for r, obs in self._observations.items()
                        if obs.attestation.time >= time_floor)
        for start in range(len(ranked) - THRESHOLD + 1):
            group = ranked[start:start + THRESHOLD]
            if group[-1][0] - group[0][0] <= DELTA_SYNC:
                return self.bundle(sorted(r for _, r in group), time_floor=time_floor)
        return None

    # --------------------------------------------------- step certificates

    def begin_step(self, step):
        """Collect votes for the checkpoint at minute `step`, which certifies
        the anchor for step + 60. An unfinished earlier step is abandoned and
        the last certificate stands."""
        check_step(step)
        if self.step is not None and step <= self.step:
            raise ValueError("steps must be strictly increasing")
        self.step = step
        self._votes = {}

    def submit_vote(self, checkpoint, vote):
        """Count one vote, as returned by Checkpoint.sign.

        Returns the certificate once this checkpoint has a quorum, else None.
        A signer's second proposal is refused. Different signers' proposals are
        tallied apart, so a faulty first proposal cannot block the honest one."""
        if not isinstance(checkpoint, Checkpoint):
            raise ValueError("expected a checkpoint")
        if self.step is None or checkpoint.step != self.step:
            raise ValueError("the checkpoint is not for the open step")
        if (checkpoint.chain_id != self.chain_id or checkpoint.epoch != self.epoch
                or checkpoint.committee_hash != self.committee_hash
                or tuple(a.market_id for a in checkpoint.anchors) != self.market_ids):
            raise ValueError("the checkpoint belongs to another context")
        key, signature = _check_vote(vote)
        if key not in self.committee:
            raise ValueError("the voter is not in the committee")
        if not A.schnorr_verify(key, checkpoint.digest(), signature):
            raise ValueError("invalid vote signature")
        prior = self._votes.get(key)
        if prior is not None and prior[0] != checkpoint:
            raise ValueError("the signer already voted for another checkpoint at this step")
        self._votes.setdefault(key, (checkpoint, signature))
        if self.cert_for(self.step + 60) is None:
            votes = tuple(sorted((k, sig) for k, (cp, sig) in self._votes.items()
                                 if cp == checkpoint))
            if len(votes) < THRESHOLD:
                return None
            cert = QuorumStepCert(checkpoint, votes)
            if not cert.verify(self.committee, chain_id=self.chain_id, epoch=self.epoch,
                               step=self.step, market_ids=self.market_ids):
                raise ValueError("invalid quorum step certificate")
            self.certified = cert
            self._certs[cert.checkpoint.step] = cert
        existing = self._certs.get(self.step)
        return existing if existing is not None and existing.checkpoint == checkpoint else None

    def cert_for(self, next_step):
        """The `cert` argument of MarketState.advance at `next_step`: None, which
        means hold, unless the minute just before it is the one certified."""
        check_step(next_step)
        return self._certs.get(next_step - 60)


def _check_vote(vote):
    if not isinstance(vote, tuple) or len(vote) != 2:
        raise ValueError("a vote is a (key, signature) tuple")
    check_bytes("vote key", vote[0])
    check_bytes("vote signature", vote[1], 64)
    return vote


# ------------------------------------------------------------ equivocations

ROOT = "format3-root"
STEP = "quorum-step"
PRICE = "format2-price"


def _read(kind, key, message):
    """(digest, time, slots) of a message. Each slot maps to the one claim the
    signer may make there; two claims in one slot are an equivocation."""
    if kind == STEP:
        cp = Checkpoint.decode(message)
        slot = ("t_prev", cp.chain_id, cp.committee_hash, cp.epoch, cp.step)
        return cp.digest(), cp.step, {slot: message}
    if kind == ROOT:
        att = AttestationV3.decode(message)
        slots = {("time", att.time): message, ("seq_no", att.seq_no): (att.markets_root, att.beacon)}
    elif kind == PRICE:
        att = A.AttestationV2.decode(message)
        slots = {("price", att.base, att.quote, att.precision, att.time): att.price}
    else:
        raise ValueError("unknown equivocation kind")
    if att.key != key:
        raise ValueError("the message names another key")
    return att.digest(), att.time, slots


@dataclass(frozen=True)
class Equivocation:
    """Two signed messages by `key` that claim different things in one slot.

    `first` and `second` are (message, signature) bytes in the order seen, so
    the evidence stands alone: verify() needs nothing but the bonded key."""
    kind: str
    key: bytes
    slot: tuple
    first: tuple[bytes, bytes]
    second: tuple[bytes, bytes]

    def verify(self):
        try:
            check_key(self.key)
            claims = []
            for message, signature in (self.first, self.second):
                check_bytes("signature", signature, 64)
                digest, _, slots = _read(self.kind, self.key, message)
                if self.slot not in slots or not A.schnorr_verify(self.key, digest, signature):
                    return False
                claims.append(slots[self.slot])
            return claims[0] != claims[1]
        except (ValueError, TypeError):
            return False

    @property
    def bond_slashable(self):
        """Whether the bond covenant accepts the pair. Its format-3 leaf needs two
        different roots; one root under two sequences or beacons is a fault that
        it cannot slash."""
        return self.kind != ROOT or (AttestationV3.decode(self.first[0]).markets_root
                                     != AttestationV3.decode(self.second[0]).markets_root)


class EquivocationDetector:
    """Index signed messages of the bonded keys and report each conflict once.

    The observe methods raise ValueError for a stranger's or a badly signed
    message, and return None for a repeated or compatible one. Signatures are
    not compared: signing the same message twice is no fault."""

    def __init__(self, signers):
        self.signers = frozenset(signers)
        if not self.signers:
            raise ValueError("expected at least one bonded key")
        for key in self.signers:
            check_key(key)
        self._messages = {}
        self._first = {}

    def observe_root(self, attestation):
        if not isinstance(attestation, AttestationV3):
            raise ValueError("expected a format-3 attestation")
        return self._observe(ROOT, attestation.key, attestation.message(), attestation.signature)

    def observe_vote(self, checkpoint, vote):
        if not isinstance(checkpoint, Checkpoint):
            raise ValueError("expected a checkpoint")
        key, signature = _check_vote(vote)
        return self._observe(STEP, key, checkpoint.message(), signature)

    def observe_price(self, attestation):
        if not isinstance(attestation, A.AttestationV2):
            raise ValueError("expected a format-2 attestation")
        return self._observe(PRICE, attestation.key, attestation.message(), attestation.signature)

    def _observe(self, kind, key, message, signature):
        if key not in self.signers:
            raise ValueError("the signer is not tracked")
        digest, time, slots = _read(kind, key, message)
        if not A.schnorr_verify(key, digest, signature):
            raise ValueError("invalid signature")
        if (kind, key, message) in self._messages:
            return None
        self._messages[kind, key, message] = (time, signature)
        found = []
        for slot, claim in slots.items():
            # Any two differing claims include one that differs from the first,
            # so the first message of a slot is the only one to compare with.
            _, first_claim, first = self._first.setdefault(
                (kind, key, slot), (time, claim, (message, signature)))
            if first_claim != claim:
                found.append(Equivocation(kind, key, slot, first, (message, signature)))
        if not found:
            return None
        evidence = next((e for e in found if e.bond_slashable), found[0])
        if not evidence.verify():
            raise ValueError("equivocation evidence failed its own check")
        return evidence

    def forget_before(self, time):
        """Drop messages observed for times before `time`, to bound memory."""
        check_int("time", time, 0, 2**32 - 1)
        kept = {k: v for k, v in self._messages.items() if v[0] >= time}
        self._messages = kept
        rebuilt = {}
        for (kind, key, message), (msg_time, sig) in sorted(kept.items(), key=lambda kv: kv[1][0]):
            _, _, slots = _read(kind, key, message)
            for slot, claim in slots.items():
                rebuilt.setdefault((kind, key, slot), (msg_time, claim, (message, sig)))
        self._first = rebuilt
