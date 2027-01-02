# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""One signed checkpoint across markets per UTC minute. See doc/format.md."""

from dataclasses import dataclass, replace
from hashlib import sha256
from struct import Struct

from . import attestation as A
from .perp_catalog import CATALOG
from .perp_format3 import MAX_FUND, MIN_TIME, check_bytes, check_int, check_key

TAG = "Sequentia/oracle/perp-qc"
PROPOSAL_TAG = "Sequentia/oracle/perp-proposal"
THRESHOLD = 5
COMMITTEE_SIZE = 7
_HEADER = Struct("<32s32sQIH")
_PROPOSAL_HEAD = Struct("<32s32sQ")
_ROW = Struct("<H16sqqqII")
_CERT_LEN = Struct("<I")
_VOTE_LEN = 32 + 64


def committee_digest(committee):
    """Canonical SHA-256 commitment to the ordered seven-key committee."""
    keys = tuple(committee)
    if len(keys) != COMMITTEE_SIZE or len(set(keys)) != COMMITTEE_SIZE:
        raise ValueError("expected seven distinct committee keys")
    for key in keys:
        check_key(key)
    return sha256(b"".join(keys)).digest()


def check_step(time):
    check_int("time", time, MIN_TIME, 2**32 - 1)
    if time % 60:
        raise ValueError("expected a UTC minute boundary")


def slot_leader(step, rank=0, *, epoch=0):
    """Deterministic 1-based signer index for `step` at fallback `rank` (0..6)."""
    check_step(step)
    check_int("rank", rank, 0, COMMITTEE_SIZE - 1)
    check_int("epoch", epoch, 0, 2**64 - 1)
    return ((step // 60 + epoch + rank) % COMMITTEE_SIZE) + 1


def leader_order(step, *, epoch=0):
    """All seven 1-based signer indices in deterministic proposal priority order."""
    return tuple(slot_leader(step, rank, epoch=epoch) for rank in range(COMMITTEE_SIZE))


def proposal_rank(index, step, *, epoch=0):
    """Fallback rank (0..6) of 1-based signer `index` at `step`."""
    check_step(step)
    check_int("signer index", index, 1, COMMITTEE_SIZE)
    check_int("epoch", epoch, 0, 2**64 - 1)
    return (index - 1 - (step // 60 + epoch)) % COMMITTEE_SIZE


@dataclass(frozen=True)
class Anchor:
    """The rational weight has the fixed denominator ROLL_SECONDS."""
    market_id: int
    i_fund: int
    f1: int = 0
    f2: int = 0
    premium_e8: int = 0
    roll_seconds: int = 0
    cycle: int = 0

    def __post_init__(self):
        check_int("market_id", self.market_id, 0, len(CATALOG) - 1)
        check_int("i_fund", self.i_fund, -MAX_FUND, MAX_FUND)
        for field in ("f1", "f2", "premium_e8"):
            check_int(field, getattr(self, field), -(2**63), 2**63 - 1)
        check_int("roll_seconds", self.roll_seconds, 0, CATALOG[self.market_id].roll_seconds)
        check_int("cycle", self.cycle, 0, 2**32 - 1)
        if not CATALOG[self.market_id].roll_seconds and (self.f1 or self.f2 or self.cycle):
            raise ValueError("only rolling markets have futures legs or contract cycles")

    def message(self):
        return _ROW.pack(self.market_id, self.i_fund.to_bytes(16, "little", signed=True),
                         self.f1, self.f2, self.premium_e8, self.roll_seconds, self.cycle)


@dataclass(frozen=True)
class Checkpoint:
    chain_id: bytes
    committee_hash: bytes
    epoch: int
    step: int
    anchors: tuple[Anchor, ...]

    def __post_init__(self):
        check_bytes("chain_id", self.chain_id)
        check_bytes("committee_hash", self.committee_hash)
        check_int("epoch", self.epoch, 0, 2**64 - 1)
        check_step(self.step)
        if not isinstance(self.anchors, tuple) or not 1 <= len(self.anchors) <= len(CATALOG):
            raise ValueError("expected a nonempty tuple of market anchors")
        previous = -1
        for anchor in self.anchors:
            if not isinstance(anchor, Anchor) or anchor.market_id <= previous:
                raise ValueError("market anchors must have strictly increasing ids")
            previous = anchor.market_id

    def message(self):
        return (_HEADER.pack(self.chain_id, self.committee_hash, self.epoch,
                             self.step, len(self.anchors))
                + b"".join(a.message() for a in self.anchors))

    @classmethod
    def decode(cls, data):
        if not isinstance(data, bytes) or len(data) < _HEADER.size:
            raise ValueError("missing checkpoint header")
        chain_id, committee_hash, epoch, step, count = _HEADER.unpack_from(data)
        if count > len(CATALOG) or len(data) != _HEADER.size + count * _ROW.size:
            raise ValueError("wrong checkpoint length")
        rows = _ROW.iter_unpack(data[_HEADER.size:])
        anchors = tuple(Anchor(mid, int.from_bytes(fund, "little", signed=True),
                               f1, f2, premium, seconds, cycle)
                        for mid, fund, f1, f2, premium, seconds, cycle in rows)
        return cls(chain_id, committee_hash, epoch, step, anchors)

    def digest(self):
        return A.tagged_hash(TAG, self.message())

    def sign(self, secret, aux=bytes(32)):
        """Return one vote. The signer must persist its choice before releasing it."""
        return A.xonly_pubkey(secret), A.schnorr_sign(secret, self.digest(), aux)


@dataclass(frozen=True)
class QuorumStepCert:
    checkpoint: Checkpoint
    votes: tuple[tuple[bytes, bytes], ...]

    def encode(self):
        """Canonical wire encoding with votes sorted strictly ascending by pubkey."""
        if not isinstance(self.checkpoint, Checkpoint) or not isinstance(self.votes, tuple):
            raise ValueError("invalid quorum step certificate")
        if not THRESHOLD <= len(self.votes) <= COMMITTEE_SIZE:
            raise ValueError("expected five to seven votes")
        seen = set()
        normalized = []
        for vote in self.votes:
            if not isinstance(vote, tuple) or len(vote) != 2:
                raise ValueError("invalid vote tuple")
            key, sig = vote
            check_bytes("vote key", key, 32)
            check_bytes("vote signature", sig, 64)
            if key in seen:
                raise ValueError("duplicate vote key")
            seen.add(key)
            normalized.append((key, sig))
        normalized.sort(key=lambda item: item[0])
        cp_msg = self.checkpoint.message()
        return (_CERT_LEN.pack(len(cp_msg)) + cp_msg + bytes([len(normalized)])
                + b"".join(key + sig for key, sig in normalized))

    @classmethod
    def decode(cls, data):
        """Decode a canonical QuorumStepCert, requiring strictly ascending vote keys."""
        if not isinstance(data, bytes) or len(data) < _CERT_LEN.size + 1:
            raise ValueError("missing certificate length")
        (cp_len,) = _CERT_LEN.unpack_from(data)
        votes_offset = _CERT_LEN.size + cp_len
        if len(data) < votes_offset + 1:
            raise ValueError("truncated checkpoint payload")
        checkpoint = Checkpoint.decode(data[_CERT_LEN.size:votes_offset])
        vote_count = data[votes_offset]
        if not THRESHOLD <= vote_count <= COMMITTEE_SIZE:
            raise ValueError("expected five to seven votes")
        if len(data) != votes_offset + 1 + vote_count * _VOTE_LEN:
            raise ValueError("wrong certificate length")
        votes = []
        prev_key = None
        pos = votes_offset + 1
        for _ in range(vote_count):
            key = data[pos:pos + 32]
            sig = data[pos + 32:pos + _VOTE_LEN]
            pos += _VOTE_LEN
            if prev_key is not None and key <= prev_key:
                raise ValueError("votes must be sorted strictly ascending by key")
            prev_key = key
            votes.append((key, sig))
        return cls(checkpoint, tuple(votes))

    def verify(self, committee, *, chain_id, epoch, step, market_ids):
        """Check every vote against seven independently pinned keys and exact context."""
        if not isinstance(self.checkpoint, Checkpoint) or not isinstance(self.votes, tuple):
            return False
        if not THRESHOLD <= len(self.votes) <= COMMITTEE_SIZE:
            return False
        try:
            check_bytes("chain_id", chain_id)
            check_int("epoch", epoch, 0, 2**64 - 1)
            check_step(step)
            ids = tuple(market_ids)
            for mid in ids:
                check_int("market_id", mid, 0, len(CATALOG) - 1)
            keys = tuple(committee)
            expected_committee = committee_digest(keys)
            if (self.checkpoint.chain_id != chain_id
                    or self.checkpoint.committee_hash != expected_committee
                    or self.checkpoint.epoch != epoch
                    or self.checkpoint.step != step
                    or tuple(a.market_id for a in self.checkpoint.anchors) != ids):
                return False
            digest = self.checkpoint.digest()
            seen = set()
            for key, signature in self.votes:
                if not isinstance(key, bytes) or key not in keys or key in seen:
                    return False
                if not isinstance(signature, bytes) or not A.schnorr_verify(key, digest, signature):
                    return False
                seen.add(key)
            return True
        except (ValueError, TypeError):
            return False

    def anchor_for(self, market_id, *, committee, chain_id, epoch, next_step, market_ids):
        """Only t[k-1] may authorize the step at t[k]."""
        check_step(next_step)
        check_int("market_id", market_id, 0, len(CATALOG) - 1)
        if not self.verify(committee, chain_id=chain_id, epoch=epoch,
                           step=next_step - 60, market_ids=market_ids):
            raise ValueError("invalid quorum step certificate")
        for anchor in self.checkpoint.anchors:
            if anchor.market_id == market_id:
                return anchor
        raise ValueError("market missing from checkpoint")


@dataclass(frozen=True)
class CheckpointProposal:
    proposer: bytes
    markets_root: bytes
    seq_no: int
    checkpoint: Checkpoint
    signature: bytes = b""

    def __post_init__(self):
        check_key(self.proposer)
        check_bytes("markets_root", self.markets_root)
        check_int("seq_no", self.seq_no, 0, 2**64 - 1)
        if not isinstance(self.checkpoint, Checkpoint):
            raise ValueError("expected a checkpoint")
        if not isinstance(self.signature, bytes) or self.signature:
            check_bytes("signature", self.signature, 64)

    def message(self):
        return (_PROPOSAL_HEAD.pack(self.proposer, self.markets_root, self.seq_no)
                + self.checkpoint.message())

    @classmethod
    def decode(cls, data, signature=b""):
        if not isinstance(data, bytes) or len(data) < _PROPOSAL_HEAD.size + _HEADER.size:
            raise ValueError("missing checkpoint proposal header")
        proposer, markets_root, seq_no = _PROPOSAL_HEAD.unpack_from(data)
        checkpoint = Checkpoint.decode(data[_PROPOSAL_HEAD.size:])
        return cls(proposer, markets_root, seq_no, checkpoint, signature)

    def digest(self):
        return A.tagged_hash(PROPOSAL_TAG, self.message())

    def sign(self, secret, aux=bytes(32)):
        if A.xonly_pubkey(secret) != self.proposer:
            raise ValueError("the secret belongs to another signer")
        return replace(self, signature=A.schnorr_sign(secret, self.digest(), aux))

    def verify(self, committee, *, chain_id, epoch, step, market_ids):
        if not isinstance(self.checkpoint, Checkpoint) or len(self.signature) != 64:
            return False
        try:
            check_bytes("chain_id", chain_id)
            check_int("epoch", epoch, 0, 2**64 - 1)
            check_step(step)
            ids = tuple(market_ids)
            for mid in ids:
                check_int("market_id", mid, 0, len(CATALOG) - 1)
            keys = tuple(committee)
            expected_committee = committee_digest(keys)
            if (self.proposer not in keys
                    or self.checkpoint.chain_id != chain_id
                    or self.checkpoint.committee_hash != expected_committee
                    or self.checkpoint.epoch != epoch
                    or self.checkpoint.step != step
                    or tuple(a.market_id for a in self.checkpoint.anchors) != ids):
                return False
            return A.schnorr_verify(self.proposer, self.digest(), self.signature)
        except (ValueError, TypeError):
            return False


def median_anchor(anchors):
    """Componentwise median of five verified anchors for one market."""
    if len(anchors) != THRESHOLD or any(not isinstance(a, Anchor) for a in anchors):
        raise ValueError("expected five anchors")
    mid = anchors[0].market_id
    if any(a.market_id != mid for a in anchors):
        raise ValueError("anchors must name the same market")
    fund = sorted(a.i_fund for a in anchors)[2]
    premium = sorted(a.premium_e8 for a in anchors)[2]
    if not CATALOG[mid].roll_seconds:
        return Anchor(mid, fund, 0, 0, premium, 0, 0)
    f1 = sorted(a.f1 for a in anchors)[2]
    f2 = sorted(a.f2 for a in anchors)[2]
    cycle, seconds = sorted((a.cycle, a.roll_seconds) for a in anchors)[2]
    return Anchor(mid, fund, f1, f2, premium, seconds, cycle)


def median_checkpoint(checkpoints):
    """Aggregate five verified checkpoints of one context and step."""
    if len(checkpoints) != THRESHOLD or any(not isinstance(c, Checkpoint) for c in checkpoints):
        raise ValueError("expected five checkpoints")
    first = checkpoints[0]
    ids = tuple(a.market_id for a in first.anchors)
    for cp in checkpoints[1:]:
        if ((cp.chain_id, cp.committee_hash, cp.epoch, cp.step)
                != (first.chain_id, first.committee_hash, first.epoch, first.step)
                or tuple(a.market_id for a in cp.anchors) != ids):
            raise ValueError("checkpoints must share one context, step and market set")
    anchors = tuple(median_anchor(col) for col in zip(*(cp.anchors for cp in checkpoints)))
    return Checkpoint(first.chain_id, first.committee_hash, first.epoch, first.step, anchors)
