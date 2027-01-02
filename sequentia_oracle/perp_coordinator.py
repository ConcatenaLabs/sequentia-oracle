# Copyright (c) 2027 The Sequentia developers
# Distributed under the MIT software license.
"""Assemble 5-of-7 bundles and step certificates, and find equivocations.

Neither class holds a key. Signer indices run from 1 to 7 in committee order.
"""

from dataclasses import dataclass

from . import attestation as A
from .perp_catalog import CATALOG, CRYPTO_24_7, ROLL_SECONDS
from .perp_feed import (E8, PRICE_FLOOR, base_funding, funding_rate, futures_index, mark_price,
                        roll_delta, round_half_away)
from .perp_format3 import (FEED_HALTED, MAX_PRICE, Q32, SESSION_OPEN, AttestationV3, MarketLeaf,
                           check_bytes, check_int, check_key, median_leaf, verify_proof)
from .perp_quorum import (COMMITTEE_SIZE, THRESHOLD, Anchor, Checkpoint, CheckpointProposal,
                          QuorumStepCert, check_step, committee_digest, leader_order,
                          median_checkpoint, slot_leader)

DELTA_SYNC = 120
DEFAULT_MAX_DEVIATION_BPS = 100
DEFAULT_MAX_PREMIUM_E8 = 50_000
DEFAULT_MAX_FUNDING_RATE_E8 = 15_000
DEFAULT_MAX_SPREAD_BPS = 20


def _check_bps(name, market_id, value, reference, max_bps):
    if abs(value - reference) * 10_000 > reference * max_bps:
        raise ValueError(f"market {market_id} {name} deviates beyond {max_bps} bps")


def verify_proposal(proposal, attestation, openings, *, committee, descriptors, chain_id, epoch,
                    step, local_leaves=None, local_anchors=None, cert=None, last_seq_no=None,
                    beacon=None, max_deviation_bps=DEFAULT_MAX_DEVIATION_BPS,
                    max_premium_e8=None, max_funding_rate_e8=None, max_spread_bps=None,
                    unusable=(), dividend_opens=(), _authenticated=False):
    """Verify a CheckpointProposal, its Format 3 root and openings, and local bounds."""
    if not isinstance(proposal, CheckpointProposal):
        raise ValueError("expected a checkpoint proposal")
    if not isinstance(attestation, AttestationV3):
        raise ValueError("expected a format-3 attestation")
    check_int("max_deviation_bps", max_deviation_bps, 0, 5000)
    raw_premium_e8 = DEFAULT_MAX_PREMIUM_E8 if max_premium_e8 is None else max_premium_e8
    check_int("max_premium_e8", raw_premium_e8, 0, 2_000_000)
    eff_premium_e8 = min(raw_premium_e8, max_deviation_bps * 10_000)
    raw_funding_rate_e8 = (DEFAULT_MAX_FUNDING_RATE_E8 if max_funding_rate_e8 is None
                           else max_funding_rate_e8)
    check_int("max_funding_rate_e8", raw_funding_rate_e8, 0, 100_000)
    eff_funding_rate_e8 = min(raw_funding_rate_e8, max_deviation_bps * 10_000)
    raw_spread_bps = DEFAULT_MAX_SPREAD_BPS if max_spread_bps is None else max_spread_bps
    check_int("max_spread_bps", raw_spread_bps, 0, 5000)
    eff_spread_bps = min(raw_spread_bps, max_deviation_bps)
    descriptors = tuple(descriptors)
    market_ids = tuple(d.market_id for d in descriptors)
    if not market_ids or any(a >= b for a, b in zip(market_ids, market_ids[1:])):
        raise ValueError("descriptors must have strictly increasing market ids")
    if _authenticated:
        cp = proposal.checkpoint
        if (len(proposal.signature) != 64 or proposal.proposer not in committee
                or cp.chain_id != chain_id or cp.committee_hash != committee_digest(committee)
                or cp.epoch != epoch or cp.step != step
                or tuple(a.market_id for a in cp.anchors) != market_ids):
            raise ValueError("invalid checkpoint proposal signature or context")
    elif not proposal.verify(committee, chain_id=chain_id, epoch=epoch, step=step,
                             market_ids=market_ids):
        raise ValueError("invalid checkpoint proposal signature or context")
    if attestation.key != proposal.proposer:
        raise ValueError("attestation signer disagrees with proposer")
    if attestation.time != step:
        raise ValueError("attestation time does not match checkpoint step")
    if (attestation.markets_root != proposal.markets_root
            or attestation.seq_no != proposal.seq_no):
        raise ValueError("proposal does not match format-3 root or sequence")
    if _authenticated:
        if (len(attestation.signature) != 64
                or (beacon is not None and attestation.beacon != beacon)
                or (last_seq_no is not None
                    and (type(last_seq_no) is not int or last_seq_no < 0
                         or attestation.seq_no <= last_seq_no))):
            raise ValueError("invalid format-3 signature, beacon or non-monotonic sequence")
    elif not attestation.verify(proposal.proposer, last_seq_no=last_seq_no, beacon=beacon):
        raise ValueError("invalid format-3 signature, beacon or non-monotonic sequence")
    if not isinstance(openings, dict) or set(openings) != set(market_ids):
        raise ValueError("expected one opening for every served market")
    leaves_by_id = {}
    for descriptor in descriptors:
        opening = openings[descriptor.market_id]
        if (not isinstance(opening, tuple) or len(opening) != 2
                or not isinstance(opening[0], MarketLeaf)
                or not opening[0].matches(descriptor)
                or (not _authenticated and not verify_proof(*opening, attestation.markets_root))):
            raise ValueError(f"invalid opening for market {descriptor.market_id}")
        leaves_by_id[descriptor.market_id] = opening[0]
    accrues = False
    if cert is None:
        prev_anchors = None
    elif isinstance(cert, QuorumStepCert):
        cert_step = getattr(getattr(cert, "checkpoint", None), "step", None)
        if type(cert_step) is not int or cert_step > step - 60:
            raise ValueError("invalid quorum step certificate")
        if cert_step == step - 60:
            prev_anchors = {mid: cert.anchor_for(mid, committee=committee, chain_id=chain_id,
                                                 epoch=epoch, next_step=step, market_ids=market_ids)
                            for mid in market_ids}
            accrues = True
        else:
            if not cert.verify(committee, chain_id=chain_id, epoch=epoch,
                               step=cert_step, market_ids=market_ids):
                raise ValueError("invalid quorum step certificate")
            prev_anchors = {a.market_id: a for a in cert.checkpoint.anchors}
    elif isinstance(cert, Checkpoint):
        if (cert.chain_id != chain_id or cert.committee_hash != committee_digest(committee)
                or cert.epoch != epoch or cert.step > step - 60
                or tuple(a.market_id for a in cert.anchors) != market_ids):
            raise ValueError("invalid certified checkpoint")
        prev_anchors = {a.market_id: a for a in cert.anchors}
        accrues = cert.step == step - 60
    else:
        raise ValueError("expected a QuorumStepCert or Checkpoint for cert")
    unusable_ids = frozenset(unusable)
    dividend_ids = frozenset(dividend_opens)
    for mid in unusable_ids | dividend_ids:
        if mid not in leaves_by_id:
            raise ValueError(f"unknown market {mid} in local flags")
    if (local_leaves is None) != (local_anchors is None):
        raise ValueError("local_leaves and local_anchors must be given together")
    if local_leaves is not None:
        if (not isinstance(local_leaves, dict) or not isinstance(local_anchors, dict)
                or set(local_leaves) != set(market_ids) or set(local_anchors) != set(market_ids)):
            raise ValueError("local_leaves and local_anchors must cover every served market")
        for descriptor in descriptors:
            mid = descriptor.market_id
            ll, la = local_leaves[mid], local_anchors[mid]
            if not isinstance(ll, MarketLeaf) or not ll.matches(descriptor):
                raise ValueError(f"invalid local leaf for market {mid}")
            if not isinstance(la, Anchor) or la.market_id != mid:
                raise ValueError(f"invalid local anchor for market {mid}")
    for descriptor, anchor in zip(descriptors, proposal.checkpoint.anchors):
        mid = descriptor.market_id
        market = CATALOG[mid]
        leaf = leaves_by_id[mid]
        prev_anchor = None if prev_anchors is None else prev_anchors[mid]
        if market.regime_class == CRYPTO_24_7 and not (leaf.flags & SESSION_OPEN):
            raise ValueError(f"market {mid} trades at all hours and cannot close")
        if market.roll_seconds:
            if leaf.flags == SESSION_OPEN:
                if min(anchor.f1, anchor.f2) <= PRICE_FLOOR or max(anchor.f1, anchor.f2) > MAX_PRICE:
                    raise ValueError(f"market {mid} open futures legs out of bounds")
                prop_index = futures_index(anchor.f1, anchor.f2, anchor.roll_seconds)
                if leaf.mark != mark_price(prop_index, anchor.premium_e8):
                    raise ValueError(f"market {mid} mark disagrees with proposed futures anchor")
            elif not (0 <= anchor.f1 <= MAX_PRICE and 0 <= anchor.f2 <= MAX_PRICE):
                raise ValueError(f"market {mid} futures legs out of bounds")
        if leaf.flags == SESSION_OPEN:
            if anchor.i_fund != leaf.i_fund:
                raise ValueError(f"market {mid} open anchor funding disagrees with leaf")
            if prev_anchor is not None and accrues:
                delta_roll = roll_delta(prev_anchor, anchor.roll_seconds, cycle=anchor.cycle)
                if market.roll_seconds:
                    prop_index = futures_index(anchor.f1, anchor.f2, anchor.roll_seconds)
                    expected = (prev_anchor.i_fund + base_funding(prop_index, anchor.premium_e8)
                                + delta_roll * Q32)
                    if anchor.i_fund != expected:
                        raise ValueError(f"market {mid} rolling funding disagrees with certified step")
                else:
                    clamped_p = min(2_000_000, max(-2_000_000, anchor.premium_e8))
                    approx = round_half_away(leaf.mark * E8, E8 + clamped_p)
                    low = max(1, approx - 2)
                    accrued_ok = any(
                        mark_price(idx, anchor.premium_e8) == leaf.mark
                        and anchor.i_fund == prev_anchor.i_fund + base_funding(idx, anchor.premium_e8)
                        for idx in range(low, approx + 3)
                    )
                    frozen_ok = mid in dividend_ids and anchor.i_fund == prev_anchor.i_fund
                    if not (accrued_ok or frozen_ok):
                        raise ValueError(f"market {mid} funding disagrees with certified step")
            elif prev_anchor is not None:
                if market.roll_seconds:
                    handoff_held = (prev_anchor.roll_seconds == ROLL_SECONDS
                                    and (anchor.roll_seconds, anchor.cycle) == (0, prev_anchor.cycle + 1))
                    if not handoff_held and ((anchor.roll_seconds, anchor.cycle)
                                             != (prev_anchor.roll_seconds, prev_anchor.cycle)):
                        raise ValueError(f"market {mid} held roll schedule disagrees with certified state")
                if anchor.i_fund != prev_anchor.i_fund:
                    if not (mid in dividend_ids and local_anchors is not None
                            and anchor.i_fund == local_anchors[mid].i_fund):
                        raise ValueError(f"market {mid} held funding disagrees with certified state")
        elif prev_anchor is not None:
            if anchor != prev_anchor:
                raise ValueError(f"market {mid} non-open anchor does not preserve certified state")
        if local_leaves is not None:
            local_leaf = local_leaves[mid]
            local_anchor = local_anchors[mid]
            if mid in unusable_ids and not (leaf.flags & FEED_HALTED):
                raise ValueError(f"market {mid} has no usable local observation to verify proposal")
            if leaf.flags != local_leaf.flags:
                raise ValueError(f"market {mid} flags {leaf.flags} disagree with local {local_leaf.flags}")
            if leaf.flags != SESSION_OPEN and prev_anchor is not None and anchor == prev_anchor:
                continue
            _check_bps("mark", mid, leaf.mark, local_leaf.mark, max_deviation_bps)
            _check_bps("twap60", mid, leaf.twap60, local_leaf.twap60, max_deviation_bps)
            if (anchor.roll_seconds, anchor.cycle) != (local_anchor.roll_seconds, local_anchor.cycle):
                raise ValueError(f"market {mid} roll schedule disagrees with local state")
            if market.roll_seconds:
                if (local_anchor.f1, local_anchor.f2) == (0, 0):
                    if (anchor.f1, anchor.f2) != (0, 0):
                        raise ValueError(f"market {mid} unexpected futures legs")
                else:
                    _check_bps("f1", mid, anchor.f1, local_anchor.f1, max_deviation_bps)
                    _check_bps("f2", mid, anchor.f2, local_anchor.f2, max_deviation_bps)
                    prop_spread = anchor.f2 - anchor.f1
                    local_spread = local_anchor.f2 - local_anchor.f1
                    local_ref = futures_index(local_anchor.f1, local_anchor.f2, local_anchor.roll_seconds)
                    if abs(prop_spread - local_spread) * 10_000 > local_ref * eff_spread_bps:
                        raise ValueError(
                            f"market {mid} futures spread deviates beyond {eff_spread_bps} bps")
            if abs(anchor.premium_e8 - local_anchor.premium_e8) > eff_premium_e8:
                raise ValueError(
                    f"market {mid} premium deviates beyond {eff_premium_e8} e-8")
            prop_rate = funding_rate(anchor.premium_e8)
            local_rate = funding_rate(local_anchor.premium_e8)
            if abs(prop_rate - local_rate) > eff_funding_rate_e8:
                raise ValueError(
                    f"market {mid} funding rate deviates beyond {eff_funding_rate_e8} e-8")
            if max_deviation_bps == 0:
                if anchor.i_fund != local_anchor.i_fund:
                    raise ValueError(f"market {mid} funding disagrees with local state")
            elif prev_anchor is None:
                if anchor.i_fund != local_anchor.i_fund:
                    raise ValueError(f"market {mid} uncertified funding disagrees with local state")
            elif mid in dividend_ids:
                clamped_lp = min(2_000_000, max(-2_000_000, local_anchor.premium_e8))
                local_idx = max(1, round_half_away(local_leaf.mark * E8, E8 + clamped_lp))
                max_idx = (local_idx * (10_000 + max_deviation_bps)) // 10_000 + 2
                max_rate = min(50_000, abs(local_rate) + eff_funding_rate_e8)
                step_bound = (max_idx * max_rate * Q32) // (60 * E8) + 2
                if accrues:
                    if (abs(anchor.i_fund - prev_anchor.i_fund) > step_bound
                            or abs(anchor.i_fund - local_anchor.i_fund) > step_bound):
                        raise ValueError(
                            f"market {mid} dividend-open funding deviates beyond tolerance")
                elif (anchor.i_fund not in (prev_anchor.i_fund, local_anchor.i_fund)
                      or abs(anchor.i_fund - prev_anchor.i_fund) > step_bound):
                    raise ValueError(
                        f"market {mid} dividend-open funding deviates beyond tolerance")
            elif accrues and leaf.flags == SESSION_OPEN:
                delta_roll = roll_delta(prev_anchor, anchor.roll_seconds, cycle=anchor.cycle)
                if market.roll_seconds:
                    local_idx = futures_index(local_anchor.f1, local_anchor.f2, anchor.roll_seconds)
                else:
                    clamped_lp = min(2_000_000, max(-2_000_000, local_anchor.premium_e8))
                    local_idx = max(1, round_half_away(local_leaf.mark * E8, E8 + clamped_lp))
                local_inc = base_funding(local_idx, local_anchor.premium_e8) + delta_roll * Q32
                prop_inc = anchor.i_fund - prev_anchor.i_fund
                max_idx = (local_idx * (10_000 + max_deviation_bps)) // 10_000 + 2
                idx_slack = (local_idx * max_deviation_bps) // 10_000 + 2
                max_inc_diff = ((idx_slack * abs(local_rate) + max_idx * eff_funding_rate_e8) * Q32
                                // (60 * E8) + 2)
                if abs(prop_inc - local_inc) > max_inc_diff:
                    raise ValueError(f"market {mid} funding increment deviates beyond local bound")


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
        self._proposals = {}
        self._equivocators = set()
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
        """Collect proposals and votes for the checkpoint at minute `step`, which
        certifies the anchor for step + 60. An unfinished earlier step is
        abandoned and the last certificate stands."""
        check_step(step)
        if self.step is not None and step <= self.step:
            raise ValueError("steps must be strictly increasing")
        self.step = step
        self._proposals = {}
        self._votes = {}

    def leader(self, rank=0, *, step=None):
        """1-based deterministic slot leader index for fallback `rank` (0..6)."""
        target = self.step if step is None else step
        if target is None:
            raise ValueError("no open step")
        return slot_leader(target, rank, epoch=self.epoch)

    def submit_proposal(self, proposal, attestation=None, openings=None, *, beacon=None,
                        local_leaves=None, local_anchors=None, cert=None, last_seq_no=None,
                        max_deviation_bps=DEFAULT_MAX_DEVIATION_BPS, max_premium_e8=None,
                        max_funding_rate_e8=None, max_spread_bps=None, unusable=(),
                        dividend_opens=(), _authenticated=False):
        """Authenticate, verify and record one signer's CheckpointProposal for the open step."""
        if not isinstance(proposal, CheckpointProposal):
            raise ValueError("expected a checkpoint proposal")
        if self.step is None or proposal.checkpoint.step != self.step:
            raise ValueError("the proposal is not for the open step")
        if proposal.proposer not in self.committee:
            raise ValueError("the proposer is not in the committee")
        if _authenticated:
            cp = proposal.checkpoint
            if (len(proposal.signature) != 64 or cp.chain_id != self.chain_id
                    or cp.committee_hash != self.committee_hash or cp.epoch != self.epoch
                    or tuple(a.market_id for a in cp.anchors) != self.market_ids):
                raise ValueError("invalid checkpoint proposal signature or context")
        elif not proposal.verify(self.committee, chain_id=self.chain_id, epoch=self.epoch,
                                 step=self.step, market_ids=self.market_ids):
            raise ValueError("invalid checkpoint proposal signature or context")
        index = self.committee.index(proposal.proposer) + 1
        if index in self._equivocators:
            raise ValueError("the signer already equivocated")
        prior_prop = self._proposals.get(index)
        if prior_prop is not None and prior_prop[0].message() != proposal.message():
            self._equivocators.add(index)
            self._proposals.pop(index, None)
            raise ValueError("the signer already proposed another checkpoint at this step")
        prior_obs = self._observations.get(index)
        if attestation is None and openings is None:
            if prior_obs is None:
                raise ValueError(f"no observation from signer {index}")
            attestation = prior_obs.attestation
            openings = dict(zip(self.market_ids, prior_obs.openings))
            seq_floor = last_seq_no
        elif prior_obs is not None:
            if (isinstance(attestation, AttestationV3)
                    and (prior_obs.attestation.message(), prior_obs.attestation.signature)
                    == (attestation.message(), attestation.signature)):
                seq_floor = last_seq_no
            else:
                if (isinstance(attestation, AttestationV3)
                        and prior_obs.attestation.time == attestation.time
                        and prior_obs.attestation.message() != attestation.message()
                        and ((_authenticated and attestation.key == proposal.proposer
                              and len(attestation.signature) == 64
                              and (beacon is None or attestation.beacon == beacon))
                             or (not _authenticated
                                 and attestation.verify(proposal.proposer, beacon=beacon)))):
                    self._equivocators.add(index)
                    self._proposals.pop(index, None)
                    raise ValueError("the signer signed two roots at this step")
                seq_floor = (prior_obs.attestation.seq_no if last_seq_no is None
                             else max(prior_obs.attestation.seq_no, last_seq_no))
        else:
            seq_floor = last_seq_no
        effective_cert = self.cert_for(self.step) if cert is None else cert
        verify_proposal(proposal, attestation, openings, committee=self.committee,
                        descriptors=self.descriptors, chain_id=self.chain_id, epoch=self.epoch,
                        step=self.step, local_leaves=local_leaves, local_anchors=local_anchors,
                        cert=effective_cert, last_seq_no=seq_floor, beacon=beacon,
                        max_deviation_bps=max_deviation_bps, max_premium_e8=max_premium_e8,
                        max_funding_rate_e8=max_funding_rate_e8, max_spread_bps=max_spread_bps,
                        unusable=unusable, dividend_opens=dividend_opens,
                        _authenticated=_authenticated)
        obs = Observation(attestation, tuple(openings[mid] for mid in self.market_ids))
        if prior_obs is None or attestation.seq_no > prior_obs.attestation.seq_no:
            self._observations[index] = obs
        self._proposals.setdefault(index, (proposal, obs))
        return self._proposals[index][0]

    def select_proposal(self, *, max_rank=0):
        """Deterministic winning proposal up to fallback `max_rank`, or None."""
        if self.step is None:
            raise ValueError("no open step")
        check_int("max_rank", max_rank, 0, COMMITTEE_SIZE - 1)
        equivocator_keys = {self.committee[i - 1] for i in self._equivocators}
        tally = {}
        for key, (cp, _) in self._votes.items():
            if key not in equivocator_keys:
                tally[cp] = tally.get(cp, 0) + 1
        honest_floor = COMMITTEE_SIZE - THRESHOLD
        candidates = []
        for rank in range(COMMITTEE_SIZE):
            index = self.leader(rank)
            if index in self._equivocators or index not in self._proposals:
                continue
            prop = self._proposals[index][0]
            support = tally.get(prop.checkpoint, 0)
            coalesce = support if support > honest_floor else 0
            if rank > max_rank and not coalesce:
                continue
            candidates.append((-coalesce, rank, prop))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[:2])
        return candidates[0][2]

    def median_proposal(self):
        """Deterministic median checkpoint once five valid proposals exist, else None."""
        if self.step is None:
            raise ValueError("no open step")
        chosen = [self._proposals[index][0].checkpoint
                  for index in leader_order(self.step, epoch=self.epoch)
                  if index in self._proposals and index not in self._equivocators]
        if len(chosen) < THRESHOLD:
            return None
        return median_checkpoint(chosen[:THRESHOLD])

    def submit_vote(self, checkpoint, vote, *, _authenticated=False):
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
        if not _authenticated and not A.schnorr_verify(key, checkpoint.digest(), signature):
            raise ValueError("invalid vote signature")
        prior = self._votes.get(key)
        if prior is not None and prior[0] != checkpoint:
            self._equivocators.add(self.committee.index(key) + 1)
            raise ValueError("the signer already voted for another checkpoint at this step")
        self._votes.setdefault(key, (checkpoint, signature))
        if self.cert_for(self.step + 60) is None:
            votes = tuple(sorted((k, sig) for k, (cp, sig) in self._votes.items()
                                 if cp == checkpoint))
            if len(votes) < THRESHOLD:
                return None
            cert = QuorumStepCert(checkpoint, votes)
            if not _authenticated and not cert.verify(
                    self.committee, chain_id=self.chain_id, epoch=self.epoch,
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
PROPOSAL = "quorum-proposal"
PRICE = "format2-price"


def _read(kind, key, message):
    """(digest, time, slots) of a message. Each slot maps to the one claim the
    signer may make there; two claims in one slot are an equivocation."""
    if kind == STEP:
        cp = Checkpoint.decode(message)
        slot = ("t_prev", cp.chain_id, cp.committee_hash, cp.step)
        return cp.digest(), cp.step, {slot: message}
    if kind == PROPOSAL:
        prop = CheckpointProposal.decode(message)
        if prop.proposer != key:
            raise ValueError("the message names another key")
        cp = prop.checkpoint
        slot = ("proposal", cp.chain_id, cp.committee_hash, cp.step)
        return prop.digest(), cp.step, {slot: message}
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
        different roots; one root under two sequences or beacons, or a conflicting
        proposal under the proposal tag, is a fault that it cannot slash."""
        if self.kind == PROPOSAL:
            return False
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

    def observe_proposal(self, proposal):
        if not isinstance(proposal, CheckpointProposal):
            raise ValueError("expected a checkpoint proposal")
        check_bytes("proposal signature", proposal.signature, 64)
        return self._observe(PROPOSAL, proposal.proposer, proposal.message(), proposal.signature)

    def observe_price(self, attestation):
        if not isinstance(attestation, A.AttestationV2):
            raise ValueError("expected a format-2 attestation")
        return self._observe(PRICE, attestation.key, attestation.message(), attestation.signature)

    def _observe(self, kind, key, message, signature):
        if key not in self.signers:
            raise ValueError("the signer is not tracked")
        cached = self._messages.get((kind, key, message))
        if cached is not None and cached[1] == signature:
            return None
        digest, time, slots = _read(kind, key, message)
        if not A.schnorr_verify(key, digest, signature):
            raise ValueError("invalid signature")
        if cached is not None:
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

    def forget_before(self, time, *, max_time=None):
        """Drop messages observed outside `[time, max_time]`, to bound memory."""
        check_int("time", time, 0, 2**32 - 1)
        if max_time is not None:
            check_int("max_time", max_time, time, 2**32 - 1)
        kept = {k: v for k, v in self._messages.items()
                if v[0] >= time and (max_time is None or v[0] <= max_time)}
        self._messages = kept
        rebuilt = {}
        for (kind, key, message), (msg_time, sig) in sorted(kept.items(), key=lambda kv: kv[1][0]):
            _, _, slots = _read(kind, key, message)
            for slot, claim in slots.items():
                rebuilt.setdefault((kind, key, slot), (msg_time, claim, (message, sig)))
        self._first = rebuilt
