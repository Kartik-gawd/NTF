"""Stateful mDNS tracking (StateManager state for the five mDNS rules).

All time handling uses *event* timestamps (never wall-clock) so a PCAP replay
and a live capture produce identical state.  The state object only records
and relates facts ("an unrelated source claimed an instance that another
source held live, 0.4 s after a goodbye for it"); rules map those facts to
normalised features and apply calibrated weights.

State keys follow the plan's naming and are used as the dictionary keys:
    mdns:instance:{name}   service-instance ownership   (plan)
    mdns:host:{name}       hostname A/AAAA ownership    (added: cache poisoning)
    mdns:claims:{src_ip}   what a source has claimed    (plan, per-source index)
    mdns:src:{src_ip}      per-source packet/query/name windows (flood/recon)
    mdns:queries           name -> last query time (solicitation matching)
Eviction/pruning keeps memory bounded under a spoofed-source flood.

Why this is not built on the engine's ``StateManager``: that class stores
only per-key timestamp deques (``record`` / ``count_recent``), which cannot
represent ownership, TTL liveness or sequence relations.  The engine's
manager is still used for one thing: an epoch sentinel (``mdns:epoch``) so
``DetectionEngine.reset()`` -- which only clears the engine's own manager --
also resets this state (see ``sync_engine_state``).

Windows are NOT baked in here: the state keeps raw timestamps up to
``retention_window_seconds`` and every rule applies its own calibrated
``window_seconds`` / ``burst_window_seconds`` when it reads a view.
"""

import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

from .constants import MIN_RECORD_INTERVAL_S
from .model import get_model
from .util import to_epoch


EPOCH_KEY = "mdns:epoch"
_FOREVER_S = 10 ** 9


def instance_key(name: str) -> str:
    return f"mdns:instance:{name}"


def host_key(name: str, family: str = "A") -> str:
    return f"mdns:host:{name}:{family}"


def claims_key(src_ip: str) -> str:
    return f"mdns:claims:{src_ip}"


def src_key(src_ip: str) -> str:
    return f"mdns:src:{src_ip}"


# --------------------------------------------------------------------------
# Parameters
# --------------------------------------------------------------------------
@dataclass
class StateParams:
    retention: float
    flush_retention: float
    identity_ttl: float
    max_ttl_horizon: float
    established_age: float
    established_min_count: int
    solicit_window: float
    query_match_window: float
    prune_interval: float
    max_subjects: int
    max_sources: int
    max_events: int
    identity_mode: str
    sibling_dedupe: float
    handover: float

    @classmethod
    def from_model(cls, model: Dict[str, Any]) -> "StateParams":
        s = model["state"]
        return cls(
            retention=float(s["retention_window_seconds"]),
            flush_retention=float(s["flush_retention_seconds"]),
            identity_ttl=float(s["identity_ttl_seconds"]),
            max_ttl_horizon=float(s["max_ttl_horizon_seconds"]),
            established_age=float(s["established_age_seconds"]),
            established_min_count=int(s["established_min_count"]),
            solicit_window=float(s["solicit_window_seconds"]),
            query_match_window=float(s["query_match_window_seconds"]),
            prune_interval=float(s["prune_interval_seconds"]),
            max_subjects=int(s["max_subjects"]), max_sources=int(s["max_sources"]),
            max_events=int(s["max_events_per_source"]),
            identity_mode=str(s.get("claimant_identity", "mac")),
            sibling_dedupe=float(s.get("sibling_dedupe_seconds", 0.25)),
            handover=float(s.get("incumbent_handover_seconds", 300.0)),
        )


# --------------------------------------------------------------------------
# Internal records
# --------------------------------------------------------------------------
class _Claim:
    # ``ip`` is the claimant IDENTITY key (MAC when known, else the IP);
    # ``last_ip`` is the IP the identity was last heard from.
    __slots__ = ("ip", "last_ip", "first_seen", "last_seen", "ttl", "expires", "addrs", "target",
                 "port", "count", "goodbye_ts", "announce_ts", "goodbye_times")

    def __init__(self, ip: str, ts: float):
        self.ip = ip
        self.last_ip = ip
        self.first_seen = ts
        self.last_seen = ts
        self.ttl = 0
        self.expires = ts
        self.addrs: frozenset = frozenset()
        self.target: Optional[str] = None
        self.port: Optional[int] = None
        self.count = 0
        self.goodbye_ts: Optional[float] = None
        self.announce_ts: Deque[float] = deque(maxlen=256)
        self.goodbye_times: Deque[float] = deque(maxlen=64)


class _Subject:
    __slots__ = ("kind", "name", "claims", "owner_history", "last_goodbye",
                 "known_owners", "last_activity")

    def __init__(self, kind: str, name: str, ts: float):
        self.kind = kind
        self.name = name
        self.claims: Dict[str, _Claim] = {}
        self.owner_history: Deque[Tuple[float, str]] = deque(maxlen=64)
        # (ts, sender_id, victim_id, sender_ip, victim_ip)
        self.last_goodbye: Optional[Tuple[float, str, Optional[str], str, Optional[str]]] = None
        # ip -> (addrs, target, last_seen) for claims that reached "established"
        self.known_owners: Dict[str, Tuple[frozenset, Optional[str], float]] = {}
        self.last_activity = ts


@dataclass
class QueryRec:
    ts: float
    enum_n: int            # meta + service-type browse questions in this packet
    meta_n: int
    svc_types: Tuple[str, ...]
    ptr_names: Tuple[str, ...]
    qu: bool
    legacy: bool


class _Src:
    __slots__ = ("last_seen", "packets", "names", "queries", "svc_types",
                 "unicast_dsts", "claimed")

    def __init__(self, maxlen: int):
        self.last_seen = 0.0
        self.packets: Deque[Tuple[float, str, bool, int]] = deque(maxlen=maxlen)
        self.names: Deque[Tuple[float, str]] = deque(maxlen=maxlen)
        self.queries: Deque[QueryRec] = deque(maxlen=maxlen)
        self.svc_types: Deque[Tuple[float, str]] = deque(maxlen=maxlen)
        self.unicast_dsts: Deque[Tuple[float, str]] = deque(maxlen=maxlen)
        self.claimed: Dict[str, float] = {}


# --------------------------------------------------------------------------
# Observation (the relational facts produced for one event)
# --------------------------------------------------------------------------
@dataclass
class ClaimObs:
    kind: str                      # "instance" | "host"
    name: str
    source: str                    # "SRV" | "PTR" | "A"
    claimant: str                  # IP the claim was heard from (entity_ip)
    ttl: int
    is_goodbye: bool
    ts: float = 0.0
    claimant_id: str = ""          # identity key: MAC when known, else the IP
    addrs: Tuple[str, ...] = ()
    target: Optional[str] = None
    port: Optional[int] = None
    ownership: bool = True         # False: PTR-only claim, indexed but not owned
    first_claim: bool = False
    claimant_known: bool = False
    claimant_is_known_owner: bool = False
    owner_ip: Optional[str] = None
    owner_id: Optional[str] = None
    owner_established: bool = False
    owner_age_s: Optional[float] = None     # seconds since the live owner was last heard
    owner_ttl: int = 0
    owner_addrs: Tuple[str, ...] = ()
    identical_rdata: bool = False
    divergence_kind: Optional[str] = None   # addr_disjoint | target_changed
    flush_latency_s: Optional[float] = None  # unbounded by rule windows (<= flush_retention)
    flush_sender: Optional[str] = None
    flush_victim: Optional[str] = None
    third_party_goodbye: bool = False
    goodbye_victim_established: bool = False
    # raw timestamps (epoch s), INCLUDING this event; rules apply their own windows
    announce_ts: Tuple[float, ...] = ()
    own_goodbye_ts: Tuple[float, ...] = ()
    owner_change_ts: Tuple[float, ...] = ()

    @property
    def owner_live(self) -> bool:
        return self.owner_ip is not None

    def burst_count(self, burst_window: float) -> int:
        return sum(1 for t in self.announce_ts if t >= self.ts - burst_window)

    def fast_gap_count(self, burst_window: float) -> int:
        recent = [t for t in self.announce_ts if t >= self.ts - burst_window]
        return sum(1 for a, b in zip(recent, recent[1:]) if b - a < MIN_RECORD_INTERVAL_S)

    def owner_flips(self, window: float) -> int:
        return max(0, sum(1 for t in self.owner_change_ts if t >= self.ts - window) - 1)

    def own_goodbyes(self, window: float) -> int:
        return sum(1 for t in self.own_goodbye_ts if t >= self.ts - window)

    def owner_recent(self, window: float) -> bool:
        return self.owner_age_s is not None and self.owner_age_s <= window


@dataclass
class ServiceObs:
    service_type: str
    novel_on_segment: bool
    known_types: int          # distinct service types seen on the segment before this packet
    segment_age_s: float      # seconds since the first mDNS event this state saw


@dataclass
class Observation:
    ts: float
    src_ip: str
    dst_ip: str
    is_response: bool = False
    solicited: Optional[bool] = None
    is_announcement: bool = False
    unsolicited_unicast: bool = False
    claims: List[ClaimObs] = field(default_factory=list)
    services: List[ServiceObs] = field(default_factory=list)


@dataclass
class FloodView:
    now: float
    packets: int
    queries: int
    responses: int
    announcements_burst: int
    records: int
    distinct_names: int
    unicast_dsts: int
    segment_queries: int
    first_ts: float


@dataclass
class ReconView:
    now: float
    enum_total: int
    meta_count: int
    distinct_service_types: int
    distinct_ptr_names_burst: int
    enum_burst_max: int
    first_ts: float


# --------------------------------------------------------------------------
class MDNSState:
    """Thread-safe, bounded, event-time mDNS state shared by the five rules.

    ``observe`` is idempotent per event object: every rule may call it for the
    same event and the state is updated exactly once.
    """

    def __init__(self, model: Optional[Dict[str, Any]] = None):
        model = model or get_model()
        self.p = StateParams.from_model(model)
        self._reflectors = set(model["state"].get("trusted_reflectors", []))
        self._lock = threading.RLock()
        self._bound_engine: Any = None
        self.reset()

    def sync_engine_state(self, engine_state: Any, ts: Any) -> None:
        """Tie this state's lifetime to the engine's ``StateManager``.

        ``DetectionEngine.reset()`` clears only the engine's manager.  We keep
        a sentinel observation in it; if the sentinel is gone (engine reset)
        or a different engine now drives this state, our relational state is
        stale and is cleared.  Uses only the public ``record`` /
        ``count_recent`` API.
        """
        with self._lock:
            if engine_state is not self._bound_engine:
                if self._bound_engine is not None:
                    self._reset_data()
                self._bound_engine = engine_state
                engine_state.record(EPOCH_KEY, ts)
            elif engine_state.count_recent(EPOCH_KEY, ts, window_seconds=_FOREVER_S) == 0:
                self._reset_data()
                engine_state.record(EPOCH_KEY, ts)

    def reset(self) -> None:
        with self._lock:
            self._bound_engine = None
            self._reset_data()

    def _reset_data(self) -> None:
        with self._lock:
            self._subjects: Dict[str, _Subject] = {}
            self._src: Dict[str, _Src] = {}
            self._q_name_last: Dict[str, Tuple[float, str]] = {}
            self._q_src_name_last: Dict[Tuple[str, str], float] = {}
            self._q_src_special: Dict[str, float] = {}
            self._seg_queries: Deque[float] = deque(maxlen=65536)
            self._svc_first_seen: Dict[str, float] = {}
            self._first_ts: Optional[float] = None
            self._clock = 0.0
            self._last_prune = 0.0
            self._last_event: Any = None
            self._last_obs: Optional[Observation] = None
            self._emitted: Dict[Tuple[str, str], float] = {}

    # -- public API --------------------------------------------------------
    def observe(self, event: Any, fx: Dict[str, Any]) -> Observation:
        with self._lock:
            if self._last_event is event and self._last_obs is not None:
                return self._last_obs
            ts = max(to_epoch(event.timestamp), self._clock)  # clamp out-of-order
            self._clock = ts
            if self._first_ts is None:
                self._first_ts = ts
            if ts - self._last_prune >= self.p.prune_interval:
                self._prune(ts)
                self._last_prune = ts
            obs = Observation(ts=ts, src_ip=event.src_ip, dst_ip=event.dst_ip,
                              is_response=bool(fx["mdns_is_response"]))
            src = self._get_src(event.src_ip, ts)
            self._trim_src(src, ts)
            if obs.is_response:
                self._observe_response(ts, event, fx, obs, src)
            else:
                self._observe_query(ts, event, fx, src)
            self._last_event, self._last_obs = event, obs
            return obs

    def may_emit(self, rule_id: str, key: str, ts: float, cooldown: float) -> bool:
        """Per-(rule, entity) finding cooldown; records the emission."""
        cd = cooldown
        with self._lock:
            last = self._emitted.get((rule_id, key))
            if last is not None and 0 <= ts - last < cd:
                return False
            self._emitted[(rule_id, key)] = ts
            return True

    def flood_view(self, src_ip: str, window: float, burst_window: float) -> FloodView:
        with self._lock:
            now = self._clock
            src = self._src.get(src_ip)
            if src is None:
                cut = now - window
                return FloodView(now, 0, 0, 0, 0, 0, 0, 0,
                                 sum(1 for t in self._seg_queries if t >= cut), now)
            self._trim_src(src, now)
            cut, wb = now - window, now - burst_window
            pk = [x for x in src.packets if x[0] >= cut]
            seg_q = sum(1 for t in self._seg_queries if t >= cut)
            return FloodView(
                now=now, packets=len(pk),
                queries=sum(1 for x in pk if x[1] == "q"),
                responses=sum(1 for x in pk if x[1] == "r"),
                announcements_burst=sum(1 for x in pk if x[2] and x[0] >= wb),
                records=sum(x[3] for x in pk),
                distinct_names=len({n for t, n in src.names if t >= cut}),
                unicast_dsts=len({d for t, d in src.unicast_dsts if t >= cut}),
                segment_queries=seg_q,
                first_ts=pk[0][0] if pk else now,
            )

    def recon_view(self, src_ip: str, window: float, burst_window: float) -> ReconView:
        with self._lock:
            now = self._clock
            src = self._src.get(src_ip)
            if src is None:
                return ReconView(now, 0, 0, 0, 0, 0, now)
            self._trim_src(src, now)
            qs = [q for q in src.queries if q.ts >= now - window]
            wb = now - burst_window
            if not qs:
                return ReconView(now, 0, 0, 0, 0, 0, now)
            # sliding W_burst maximum of enumeration-query weight
            best = cur = j = 0
            for i, q in enumerate(qs):
                cur += q.enum_n
                while qs[j].ts < q.ts - burst_window:
                    cur -= qs[j].enum_n
                    j += 1
                best = max(best, cur)
            return ReconView(
                now=now, enum_total=sum(q.enum_n for q in qs),
                meta_count=sum(q.meta_n for q in qs),
                distinct_service_types=len({t for q in qs for t in q.svc_types}),
                distinct_ptr_names_burst=len({n for q in qs if q.ts >= wb for n in q.ptr_names}),
                enum_burst_max=best, first_ts=qs[0].ts if qs else now,
            )

    def src_service_fanout(self, src_ip: str, window: float) -> int:
        """Distinct service types advertised by *src_ip* within *window*."""
        with self._lock:
            src = self._src.get(src_ip)
            if src is None:
                return 0
            cut = self._clock - window
            return len({t for ts, t in src.svc_types if ts >= cut})

    def subject_count(self) -> int:
        return len(self._subjects)

    def source_count(self) -> int:
        return len(self._src)

    # -- internals ---------------------------------------------------------
    def _get_src(self, ip: str, ts: float) -> _Src:
        s = self._src.get(ip)
        if s is None:
            if len(self._src) >= self.p.max_sources:
                self._evict_sources()
            s = self._src[ip] = _Src(self.p.max_events)
        s.last_seen = ts
        return s

    def _evict_sources(self) -> None:
        n = max(1, len(self._src) // 10)
        for ip, _ in sorted(self._src.items(), key=lambda kv: kv[1].last_seen)[:n]:
            del self._src[ip]

    def _trim_src(self, src: _Src, now: float) -> None:
        cut = now - self.p.retention
        for dq in (src.packets, src.names, src.svc_types, src.unicast_dsts):
            while dq and dq[0][0] < cut:
                dq.popleft()
        while src.queries and src.queries[0].ts < cut:
            src.queries.popleft()

    def _prune(self, now: float) -> None:
        horizon = max(self.p.solicit_window, self.p.query_match_window)
        for k in [k for k, (t, _) in self._q_name_last.items() if now - t > horizon]:
            del self._q_name_last[k]
        for k in [k for k, t in self._q_src_name_last.items() if now - t > horizon]:
            del self._q_src_name_last[k]
        for k in [k for k, t in self._q_src_special.items() if now - t > horizon]:
            del self._q_src_special[k]
        while self._seg_queries and self._seg_queries[0] < now - self.p.retention:
            self._seg_queries.popleft()
        for ip in list(self._src):
            s = self._src[ip]
            self._trim_src(s, now)
            s.claimed = {n: t for n, t in s.claimed.items() if now - t <= self.p.identity_ttl}
            if not (s.packets or s.queries) and now - s.last_seen > self.p.retention:
                del self._src[ip]
        for k in list(self._subjects):
            sub = self._subjects[k]
            for ip in [ip for ip, c in sub.claims.items()
                       if now - c.last_seen > self.p.identity_ttl]:
                del sub.claims[ip]
            for ip in [ip for ip, v in sub.known_owners.items()
                       if now - v[2] > self.p.identity_ttl]:
                del sub.known_owners[ip]
            if not sub.claims and now - sub.last_activity > self.p.identity_ttl:
                del self._subjects[k]
        if len(self._subjects) > self.p.max_subjects:
            n = len(self._subjects) - self.p.max_subjects
            for k, _ in sorted(self._subjects.items(),
                               key=lambda kv: kv[1].last_activity)[:n]:
                del self._subjects[k]
        if len(self._emitted) > 50000:
            self._emitted = {k: t for k, t in self._emitted.items()
                             if now - t < self.p.retention}

    # -- queries -----------------------------------------------------------
    def _observe_query(self, ts: float, event: Any, fx: Dict[str, Any], src: _Src) -> None:
        ip = event.src_ip
        qu, legacy = fx["mdns_qu_requested"], fx["mdns_is_legacy_unicast_query"]
        for n in fx["mdns_query_names"]:
            self._q_name_last[n] = (ts, ip)
            self._q_src_name_last[(ip, n)] = ts
        if qu or legacy:
            self._q_src_special[ip] = ts
        self._seg_queries.append(ts)
        while self._seg_queries and self._seg_queries[0] < ts - self.p.retention:
            self._seg_queries.popleft()
        types = tuple(fx["mdns_service_type_queries"])
        meta = int(fx["mdns_meta_query_count"])
        src.queries.append(QueryRec(ts, int(fx["mdns_enum_query_count"]), meta, types,
                                    tuple(fx["mdns_ptr_query_names"]), qu, legacy))
        src.packets.append((ts, "q", False, 0))

    # -- responses ---------------------------------------------------------
    def _observe_response(self, ts: float, event: Any, fx: Dict[str, Any],
                          obs: Observation, src: _Src) -> None:
        ip, dst = event.src_ip, event.dst_ip
        names = fx["mdns_answer_names"] or fx["mdns_record_names"]
        multicast = not fx["mdns_is_unicast_response"]
        solicited = any(
            (t := self._q_name_last.get(n)) is not None
            and 0 <= ts - t[0] <= self.p.solicit_window for n in names)
        if multicast:
            obs.solicited = solicited
            obs.is_announcement = not solicited
        else:
            matched = any(
                (t := self._q_src_name_last.get((dst, n))) is not None
                and 0 <= ts - t <= self.p.query_match_window for n in names)
            special = self._q_src_special.get(dst)
            matched = matched or (special is not None
                                  and 0 <= ts - special <= self.p.query_match_window)
            obs.solicited = matched
            obs.unsolicited_unicast = not matched
            src.unicast_dsts.append((ts, dst))
        src.packets.append((ts, "r", obs.is_announcement, fx["mdns_record_count"]))
        for n in fx["mdns_record_names"]:
            src.names.append((ts, n))
        # service novelty facts (evaluated BEFORE this packet updates the baseline);
        # the rule decides what counts as warmed-up / novel with its own params.
        seg_age = ts - self._first_ts if self._first_ts is not None else 0.0
        for st in fx["mdns_service_types_advertised"]:
            obs.services.append(ServiceObs(st, st not in self._svc_first_seen,
                                           len(self._svc_first_seen), seg_age))
            src.svc_types.append((ts, st))
            self._svc_first_seen.setdefault(st, ts)
        if ip in self._reflectors:
            return
        mac = str((event.payload or {}).get("src_mac") or "").lower()
        ident = f"mac:{mac}" if (self.p.identity_mode == "mac" and mac) else ip
        for c in fx["mdns_claims"]:
            co = self._observe_claim(ts, ident, ip, c, src)
            if co is not None:
                obs.claims.append(co)

    # -- claims ------------------------------------------------------------
    def _established(self, c: _Claim) -> bool:
        return ((c.last_seen - c.first_seen) >= self.p.established_age
                or c.count >= self.p.established_min_count)

    def _live(self, c: _Claim, ts: float) -> bool:
        return c.goodbye_ts is None and c.expires > ts

    def _observe_claim(self, ts: float, ident: str, ip: str, c: Dict[str, Any],
                       src: _Src) -> Optional[ClaimObs]:
        kind, name = c["kind"], c["name"]
        key = instance_key(name) if kind == "instance" else host_key(name, c["source"])
        ownership = not (c["source"] == "PTR" and not c["is_goodbye"])
        co = ClaimObs(kind=kind, name=name, source=c["source"], claimant=ip,
                      claimant_id=ident, ttl=c["ttl"], is_goodbye=c["is_goodbye"], ts=ts,
                      addrs=tuple(c.get("addrs", ())), target=c.get("target"),
                      port=c.get("port"), ownership=ownership)
        if not ownership:
            if len(src.claimed) < 4096 or name in src.claimed:
                src.claimed[name] = ts
            return co
        sub = self._subjects.get(key)
        if c["is_goodbye"]:
            if sub is None:
                return None
            self._apply_goodbye(sub, ident, ip, c, ts, co)
            sub.last_activity = ts
            return co
        if sub is None:
            if len(self._subjects) >= self.p.max_subjects:
                self._prune(ts)
                if len(self._subjects) >= self.p.max_subjects:
                    return co  # saturated: degrade gracefully instead of unbounded growth
            sub = self._subjects[key] = _Subject(kind, name, ts)
            co.first_claim = True
        self._apply_live_claim(sub, ident, ip, c, ts, co)
        sub.last_activity = ts
        if len(src.claimed) < 4096 or name in src.claimed:
            src.claimed[name] = ts
        return co

    # -- address-set helpers (per IP family) ---------------------------------
    @staticmethod
    def _fam(addrs: frozenset, v6: bool) -> frozenset:
        return frozenset(a for a in addrs if (":" in a) == v6)

    @classmethod
    def _merge_families(cls, old: frozenset, new: frozenset) -> frozenset:
        """Replace only the IP families present in *new*; keep the rest."""
        out = set(old)
        for v6 in (False, True):
            fam = cls._fam(new, v6)
            if fam:
                out = {a for a in out if (":" in a) != v6} | set(fam)
        return frozenset(out)

    @classmethod
    def _compare_addrs(cls, a: frozenset, b: frozenset) -> Optional[str]:
        """'same' | 'overlap' | 'disjoint' over families present on BOTH sides;
        None when nothing is comparable (e.g. IPv4-only vs IPv6-only)."""
        rel = []
        for v6 in (False, True):
            fa, fb = cls._fam(a, v6), cls._fam(b, v6)
            if fa and fb:
                rel.append("same" if fa == fb else "overlap" if (fa & fb) else "disjoint")
        if not rel:
            return None
        if all(r == "same" for r in rel):
            return "same"
        if all(r == "disjoint" for r in rel):
            return "disjoint"
        return "overlap"

    def _is_sibling_dup(self, mine: _Claim, ip: str, ts: float, last_ts: Optional[float]) -> bool:
        """Same NIC announcing the same message from its other IP address
        (IPv4 + IPv6 copies a few ms apart) -- one logical announcement."""
        return (last_ts is not None and mine.last_ip != ip
                and 0 <= ts - last_ts <= self.p.sibling_dedupe)

    def _apply_goodbye(self, sub: _Subject, ident: str, ip: str, c: Dict[str, Any],
                       ts: float, co: ClaimObs) -> None:
        mine = sub.claims.get(ident)
        others = [o for o in sub.claims.values() if o.ip != ident and self._live(o, ts)]
        if mine is not None:
            co.claimant_known = True
            gone = c.get("goodbye_addrs") or ()
            if sub.kind == "host" and gone and mine.addrs - frozenset(gone):
                mine.addrs = mine.addrs - frozenset(gone)   # partial: other addrs remain
            else:
                mine.goodbye_ts = ts
            last = mine.goodbye_times[-1] if mine.goodbye_times else None
            if not self._is_sibling_dup(mine, ip, ts, last):
                mine.goodbye_times.append(ts)
            mine.last_ip = ip
            co.own_goodbye_ts = tuple(mine.goodbye_times)
            sub.last_goodbye = (ts, ident, ident, ip, ip)
        elif others:
            victim = max(others, key=lambda o: (self._established(o), o.last_seen))
            co.third_party_goodbye = True
            co.goodbye_victim_established = self._established(victim)
            co.owner_ip, co.owner_id = victim.last_ip, victim.ip
            sub.last_goodbye = (ts, ident, victim.ip, ip, victim.last_ip)
            # the victim's claim is intentionally left intact: it is still
            # heard from, so a following takeover is a live conflict.

    def _apply_live_claim(self, sub: _Subject, ident: str, ip: str, c: Dict[str, Any],
                          ts: float, co: ClaimObs) -> None:
        addrs = frozenset(c.get("addrs", ()))
        target = c.get("target")
        mine = sub.claims.get(ident)
        co.claimant_known = mine is not None
        incumbent = next(iter(sub.known_owners.items()), None)  # first-established identity
        co.claimant_is_known_owner = incumbent is not None and incumbent[0] == ident
        others = [o for o in sub.claims.values() if o.ip != ident and self._live(o, ts)]
        if others:
            prior = max(others, key=lambda o: (self._established(o), o.last_seen))
            co.owner_ip, co.owner_id = prior.last_ip, prior.ip
            co.owner_established = self._established(prior)
            co.owner_age_s = ts - prior.last_seen
            co.owner_ttl = prior.ttl
            co.owner_addrs = tuple(sorted(prior.addrs))
            if sub.kind == "host":
                co.identical_rdata = bool(addrs) and addrs == prior.addrs
            else:
                same_target = (target is None and prior.target is None) or target == prior.target
                rel = self._compare_addrs(addrs, prior.addrs)
                co.identical_rdata = same_target and co.port == prior.port and rel in (None, "same")
        # divergence from the *established* identity of this subject.
        # Judged against the INCUMBENT only (a later claimant that becomes
        # "established" by announcing often must not launder its own identity),
        # and per IP family (an IPv4-only vs IPv6-only announcement is not evidence).
        if incumbent is not None and not co.claimant_is_known_owner:
            kaddrs, ktarget = incumbent[1][0], incumbent[1][1]
            if addrs and kaddrs and self._compare_addrs(addrs, kaddrs) == "disjoint":
                co.divergence_kind = "addr_disjoint"
            elif sub.kind == "instance" and target and ktarget and target != ktarget:
                co.divergence_kind = "target_changed"
        # flush -> claim sequence
        gb = sub.last_goodbye
        if gb is not None:
            lat = ts - gb[0]
            if 0 <= lat <= self.p.flush_retention and ident != gb[2]:
                co.flush_latency_s, co.flush_sender, co.flush_victim = lat, gb[3], gb[4]
        # update this identity's claim
        if mine is None:
            mine = sub.claims[ident] = _Claim(ident, ts)
        last_ts = mine.announce_ts[-1] if mine.announce_ts else None
        dup = self._is_sibling_dup(mine, ip, ts, last_ts)
        if not dup:
            mine.announce_ts.append(ts)
            mine.count += 1
        co.announce_ts = tuple(mine.announce_ts)
        mine.last_seen = ts
        mine.last_ip = ip
        mine.ttl = c["ttl"]
        mine.expires = ts + min(c["ttl"], self.p.max_ttl_horizon)
        mine.addrs = self._merge_families(mine.addrs, addrs) if addrs else mine.addrs
        mine.target, mine.port = target, c.get("port")
        mine.goodbye_ts = None
        if self._established(mine):
            if ident in sub.known_owners or co.owner_live:
                sub.known_owners[ident] = (mine.addrs, target, ts)   # in place / appended: not incumbent
            else:
                # No live rival.  Incumbency changes hands only if the incumbent has been
                # SILENT for incumbent_handover_seconds -- a goodbye/TTL lapse alone (e.g. a
                # service that flaps every few seconds) must not let a newcomer take over.
                inc = next(iter(sub.known_owners), None)
                inc_claim = sub.claims.get(inc) if inc is not None else None
                if inc_claim is None or ts - inc_claim.last_seen >= self.p.handover:
                    sub.known_owners = {ident: (mine.addrs, target, ts)}
                else:
                    sub.known_owners[ident] = (mine.addrs, target, ts)
        if not sub.owner_history or sub.owner_history[-1][1] != ident:
            sub.owner_history.append((ts, ident))
        co.owner_change_ts = tuple(t for t, _ in sub.owner_history)
