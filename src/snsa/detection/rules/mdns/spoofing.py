"""mdns_spoofing: rogue service-instance publishing / hijack.

Service-instance identity is the full instance name, independent of the IP.
The rule relates each new SRV claim to the state of that instance:
  * service_instance_conflict   another source still holds a live claim
  * rapid_reannouncement_rate   announcement rate beyond the RFC 6762 schedule
  * ip_divergence_for_known_svc a known instance now resolves somewhere else
  * goodbye_cache_flush_abuse   third-party goodbye, takeover right after a
                                flush, or goodbye flapping
"""

from typing import Any, Dict, List

from .base import Candidate, MDNSRuleBase, conflict_strength
from .constants import RULE_SPOOFING
from .state import ClaimObs, Observation
from .util import clip, log_saturate


class MDNSSpoofingRule(MDNSRuleBase):
    rule_id = RULE_SPOOFING
    reason_prefix = "mDNS service-instance spoofing"

    def candidates(self, event: Any, fx: Dict[str, Any], obs: Observation) -> List[Candidate]:
        if not obs.is_response:
            return []
        pr = self.section
        w, bw, fw = self.window, self.burst_window, pr["flush_claim_window_seconds"]
        out: List[Candidate] = []
        for co in obs.claims:
            if co.kind != "instance" or not co.ownership:
                continue
            f = dict.fromkeys(("service_instance_conflict", "rapid_reannouncement_rate",
                               "ip_divergence_for_known_svc", "goodbye_cache_flush_abuse"), 0.0)
            tags: List[str] = []
            if co.is_goodbye:
                if co.third_party_goodbye:
                    tp = pr["third_party_goodbye"]
                    f["goodbye_cache_flush_abuse"] = tp["established" if co.goodbye_victim_established
                                                        else "fresh"]
                    tags.append("third_party_goodbye")
                if co.own_goodbyes(w) > 1:
                    flap = clip((co.own_goodbyes(w) - 1) / max(1.0, pr["flap_cap"] - 1))
                    f["goodbye_cache_flush_abuse"] = max(f["goodbye_cache_flush_abuse"], flap)
                    tags.append("goodbye_flapping")
            else:
                f["service_instance_conflict"] = conflict_strength(
                    co, pr["conflict_strengths"], pr["identical_rdata_factor"], w,
                    pr["flip_bonus"], pr["flip_bonus_max"])
                if co.divergence_kind:
                    ds = pr["divergence_strengths"]
                    f["ip_divergence_for_known_svc"] = ds[
                        f"{co.divergence_kind}_{'live' if co.owner_live else 'idle'}"]
                burst_n = co.burst_count(bw)
                excess = max(0, burst_n - pr["reannounce_baseline"])
                f["rapid_reannouncement_rate"] = log_saturate(
                    excess, max(1, pr["reannounce_cap"] - pr["reannounce_baseline"]))
                if co.flush_latency_s is not None and co.flush_latency_s <= fw:
                    f["goodbye_cache_flush_abuse"] = clip(1.0 - co.flush_latency_s / fw)
                    tags.append("takeover_after_flush")
                if f["service_instance_conflict"] > 0:
                    tags.append("live_instance_conflict")
                if co.divergence_kind:
                    tags.append("ip_divergence")
                if f["rapid_reannouncement_rate"] > 0:
                    tags.append("rapid_reannouncement")
            raw = {
                "claimant": co.claimant, "instance": co.name, "source_record": co.source,
                "ttl": co.ttl, "is_goodbye": co.is_goodbye, "addrs": list(co.addrs),
                "target": co.target, "port": co.port, "prior_owner": co.owner_ip,
                "prior_owner_established": co.owner_established,
                "prior_owner_recent": co.owner_recent(w), "identical_rdata": co.identical_rdata,
                "divergence_kind": co.divergence_kind, "owner_flips_in_window": co.owner_flips(w),
                "burst_count": co.burst_count(bw), "fast_gap_count": co.fast_gap_count(bw),
                "flush_latency_s": co.flush_latency_s, "flush_sender": co.flush_sender,
                "flush_victim": co.flush_victim,
                "third_party_goodbye": co.third_party_goodbye,
                "own_goodbye_count": co.own_goodbyes(w),
            }
            out.append(Candidate(
                normalized=f, raw=raw, entity_ip=co.claimant,
                cooldown_key=f"{co.claimant}|{co.name}", service_instance=co.name,
                tags=tags, allowlisted=self._is_trusted(co.claimant, co.name),
                context={"prior_owner": co.owner_ip, "window_seconds": w}))
        return out
