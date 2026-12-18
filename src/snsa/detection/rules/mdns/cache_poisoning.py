"""mdns_cache_poisoning: record-level injection into peers' mDNS caches.

Subjects are hostname A/AAAA records (instance-level identity is the spoofing
rule's domain).  Features relate the new claim to prior state:
  * duplicate_a_record_conflict  a different source holds a live, *different*
                                 mapping for the same name
  * ttl_override_escalation      the conflicting claim's TTL dwarfs the live one
  * flush_then_claim_latency     a goodbye (TTL=0) for the name was followed
                                 within seconds by a claim from someone other
                                 than the flushed owner (latency decays score)
  * unsolicited_unicast_answer   unicast response to a host that did not ask
"""

import math
from typing import Any, Dict, List

from .base import Candidate, MDNSRuleBase, conflict_strength
from .constants import RULE_CACHE_POISONING
from .state import Observation
from .util import clip


class MDNSCachePoisoningRule(MDNSRuleBase):
    rule_id = RULE_CACHE_POISONING
    reason_prefix = "mDNS cache poisoning"

    def candidates(self, event: Any, fx: Dict[str, Any], obs: Observation) -> List[Candidate]:
        if not obs.is_response:
            return []
        pr, w = self.section, self.window
        fw = pr["flush_claim_window_seconds"]
        out: List[Candidate] = []
        for co in obs.claims:
            if co.kind != "host" or co.is_goodbye:
                continue
            conflict = conflict_strength(co, pr["conflict_strengths"], pr["identical_rdata_factor"], w)
            ttl_f = 0.0
            ratio = 0.0
            if co.owner_live and not (co.identical_rdata and pr["identical_rdata_factor"] == 0.0):
                ratio = co.ttl / max(1, co.owner_ttl)
                if ratio >= pr["ttl_min_ratio"]:
                    ttl_f = clip(math.log(ratio) / math.log(pr["ttl_cap_ratio"]))
            latency_f = 0.0
            if co.flush_latency_s is not None and co.flush_latency_s <= fw:
                latency_f = clip(1.0 - co.flush_latency_s / fw)
            unicast_f = 1.0 if obs.unsolicited_unicast else 0.0
            tags = []
            if conflict > 0:
                tags.append("duplicate_record_conflict")
            if ttl_f > 0:
                tags.append("ttl_escalation")
            if latency_f > 0:
                tags.append("flush_then_claim")
            if unicast_f:
                tags.append("unsolicited_unicast")
            raw = {
                "claimant": co.claimant, "hostname": co.name, "addrs": list(co.addrs),
                "ttl": co.ttl, "prior_owner": co.owner_ip, "prior_addrs": list(co.owner_addrs),
                "prior_ttl": co.owner_ttl, "ttl_ratio": round(ratio, 3),
                "prior_owner_established": co.owner_established,
                "identical_rdata": co.identical_rdata, "flush_latency_s": co.flush_latency_s if (co.flush_latency_s is not None and co.flush_latency_s <= fw) else None,
                "flush_sender": co.flush_sender, "flush_victim": co.flush_victim,
                "unsolicited_unicast": obs.unsolicited_unicast, "dst_ip": obs.dst_ip,
                "claim_addr_matches_src": co.claimant in co.addrs,
            }
            out.append(Candidate(
                normalized={"duplicate_a_record_conflict": conflict,
                            "ttl_override_escalation": ttl_f,
                            "flush_then_claim_latency": latency_f,
                            "unsolicited_unicast_answer": unicast_f},
                raw=raw, entity_ip=co.claimant, cooldown_key=f"{co.claimant}|{co.name}",
                service_instance=co.name, tags=tags,
                allowlisted=self._is_trusted(co.claimant),
                context={"prior_owner": co.owner_ip, "window_seconds": w}))
        return out
