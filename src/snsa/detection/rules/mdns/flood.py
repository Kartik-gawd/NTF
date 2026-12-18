"""mdns_flood: multicast storming and reflection-style response amplification."""

import math
from typing import Any, Dict, List

from .base import Candidate, MDNSRuleBase
from .constants import RULE_FLOOD
from .state import Observation
from .util import clip, log_saturate


class MDNSFloodRule(MDNSRuleBase):
    rule_id = RULE_FLOOD
    reason_prefix = "mDNS flood"

    def candidates(self, event: Any, fx: Dict[str, Any], obs: Observation) -> List[Candidate]:
        pr, w, bw = self.section, self.window, self.burst_window
        v = self.mdns_state.flood_view(event.src_ip, w, bw)
        if v.packets < pr["min_samples"]:
            return []
        ratio = v.responses / max(1, v.segment_queries)
        amp = 0.0
        if v.responses >= pr["min_samples"] and ratio > 1.0:
            amp = clip(math.log(ratio) / math.log(pr["amplification_cap_ratio"]))
        f = {
            "packet_rate_volume": log_saturate(v.packets, pr["volume_cap"]),
            "announcement_burst_rate": log_saturate(v.announcements_burst, pr["announce_burst_cap"]),
            "response_amplification_ratio": amp,
            "unique_names_announced": log_saturate(v.distinct_names, pr["names_cap"]),
        }
        tags = [t for t, ok in (("high_packet_volume", f["packet_rate_volume"] >= 0.7),
                                ("announcement_burst", f["announcement_burst_rate"] >= 0.5),
                                ("response_amplification", amp >= 0.5),
                                ("many_names", f["unique_names_announced"] >= 0.7)) if ok]
        raw = {
            "packets_in_window": v.packets, "queries": v.queries, "responses": v.responses,
            "announcements_in_burst_window": v.announcements_burst,
            "distinct_names": v.distinct_names, "record_count": v.records,
            "response_to_segment_query_ratio": round(ratio, 3),
            "unicast_response_destinations": v.unicast_dsts,
            "segment_queries_in_window": v.segment_queries,
        }
        return [Candidate(normalized=f, raw=raw, entity_ip=event.src_ip,
                          cooldown_key=event.src_ip, tags=tags,
                          allowlisted=self._is_trusted(event.src_ip),
                          context={"window_seconds": w})]
