"""mdns_recon: service-discovery enumeration (meta-query / PTR sweeps)."""

from typing import Any, Dict, List

from .base import Candidate, MDNSRuleBase
from .constants import RULE_RECON
from .state import Observation
from .util import clip, log_saturate


class MDNSReconRule(MDNSRuleBase):
    rule_id = RULE_RECON
    reason_prefix = "mDNS service enumeration"

    def candidates(self, event: Any, fx: Dict[str, Any], obs: Observation) -> List[Candidate]:
        if obs.is_response or fx["mdns_is_probe"]:
            return []
        if not (fx["mdns_meta_query_count"] or fx["mdns_service_type_queries"]
                or fx["mdns_ptr_query_names"]):
            return []
        pr, w, bw = self.section, self.window, self.burst_window
        v = self.mdns_state.recon_view(event.src_ip, w, bw)
        if v.enum_total < pr["min_samples"]:
            return []
        r = bw / w
        share = v.enum_burst_max / v.enum_total if v.enum_total else 0.0
        burst = clip((share - r) / (1.0 - r))
        f = {
            "meta_service_query_volume": log_saturate(v.meta_count, pr["meta_cap"]),
            "service_type_sweep_breadth": clip(v.distinct_service_types / pr["breadth_cap"]),
            "ptr_enumeration_rate": log_saturate(v.distinct_ptr_names_burst, pr["ptr_names_cap"]),
            "burst_clustering": burst,
        }
        tags = [t for t, ok in (("meta_query_volume", f["meta_service_query_volume"] > 0.5),
                                ("wide_service_sweep", f["service_type_sweep_breadth"] >= 0.6),
                                ("bursty", burst >= 0.5)) if ok]
        raw = {
            "enumeration_queries_in_window": v.enum_total, "meta_queries": v.meta_count,
            "distinct_service_types": v.distinct_service_types,
            "distinct_ptr_names_in_burst_window": v.distinct_ptr_names_burst,
            "max_enumeration_in_burst_window": v.enum_burst_max,
            "burst_share": round(share, 3), "window_seconds": w,
            "burst_window_seconds": bw,
        }
        return [Candidate(normalized=f, raw=raw, entity_ip=event.src_ip,
                          cooldown_key=event.src_ip, tags=tags,
                          allowlisted=self._is_trusted(event.src_ip),
                          context={"window_seconds": w})]
