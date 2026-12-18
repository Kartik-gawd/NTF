"""mdns_service_anomaly: sensitive / unexpected / suspiciously-formed services."""

import re
from typing import Any, Dict, List, Optional

from .base import Candidate, MDNSRuleBase
from .constants import RULE_SERVICE_ANOMALY
from .state import Observation
from .util import linear_scale


class MDNSServiceAnomalyRule(MDNSRuleBase):
    rule_id = RULE_SERVICE_ANOMALY
    reason_prefix = "mDNS anomalous service advertisement"

    def __init__(self, *a: Any, **kw: Any):
        super().__init__(*a, **kw)
        self._re_cache: Optional[List[Any]] = None

    def _benign_regexes(self) -> List[Any]:
        if self._re_cache is None:
            self._re_cache = [re.compile(p, re.IGNORECASE) for p in
                              self.section.get("benign_instance_regexes", [])]
        return self._re_cache

    def candidates(self, event: Any, fx: Dict[str, Any], obs: Observation) -> List[Candidate]:
        if not obs.is_response:
            return []
        pr, w = self.section, self.window
        sensitive_types = set(pr["sensitive_service_types"])
        sensitive_ports = set(pr["sensitive_ports"])
        fanout = self.mdns_state.src_service_fanout(event.src_ip, w)
        svc_obs = {s.service_type: s for s in obs.services}
        out: List[Candidate] = []
        for ad in fx["mdns_advertisements"]:
            stype, port = ad["service_type"], ad["port"]
            expected = pr["service_ports"].get(stype)
            mismatch = pr["mismatch_strength"] if (port is not None and expected
                                                   and port not in expected) else 0.0
            so = svc_obs.get(stype)
            warmed = bool(so and so.known_types >= pr["novelty_min_service_types"]
                          and so.segment_age_s >= pr["novelty_warmup_seconds"])
            novel = pr["novel_type_strength"] if (so and so.novel_on_segment and warmed) else 0.0
            fan = linear_scale(fanout, pr["fanout_baseline"], pr["fanout_cap"]) if so else 0.0
            unusual = max(mismatch, novel, fan)
            t_s, p_s = stype in sensitive_types, port in sensitive_ports
            ss = pr["sensitive_strengths"]
            sensitive = ss["type_and_port"] if (t_s and p_s) else ss["type_only"] if t_s \
                else ss["port_only"] if p_s else 0.0
            txt_f = (linear_scale(ad["txt_entropy"], pr["txt_entropy_lo"], pr["txt_entropy_hi"])
                     if ad["txt_len"] >= pr["txt_min_len"] else 0.0)
            ls = ad["label_stats"]
            rand = 0.0
            # Whitespace => human-readable name ("Office Printer"): never random.
            if ls["length"] >= pr["randomness_min_len"] and not ls["has_space"] and not any(
                    rx.search(ad["instance"]) for rx in self._benign_regexes()):
                rand = linear_scale(ls["entropy"], pr["rand_entropy_lo"], pr["rand_entropy_hi"])
                if ls["hexlike"]:
                    rand = max(rand, pr["hexlike_strength"])
            f = {"unusual_service_signature": unusual, "sensitive_port_advertisement": sensitive,
                 "txt_attribute_entropy": txt_f, "instance_randomness": rand}
            tags = [t for t, ok in (("port_mismatch", mismatch > 0), ("novel_service_type", novel > 0),
                                    ("service_fanout", fan > 0), ("sensitive_service", sensitive > 0),
                                    ("high_entropy_txt", txt_f >= 0.5),
                                    ("random_instance_name", rand >= 0.5)) if ok]
            raw = {
                "instance": ad["name"], "service_type": stype, "port": port,
                "target": ad["target"], "advertised_via": ad["source"],
                "expected_ports": expected, "txt_len": ad["txt_len"],
                "txt_entropy": round(ad["txt_entropy"], 3),
                "instance_label_entropy": round(ls["entropy"], 3),
                "instance_hexlike": ls["hexlike"],
                "source_service_fanout": fanout if so else 0,
                "novel_on_segment": bool(so and so.novel_on_segment),
                "segment_warmed_up": warmed,
            }
            out.append(Candidate(
                normalized=f, raw=raw, entity_ip=event.src_ip,
                cooldown_key=f"{event.src_ip}|{ad['name']}", service_instance=ad["name"],
                tags=tags, allowlisted=self._is_trusted(event.src_ip, ad["name"]),
                context={"window_seconds": w}))
        return out
