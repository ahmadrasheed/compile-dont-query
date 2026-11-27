
"""cdq_composer: runtime explanation composer for 'Compile, Don't Query' (no LLM at runtime)."""
import json, math
import numpy as np
import cdq_decoders as D

VERSION = "1.1"
CHANGELOG = {"1.0": "initial composer",
             "1.1": "ICMP fields on non-ICMP flows rendered as the raw number (bank phrase states it is a NetFlow artifact); 0 -> '0 (not an ICMP flow)'"}
CONFIG = {
    "n_support": 3,
    "n_oppose": 1,
    "decision_rule": "attack if margin = sum of contributions incl. bias > 0 (equivalent to prob > 0.5)",
    "support_rule": "features with contribution * sign(decision) > 0, ranked by magnitude (stable sort)",
    "oppose_rule": "feature with the most negative contribution * sign(decision), only if < 0",
    "key_priority": ["degenerate key if the value is not meaningful for this flow",
                     "interval key (feature, interval, direction)", "fallback key (feature, direction)"],
    "value_rendering": "deterministic decoders; TCP flags read with the IP protocol; ICMP fields on non-ICMP flows rendered as raw number",
    "registers": ["analyst", "operator"],
    "summary_template": "<verdict> (attack probability <p:.2f>). Main evidence: <short names>. Main counter-evidence: <short name>.",
    "payload_format": {"v": "format version (1)", "p": "attack probability, 3 dp", "y": "decision (1 attack / 0 benign)",
                       "pr": "IP protocol number", "ev": "list of [key_id, raw value, contribution (6 dp), role (1 support / 0 oppose)]"},
}
_stat = {"MIN": "min", "MAX": "max", "AVG": "avg", "STDDEV": "std"}
SHORT = {"L4_DST_PORT": "destination port", "PROTOCOL": "IP protocol", "L7_PROTO": "application protocol",
         "IN_BYTES": "bytes from client", "OUT_BYTES": "bytes from server", "IN_PKTS": "packets from client",
         "OUT_PKTS": "packets from server", "TCP_FLAGS": "TCP flags", "CLIENT_TCP_FLAGS": "client TCP flags",
         "SERVER_TCP_FLAGS": "server TCP flags", "FLOW_DURATION_MILLISECONDS": "flow duration",
         "DURATION_IN": "client-side duration", "DURATION_OUT": "server-side duration", "MIN_TTL": "minimum TTL",
         "MAX_TTL": "maximum TTL", "LONGEST_FLOW_PKT": "longest packet", "SHORTEST_FLOW_PKT": "shortest packet",
         "MIN_IP_PKT_LEN": "smallest IP packet", "MAX_IP_PKT_LEN": "largest IP packet",
         "SRC_TO_DST_SECOND_BYTES": "client byte rate", "DST_TO_SRC_SECOND_BYTES": "server byte rate",
         "RETRANSMITTED_IN_BYTES": "client retransmitted bytes", "RETRANSMITTED_IN_PKTS": "client retransmitted packets",
         "RETRANSMITTED_OUT_BYTES": "server retransmitted bytes", "RETRANSMITTED_OUT_PKTS": "server retransmitted packets",
         "SRC_TO_DST_AVG_THROUGHPUT": "client throughput", "DST_TO_SRC_AVG_THROUGHPUT": "server throughput",
         "NUM_PKTS_UP_TO_128_BYTES": "packets up to 128 bytes", "NUM_PKTS_128_TO_256_BYTES": "packets of 128-256 bytes",
         "NUM_PKTS_256_TO_512_BYTES": "packets of 256-512 bytes", "NUM_PKTS_512_TO_1024_BYTES": "packets of 512-1024 bytes",
         "NUM_PKTS_1024_TO_1514_BYTES": "packets of 1024-1514 bytes", "TCP_WIN_MAX_IN": "client TCP window",
         "TCP_WIN_MAX_OUT": "server TCP window", "ICMP_TYPE": "ICMP type/code", "ICMP_IPV4_TYPE": "ICMP type",
         "DNS_QUERY_TYPE": "DNS query type", "DNS_TTL_ANSWER": "DNS answer TTL", "FTP_COMMAND_RET_CODE": "FTP reply code"}
for _d in ("SRC_TO_DST", "DST_TO_SRC"):
    for _s in _stat:
        SHORT[f"{_d}_IAT_{_s}"] = f"{'client' if _d == 'SRC_TO_DST' else 'server'} packet gap ({_stat[_s]})"

_S = {}

def load(feats, phrase_bank_path, lookup_path, intervals_path, ndpi_path):
    D.load_ndpi(ndpi_path)
    _S["feats"] = list(feats)
    _S["phr"] = json.load(open(phrase_bank_path))
    _S["look"] = json.load(open(lookup_path))
    _S["kfeat"] = {kid: k.split("|")[0] for k, kid in _S["look"].items()}
    iv = json.load(open(intervals_path))
    _S["bounds"] = {f: np.array(s["b"]) for f, s in iv.items() if s["kind"] == "numeric"}
    _S["codes"] = {f: {float(v): i for i, v in enumerate(s["b"])} for f, s in iv.items() if s["kind"] != "numeric"}

def interval(f, v):
    if f in _S["bounds"]:
        return int(np.searchsorted(_S["bounds"][f], v, side="right"))
    c = _S["codes"][f]
    return c.get(float(v), len(c))

def value_text(f, v, kind, proto):
    if kind == "degenerate":
        return D.fmt(v, D.FD[f][1])
    ctx = {"PROTOCOL": proto}
    if f in D.BITMASK:
        return D.tcp_flags(v, ctx)
    if f in ("ICMP_TYPE", "ICMP_IPV4_TYPE"):
        if int(proto) not in (1, 58):                 # non-ICMP flow: the field carries no ICMP message
            return f"{int(v):,}" if int(v) else "0 (not an ICMP flow)"
        return D.icmp_combined(v, ctx) if f == "ICMP_TYPE" else D.icmp_type(v, ctx)
    return D.decode(f, v)

def _select(c):
    margin = float(c.sum()); y = int(margin > 0); p = 1.0 / (1.0 + math.exp(-margin))
    sup = c[:-1] * (1 if y else -1)
    order = np.argsort(-sup, kind="stable")
    sel = [int(j) for j in order[:CONFIG["n_support"]] if sup[j] > 0]
    opp = [int(j) for j in order[::-1][:CONFIG["n_oppose"]] if sup[j] < 0]
    return y, round(p, 3), sel, opp

def _render(y, p, proto, ev):
    for e in ev:
        val = value_text(e["feature"], e["raw"], e["key_kind"], proto)
        a, o = _S["phr"][e["key_id"]]
        e.update(value=val, short=SHORT[e["feature"]], analyst=a.replace("{value}", val), operator=o.replace("{value}", val))
    names = ", ".join(e["short"] for e in ev if e["role"] == "support")
    opp = [e["short"] for e in ev if e["role"] == "oppose"]
    verdict = "ALERT: classified as attack" if y else "No alert: classified as benign"
    summary = f"{verdict} (attack probability {p:.2f}). Main evidence: {names}." + (f" Main counter-evidence: {opp[0]}." if opp else "")
    return {"summary": summary, "evidence": ev}

def compose(x, c, render=True):
    """x: dict feature -> raw value; c: contributions incl. bias. render=False -> payload only (on-device mode)."""
    F, L = _S["feats"], _S["look"]
    y, p, sel, opp = _select(c)
    proto = int(x["PROTOCOL"]); ev = []
    for j, role in [(j, "support") for j in sel] + [(j, "oppose") for j in opp]:
        f = F[j]; v = float(x[f]); d = "attack" if c[j] > 0 else "benign"
        kd = f"{f}|-2|{d}"
        if kd in L and D.degenerate(f, x):
            kid, kind = L[kd], "degenerate"
        else:
            kid = L.get(f"{f}|{interval(f, v)}|{d}")
            kind = "interval" if kid else "fallback"
            kid = kid or L[f"{f}|-1|{d}"]
        ev.append({"role": role, "feature": f, "raw": v, "contrib": round(float(c[j]), 6), "key_id": kid, "key_kind": kind})
    payload = json.dumps({"v": 1, "p": p, "y": y, "pr": proto,
                          "ev": [[e["key_id"], e["raw"], e["contrib"], int(e["role"] == "support")] for e in ev]},
                         separators=(",", ":"))
    out = {"pred": y, "prob": p, "evidence": ev, "payload": payload}
    if render:
        out.update(_render(y, p, proto, ev))
    return out

def render_payload(payload):
    """SOC-side reconstruction from the compact alert payload (same bank, same decoders)."""
    j = json.loads(payload); kinds = {"K": "interval", "F": "fallback", "D": "degenerate"}
    ev = [{"role": "support" if r else "oppose", "feature": _S["kfeat"][kid], "raw": raw, "contrib": cb,
           "key_id": kid, "key_kind": kinds[kid[0]]} for kid, raw, cb, r in j["ev"]]
    return {"pred": j["y"], "prob": j["p"], "payload": payload, **_render(j["y"], j["p"], j["pr"], ev)}
