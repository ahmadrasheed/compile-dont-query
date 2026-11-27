
"""cdq_templates: family-5 baseline - deterministic templates over TreeSHAP evidence (no LLM at any stage)."""
import cdq_decoders as D
import cdq_composer as C

VERSION = "1.0"
VARIANTS = {"raw": "SPLAIN-style: raw feature name, raw value, signed contribution, direction",
            "decoded": "same template with readable feature names (definitions) and our deterministic value decoders"}

def explain(x, c, variant="raw"):
    """Same evidence selection as the composer (top-3 supporting + 1 opposing TreeSHAP contributions)."""
    y, p, sel, opp = C._select(c)
    F, proto, ev = C._S["feats"], int(x["PROTOCOL"]), []
    for j, role in [(j, "support") for j in sel] + [(j, "oppose") for j in opp]:
        f, v, cj = F[j], float(x[F[j]]), float(c[j])
        d = "toward attack" if cj > 0 else "toward benign"
        if variant == "raw":
            txt = f"{f} = {v:g} (contribution {cj:+.3f}, {d})."
        else:
            deg = D.degenerate(f, x)
            val = C.value_text(f, v, "degenerate" if deg else "interval", proto)
            txt = f"{D.FD[f][0]}: {val}{' (not meaningful for this flow)' if deg else ''} (contribution {cj:+.3f}, {d})."
        ev.append({"role": role, "feature": f, "raw": v, "contrib": round(cj, 6), "text": txt})
    name = (lambda e: e["feature"]) if variant == "raw" else (lambda e: C.SHORT[e["feature"]])
    sup = [e for e in ev if e["role"] == "support"]; op = [e for e in ev if e["role"] == "oppose"]
    verdict = "ALERT: classified as attack" if y else "No alert: classified as benign"
    summary = (f"{verdict} (attack probability {p:.2f}). Top features: {', '.join(name(e) for e in sup)}."
               + (f" Strongest opposing feature: {name(op[0])}." if op else ""))
    return {"pred": y, "prob": p, "summary": summary, "evidence": ev}
