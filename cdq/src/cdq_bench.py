
"""cdq_bench: shared latency / throughput harness (one protocol for every explanation method)."""
import gc, time, random
import numpy as np, pandas as pd

VERSION = "1.1"
CHANGELOG = {"1.0": "initial harness", "1.1": "robust summaries: p50-based batch-1 throughput, 5%-trimmed mean, tail share (> 3x p50)"}

def run(methods, X, recs, cfg, set_threads, log=print):
    """methods: {name: fn(X_batch, records_batch)}. Returns one row per timed call."""
    rows, rng, n = [], random.Random(cfg["seed"]), len(X)
    for t in cfg["threads"]:
        set_threads(t)
        for rep in range(cfg["reps"]):
            combos = [(m, b) for m in methods for b in cfg["batch_sizes"]]
            rng.shuffle(combos)
            t_rep = time.perf_counter()
            for m, b in combos:
                fn = methods[m]
                if b == 1:
                    calls, nw = [(i, i + 1) for i in range(cfg["n_latency_flows"])], cfg["warmup_calls_batch1"]
                else:
                    nb = max(1, cfg["flows_per_batched_config"] // b)
                    calls = [((k * b) % (n - b + 1), (k * b) % (n - b + 1) + b) for k in range(nb)]
                    nw = cfg["warmup_calls_batched"]
                for s, e in calls[:nw]:
                    fn(X[s:e], recs[s:e])
                gc.collect(); gc.disable()
                try:
                    for k, (s, e) in enumerate(calls):
                        t0 = time.perf_counter_ns()
                        fn(X[s:e], recs[s:e])
                        rows.append((t, rep, m, b, k, e - s, time.perf_counter_ns() - t0))
                finally:
                    gc.enable()
            log(f"  threads={t} rep={rep + 1}/{cfg['reps']} done in {time.perf_counter() - t_rep:.0f}s")
    return pd.DataFrame(rows, columns=["threads", "rep", "method", "batch", "call", "n_flows", "ns"])

def _tmean(s, q=0.05):
    lo, hi = s.quantile(q), s.quantile(1 - q)
    return s[(s >= lo) & (s <= hi)].mean()

def summarize(raw):
    lat = raw[raw.batch == 1].assign(ms=lambda d: d.ns / 1e6)
    g = lat.groupby(["threads", "method"]).ms
    L = g.agg(p50=lambda s: s.quantile(.5), p95=lambda s: s.quantile(.95), p99=lambda s: s.quantile(.99),
              mean="mean", tmean5=_tmean).reset_index()
    tail = lat.merge(L[["threads", "method", "p50"]], on=["threads", "method"])
    tail = tail.assign(spike=tail.ms > 3 * tail.p50).groupby(["threads", "method"]).spike.mean().rename("tail_share_gt3x_p50").reset_index()
    rp = lat.groupby(["threads", "method", "rep"]).ms.median().groupby(["threads", "method"]).agg(
        rep_p50_min="min", rep_p50_max="max").reset_index()
    L = L.merge(tail, on=["threads", "method"]).merge(rp, on=["threads", "method"])
    L["flows_per_s_from_p50"] = 1000.0 / L.p50
    thr = raw.groupby(["threads", "method", "batch", "rep"]).agg(n=("n_flows", "sum"), ns=("ns", "sum")).reset_index()
    thr["flows_per_s"] = thr.n / (thr.ns / 1e9)
    thr["us_per_flow"] = thr.ns / thr.n / 1e3
    T = thr.groupby(["threads", "method", "batch"]).agg(flows_per_s=("flows_per_s", "median"), fps_min=("flows_per_s", "min"),
                                                         fps_max=("flows_per_s", "max"), us_per_flow=("us_per_flow", "median")).reset_index()
    b1 = L.set_index(["threads", "method"]).flows_per_s_from_p50
    T.loc[T.batch == 1, "flows_per_s"] = [b1[(t, m)] for t, m in zip(T.loc[T.batch == 1, "threads"], T.loc[T.batch == 1, "method"])]
    T.loc[T.batch == 1, "us_per_flow"] = 1e6 / T.loc[T.batch == 1, "flows_per_s"]
    return L, T
