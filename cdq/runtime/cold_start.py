
import sys, time, json
t0 = time.perf_counter()
base, nthread = sys.argv[1], int(sys.argv[2])
sys.path.insert(0, base + "/src")
def mem():
    """Process-own resident memory (MB): VmRSS = current, VmHWM = peak of this process (not inherited across exec)."""
    d = {}
    try:
        for line in open("/proc/self/status"):
            if line.startswith(("VmRSS:", "VmHWM:")):
                k, v = line.split(":")[0], float(line.split()[1]) / 1024.0
                d[k] = round(v, 1)
    except Exception:
        pass
    return d
m0 = mem()
import numpy as np, xgboost as xgb
t_imp, m_imp = time.perf_counter(), mem()
bst = xgb.Booster(); bst.load_model(base + "/models/xgb_pilot.json"); bst.set_param({"nthread": nthread})
t_mod, m_mod = time.perf_counter(), mem()
import cdq_composer as C
feats = json.load(open(base + "/cell3_model_log.json"))["features"]
C.load(feats, base + "/bank/phrase_bank_device.json", base + "/runtime/device_lookup.json",
       base + "/runtime/device_intervals.json", base + "/bank/ndpi_ids.json")
t_bank, m_bank = time.perf_counter(), mem()
x = json.load(open(base + "/runtime/cold_start_flow.json"))
X = np.array([[x[f] for f in feats]], dtype=np.float32)
c = bst.predict(xgb.DMatrix(X, feature_names=feats), pred_contribs=True)[0]
out = C.compose(x, c, render=True)
t_first, m_first = time.perf_counter(), mem()
print(json.dumps({"import_s": t_imp - t0, "load_model_s": t_mod - t_imp, "load_bank_s": t_bank - t_mod,
                  "first_explanation_s": t_first - t_bank, "total_s": t_first - t0,
                  "mem_MB": {"start": m0, "after_import": m_imp, "after_model": m_mod, "after_bank": m_bank, "after_first": m_first},
                  "summary": out["summary"]}))
