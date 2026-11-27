
"""cdq_env: capture the execution environment for reproducibility."""
import os, sys, platform, subprocess, datetime, importlib

PKGS = ["numpy", "pandas", "xgboost", "sklearn", "scipy", "pyarrow", "requests", "psutil"]

def _cpu_model():
    try:
        lines = open("/proc/cpuinfo").read().splitlines()
    except Exception:
        return platform.processor() or None
    names = [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("model name")]
    if not names:                                   # ARM boards (e.g. Raspberry Pi) use "Model" / "Hardware"
        names = [l.split(":", 1)[1].strip() for l in lines if l.startswith(("Model", "Hardware"))]
    return names[0] if names else (platform.processor() or None)

def capture(extra=()):
    info = {"timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
            "cpu_model": _cpu_model(), "logical_cores": os.cpu_count(), "colab": "google.colab" in sys.modules}
    try:
        import psutil
        info["physical_cores"] = psutil.cpu_count(logical=False)
        info["ram_GB"] = round(psutil.virtual_memory().total / 1e9, 1)
        fr = psutil.cpu_freq()
        info["cpu_freq_MHz"] = round(fr.max or fr.current, 0) if fr else None
    except Exception:
        pass
    for p in ("/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/cpu/cpu.cfs_quota_us"):
        try:
            info["cgroup_cpu_limit"] = open(p).read().strip(); break
        except Exception:
            pass
    try:
        g = subprocess.run(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"], capture_output=True, text=True, timeout=10)
        info["gpu"] = g.stdout.strip() or None
    except Exception:
        info["gpu"] = None
    pk = {}
    for name in list(PKGS) + list(extra):
        try:
            pk[name] = getattr(importlib.import_module(name), "__version__", "?")
        except Exception:
            pk[name] = None
    info["packages"] = pk
    return info
