# Compile, Don't Query: Explaining Intrusion Alerts on IoT Edge Devices

All code, intermediate files and results of the paper. An offline language model writes one
checked phrase per (feature, value interval, direction) key of a trained XGBoost model; on the
device, exact TreeSHAP contributions select the evidence and the explanation is composed from the
phrase bank and deterministic NetFlow decoders, with no language model at runtime.

## Layout
- `notebooks/`  the Colab notebook(s) that produced every result, cell by cell
- `cdq/`        working folder for NF-ToN-IoT-v3; `cdq/cic/` the same for NF-CSE-CIC-IDS2018-v3
  - `src/` decoders, composer, templates; `models/` XGBoost models; `bank/` phrase banks, keys,
    intervals, audit, raw LLM replies (`llm_raw/`)
  - `prereg/` evaluation protocols with SHA-256 files, rubric, evaluated alert IDs
  - `runtime/eval/` explanations of all methods, fact sheets, judge verdicts, human calibration, results
  - `prereg/archive*` superseded drafts and copies, kept for transparency; they are not used for any reported result
- `cdq/bench*`, `cdq/pi_results/` Colab and Raspberry Pi 4 benchmarks; `cdq/paper/` figures
- `MANIFEST.json` SHA-256 of every file

## Data
The flow tables are not redistributed. Download NF-ToN-IoT-v3 and NF-CSE-CIC-IDS2018-v3 from the
NetFlow v3 collection (University of Queensland) and run the notebook from the first cell; sampling,
splitting and alert selection use fixed seeds. Files larger than 50 MB are in the Zenodo record.

## Licence
Code (`.py`, `.ipynb`) is under the MIT licence (`LICENSE`). All other files (models, banks,
texts, verdicts, results, figures) are under CC BY 4.0.

## API keys
The notebooks read keys from Colab secrets (`OPENROUTER_API_KEY`). Any string that looked like a key
was replaced by `<REDACTED>`. Cached LLM replies let most cells run without calling the API again.
