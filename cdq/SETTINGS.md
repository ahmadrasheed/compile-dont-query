# Settings — Compile, Don't Query (pilot)
Generated 20261114T132756Z

## Methodological decisions
1. Dataset: NF-ToN-IoT-v3 (Kaggle mirror seyhed/nf-ton-iot-v3); pilot only on this dataset.
2. Sampling: 15% stratified by Attack from the raw file before cleaning (seed 42).
3. Cleaning order: inf/NaN rows -> all rows of feature vectors with conflicting labels -> exact duplicates (64-bit hash of feature vector) -> stratified 80/20 split by Attack; train/test overlap verified = 0.
4. Excluded from features: IPV4_SRC_ADDR, IPV4_DST_ADDR, L4_SRC_PORT, FLOW_START_MILLISECONDS, FLOW_END_MILLISECONDS (identifiers/time), DNS_QUERY_ID (random ID). Attack kept as metadata only.
5. MIN_TTL/MAX_TTL kept (fidelity to the standard feature set); their share of |contribution| is reported (2%). Shortcut analysis left to a separate paper.
6. Target: binary Label; decision threshold 0.5 (margin > 0).
7. Classifier: XGBoost with fixed hyperparameters (no tuning); early stopping on a 10% validation split taken from train only; model trimmed to best iteration.
8. Pilot set (50 test flows): 30 TP / 10 FP / 10 FN; TP and FN chosen round-robin across attack types (diversity, NOT representative: ~90% of test FN are scanning); FP random.
9. Intervals: split thresholds of all trees (trees_to_dataframe) ranked by total gain, greedy, <=6 bounds per numeric feature, >=0.1% train mass per interval; code/bitmask features use top observed values (99% cover, max 15) + other.
10. Keys: (feature, interval, direction) kept if >=30 samples in pred_contribs of 100k train flows; pattern typical if direction share >=0.70 else context-dependent; one fallback key per (feature, direction); degenerate keys for IAT and rate features.
11. Privacy: the LLM sees only feature names/definitions, rounded intervals, decoded values and grounded training positions; exact thresholds and data stay on the device; per-feature leak check = 0; 19/216 displayed bounds needed >=3 significant digits.
12. NetFlow semantics (decoders v1.2): ICMP_TYPE = ICMP_IPV4_TYPE*256 (99.97%); non-zero ICMP field values carried by non-ICMP flows (observed 0% ICMP) are described as NetFlow field artifacts; port 0 = no transport port; duration wrap-around decoder implemented (0 occurrences here); single-packet/zero-duration flows flagged as degenerate for IAT/rate features; singular units.
13. nDPI protocol names: ndpi_protocol_ids.h (ntop/nDPI, dev branch) fetched once at setup and reused from bank/ndpi_ids.json; IDs reviewed by eye.
14. Grounded wording (bank v3+): no causes or domain reasons (the classifier does not know why a value pushes the decision); size and frequency words only relative to the training data and checked against each key's grounded position (percentile range for numeric intervals, share of flows for codes); typical keys may state "in most training flows, such a value pushed the same way". Round-1 invented content caught by the deterministic checks: {'gives a cause or evaluation': 0, 'size/frequency word contradicts': 97, 'fallback phrase must not use': 18, 'names an attack type': 0} in 63 keys (8.7%).
15. Phrase bank v3.2 (only this version is used downstream): generator deepseek/deepseek-v4-pro-0813 via OpenRouter, temperature 0.0, one call per feature, <=3 regeneration rounds with error feedback; deterministic checks on each phrase and on its rendering with real in-interval values; round-1 pass 0.585, after retries 0.990, template fallback 7; generation cost $2.23 (all calls incl. cached); providers varied across calls (logged).
16. Semantic audit: judge anthropic/claude-haiku-5.5 (different model family from the generator); judge told that ranges are rounded and decoder context notes are correct; round 0 flagged 7/721, critical 4; final status {'clean': 707, 'clean_after_rejudge': 3, 'template': 7, 'fixed': 4}; audit cost $0.10. Policy: the judge proposes, it never forces a template; unresolved critical keys go to human adjudication (0 here). 'clean_after_rejudge' = no critical issue, fluency-only flag retained.
17. Family-6 runtime narrator will use the same generator LLM so that only the LLM placement differs; provider to be pinned for runtime measurements.
18. Runtime: no LLM; one TreeSHAP call per flow over all trees; prediction computed from the sum of contributions; top-3 supporting + 1 opposing evidence.
19. Runtime rendering (composer v1.1): ICMP fields on non-ICMP flows rendered as the raw number only (the bank phrase states it is a NetFlow artifact); value 0 rendered as "0 (not an ICMP flow)".
20. Regression checks on pilot explanations: repeated unit word and causal / evaluative wording (both run inside bank generation as well).
21. Human review: 60-phrase stratified random sample of bank v3.2, blind to bank source and judge verdicts (bank/human_review_sample.csv); used also to calibrate the automated judge.

## Phrase bank version history
- v1: initial bank; deterministic checks on the phrase only (superseded: repeated-unit and plural errors)
- v2: prompt rules: {value} carries its unit, do not start with {value}, size words must match the range; rendering checks with real in-interval values; decoders singular units
- v2.1: feature-mention check after value insertion; NUM_PKTS_* must state the size range
- v2.2: feature-mention check accepts kB / MB (superseded: LLM-invented causes and domain-based size words found, e.g. "FIN+SYN+PSH+ACK unusual", "8,192-byte window very large")
- v3: grounded wording: no causes / domain reasons; size and frequency words only relative to the training data (percentile range / share of flows given per key) and checked deterministically
- v3.1: check revision only (prompt unchanged): broader IAT wording, length limits 36/28, max_tokens 32000, no reuse of truncated replies
- v3.2: semantic audit by a judge from another model family; flagged keys regenerated with the judge notes and re-checked; judge never forces a template

## Known issues
- Large byte values are rendered in kB up to 10 MB (e.g. "7,768.4 kB" instead of "7.8 MB"); cosmetic.
- Very narrow intervals show identical percentile bounds in the payload (e.g. "percentiles 37-37"); the class word (low/middle/high) carries the meaning.
- 7 keys use deterministic template phrases (operator register of DST_TO_SRC_IAT_MAX failed the feature-mention check); correct but less fluent.
- First audit design produced judge false positives (rounded ranges read as exact; decoder context notes flagged); corrected by telling the judge both facts. Automated judges must be calibrated against human ratings before use.

## Environment
- `timestamp_utc`: 2026-11-14T13:27:56.709362+00:00
- `python`: 3.13.16
- `platform`: Linux-6.6.159+-x86_64-with-glibc2.39
- `machine`: x86_64
- `cpu_model`: Intel(R) Xeon(R) CPU @ 2.20GHz
- `logical_cores`: 12
- `colab`: True
- `physical_cores`: 6
- `ram_GB`: 56.9
- `cpu_freq_MHz`: 2200.0
- `cgroup_cpu_limit`: max 100000
- `gpu`: NVIDIA L4
- `packages.numpy`: 2.4.6
- `packages.pandas`: 2.2.3
- `packages.xgboost`: 3.4.1
- `packages.sklearn`: 1.6.1
- `packages.scipy`: 1.16.3
- `packages.pyarrow`: 23.0.1
- `packages.requests`: 2.32.4
- `packages.psutil`: 5.9.5

## cell1_raw_inventory
- `source`: kaggle:seyhed/nf-ton-iot-v3
- `local_path`: /root/.cache/kagglehub/datasets/seyhed/nf-ton-iot-v3/versions/1

## cell2_cleaning
- `source`: kaggle:seyhed/nf-ton-iot-v3
- `seed`: 42
- `sample_frac`: 0.15
- `sample_stratified_by`: Attack
- `test_size`: 0.2
- `target`: Label
- `dropped_columns`: ['IPV4_SRC_ADDR', 'IPV4_DST_ADDR', 'L4_SRC_PORT', 'FLOW_START_MILLISECONDS', 'FLOW_END_MILLISECONDS', 'DNS_QUERY_ID']
- `ttl_kept`: True
- `features`: list[47]
- `steps.raw`: 27520260
- `steps.sampled_15pct`: 4128040
- `steps.after_inf_nan`: 4128040
- `steps.after_conflicts`: 2427645
- `steps.after_dedup`: 1107621
- `steps.train`: 886096
- `steps.test`: 221525
- `train_test_overlap`: 0
- `dedup_key`: 64-bit hash of feature vector (pandas hash_pandas_object)
- `raw_attack_counts.Backdoor`: 203384
- `raw_attack_counts.Benign`: 16792214
- `raw_attack_counts.ddos`: 4141256
- `raw_attack_counts.dos`: 203456
- `raw_attack_counts.injection`: 381777
- `raw_attack_counts.mitm`: 6013
- `raw_attack_counts.password`: 1594777
- `raw_attack_counts.ransomware`: 3971
- `raw_attack_counts.scanning`: 1358977
- `raw_attack_counts.xss`: 2834435

## cell3_model
- `params.n_estimators`: 1000
- `params.learning_rate`: 0.1
- `params.max_depth`: 6
- `params.subsample`: 0.8
- `params.colsample_bytree`: 0.8
- `params.tree_method`: hist
- `params.objective`: binary:logistic
- `params.eval_metric`: logloss
- `params.early_stopping_rounds`: 30
- `params.random_state`: 42
- `params.n_jobs`: -1
- `best_iteration`: 571
- `n_trees`: 572
- `train_seconds`: 22.4
- `threshold`: 0.5
- `features`: list[47]
- `test_metrics.accuracy`: 0.9581130797878343
- `test_metrics.precision`: 0.9574416538803198
- `test_metrics.recall`: 0.9592233009708738
- `test_metrics.f1`: 0.9583316493553732
- `test_metrics.roc_auc`: 0.9906908120370097
- `confusion.TP`: 106704
- `confusion.TN`: 105542
- `confusion.FP`: 4743
- `confusion.FN`: 4536
- `pilot_counts.TP`: 30
- `pilot_counts.FP`: 10
- `pilot_counts.FN`: 10
- `model_size_KB`: 3119.8

## cell4_intervals
- `params.K_MAX`: 6
- `params.MIN_MASS`: 0.001
- `params.MIN_SUPPORT`: 30
- `params.CODE_COVER`: 0.99
- `params.CODE_MAX`: 15
- `params.contrib_sample`: 100000
- `note`: 'bounds' are exact model thresholds (device-only, never sent to the LLM); 'bounds_display' are rounded
- `unused_features`: []
- `ttl_share`: 0.019999999999999997
- `coverage_test20k.slots`: 80000
- `coverage_test20k.hit`: 79994
- `coverage_test20k.rate`: 0.999925

## cell5_payload
- `payload_for_bank`: 3
- `decoders_version`: 1.2
- `decoders_changelog.1.0`: initial decoders (TCP flags, protocol, ports, nDPI, ICMP, DNS, FTP, units, wrap-around, degenerate flows)
- `decoders_changelog.1.1`: singular units: '1 byte', '1 packet'
- `decoders_changelog.1.2`: singular rate unit: '1 byte/s'
- `ndpi_source`: https://raw.githubusercontent.com/ntop/nDPI/dev/src/include/ndpi_protocol_ids.h
- `ndpi_origin`: reused saved file
- `ndpi_ids`: 499
- `pattern_threshold`: 0.7
- `icmp_artifact_threshold`: 0.5
- `position_rule.numeric`: percentile range of the interval in the full train split; low if upper <= 0.4, high if lower >= 0.6, else middle
- `position_rule.code`: share of train flows with the value; common >= 0.1, rare < 0.01, else occasional
- `position_classes.high`: 251
- `position_classes.middle`: 146
- `position_classes.rare`: 67
- `position_classes.occasional`: 57
- `position_classes.low`: 49
- `position_classes.common`: 33
- `icmp_check.ICMP_TYPE`: [{'value': '0', 'n': 838657, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '3,328', 'n': 9233, 'icmp_share': 0.999, 'top_protocol': 1}, {'value': '2,048', 'n': 8676, 'icmp_share': 0.999, 'top_protocol': 1}, {'value': 
- `icmp_check.ICMP_IPV4_TYPE`: [{'value': '0', 'n': 838658, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '13', 'n': 9233, 'icmp_share': 0.999, 'top_protocol': 1}, {'value': '8', 'n': 8677, 'icmp_share': 0.999, 'top_protocol': 1}, {'value': '73', '
- `icmp_artifacts.ICMP_TYPE`: [10240.0, 11264.0, 15360.0, 18688.0, 24576.0, 35072.0, 36864.0, 45568.0, 47360.0]
- `icmp_artifacts.ICMP_IPV4_TYPE`: [40.0, 44.0, 60.0, 73.0, 96.0, 137.0, 144.0, 178.0, 185.0]
- `key_counts.context-dependent`: 328
- `key_counts.typical`: 275
- `key_counts.fallback`: 94
- `key_counts.degenerate`: 24
- `leak_check.threshold_matches`: 0
- `leak_check.forbidden_fields`: []
- `leak_check.bounds_3plus_sigdigits`: 19/216
- `degenerate.pilot50.slot_rate`: 0.01
- `degenerate.pilot50.flows_with_any`: 0.02
- `degenerate.pilot50.collapsed_flows`: 0.02
- `degenerate.test20k.slot_rate`: 0.0279625
- `degenerate.test20k.flows_with_any`: 0.11085
- `degenerate.test20k.collapsed_flows`: 0.1326

## cell6_bank_and_audit
- `bank_version`: 3.2
- `model`: deepseek/deepseek-v4-pro-0813
- `temperature`: 0.0
- `max_rounds`: 3
- `max_tokens`: 32000
- `system_prompt_sha256`: 1cbe2762efd05157c330287716fde9eb3fa8fa8ee45201e7d2659e09191eb64b
- `decoders_version`: 1.2
- `composer_version`: 1.1
- `payload_sha256`: d4ae5797abc5aaaed605174a970ac440bf760ce78b004c97cac706c0bfc919db
- `v3_changes`: ['rule 7: no causes or domain reasons (the classifier does not know why); causal / evaluative words rejected', 'rule 8: size and frequency words only relative to the training data and consistent with the grounded positio
- `v3.1_changes`: ['check only (prompt unchanged): broader IAT wording accepted for the feature mention', 'length limits 36 / 28 words (analyst / operator) to fit the required hedge + grounded position; prompt still asks 30 / 22', 'max_to
- `inherited_v2x`: ['{value} carries its unit; no repeated unit noun; do not start with {value}', 'rendering checks with real in-interval values (repeated unit, lowercase start, punctuation, singular/plural)', 'feature mention checked afte
- `keys`: 721
- `pass_round1`: 0.5852981969486823
- `pass_after_retries`: 0.9902912621359223
- `template_fallback`: 7
- `template_fallback_keys`: ['K0564', 'K0565', 'K0566', 'K0567', 'K0570', 'K0572', 'K0574']
- `round1_failures_by_check.the unit word repeats after inserting the value ({value} already contains its un`: 80
- `round1_failures_by_check.must say what the feature measures (e.g. 'flag')`: 65
- `round1_failures_by_check.must say what the feature measures (e.g. 'inter-arrival')`: 63
- `round1_failures_by_check.size/frequency word contradicts the training position (middle for this feature)`: 49
- `round1_failures_by_check.must include 'in combination with other features'`: 37
- `round1_failures_by_check.must say what the feature measures (e.g. 'throughput')`: 32
- `round1_failures_by_check.size/frequency word contradicts the training position (low for this feature)`: 30
- `round1_failures_by_check.must state the packet-size range of this counter (e.g. 'up to 128 bytes')`: 24
- `round1_failures_by_check.must refer to the client/source side`: 22
- `round1_failures_by_check.must say what the feature measures (e.g. 'port')`: 20
- `round1_failures_by_check.must refer to the server/destination side`: 18
- `round1_failures_by_check.fallback phrase must not use size words ()`: 18
- `round1_failures_by_check.size/frequency word contradicts the training position (high for this feature)`: 17
- `round1_failures_by_check.must say the value is not meaningful for this flow`: 12
- `round1_failures_by_check.must say what the feature measures (e.g. 'duration')`: 2
- `round1_failures_by_check.size/frequency word contradicts the training position (occasional for this featu`: 1
- `round1_invented_content.by_check.gives a cause or evaluation`: 0
- `round1_invented_content.by_check.size/frequency word contradicts`: 97
- `round1_invented_content.by_check.fallback phrase must not use`: 18
- `round1_invented_content.by_check.names an attack type`: 0
- `round1_invented_content.keys_affected`: 63
- `round1_invented_content.share_of_keys`: 0.08737864077669903
- `llm_calls`: 82
- `llm_calls_cached`: 68
- `tokens_in`: 191497
- `tokens_out`: 567253
- `bank_cost_usd_all_calls`: 2.232640282072
- `spent_this_run_usd`: 0.420634070872
- `wall_seconds`: 313.8
- `providers.Wafer`: 34
- `providers.DigitalOcean`: 22
- `providers.Baidu`: 10
- `providers.Novita`: 5
- `providers.CoreWeave`: 5
- `providers.Nebius`: 4
- `providers.Sail Research`: 1
- `providers.Together`: 1
- `finish_reasons.stop`: 82
- `device_file_KB`: 192.4
- `device_file_gzip_KB`: 9.3
- `audit.judge`: anthropic/claude-haiku-5.5
- `audit.generator`: deepseek/deepseek-v4-pro-0813
- `audit.judge_family_differs_from_generator`: True
- `audit.issue_codes`: ['direction', 'feature', 'fluency', 'technical', 'unsupported', 'value']
- `audit.critical_issues`: ['direction', 'feature', 'technical', 'unsupported', 'value']
- `audit.rounds`: 2
- `audit.policy`: judge flags -> regeneration (deterministic checks re-applied) -> re-audit; keep the version with fewest critical issues; unresolved keys go to human adjudication (no automatic template)
- `audit.judge_prompt_notes`: ranges rounded for privacy; decoder context notes correct; required wordings correct by design
- `audit.round_stats`: [{'round': 0, 'keys': 721, 'flagged_any': 7, 'flagged_critical': 4, 'issues': {'value': 4, 'fluency': 3}}, {'round': 1, 'regenerate_requested': 7, 'passed_deterministic_checks': 4, 'keys': 721, 'flagged_any': 3, 'flagged
- `audit.final_judge_view.keys`: 721
- `audit.final_judge_view.flagged_any`: 3
- `audit.final_judge_view.flagged_critical`: 0
- `audit.final_judge_view.issues.fluency`: 3
- `audit.status_counts.clean`: 707
- `audit.status_counts.clean_after_rejudge`: 3
- `audit.status_counts.template`: 7
- `audit.status_counts.fixed`: 4
- `audit.cost_usd.judge`: 0.0609242
- `audit.cost_usd.regeneration`: 0.039082696927999996
- `audit.cost_usd.spent_this_run`: 0.100006896928
- `audit.system_prompt_judge_sha256`: 71a3c38de84cf37f776059c60026b2d8eb8ce66ec5ddd03c44849a219f0b4e33

## cell7_composer
- `version`: 1.1
- `changelog.1.0`: initial composer
- `changelog.1.1`: ICMP fields on non-ICMP flows rendered as the raw number (bank phrase states it is a NetFlow artifact); 0 -> '0 (not an ICMP flow)'
- `config.n_support`: 3
- `config.n_oppose`: 1
- `config.decision_rule`: attack if margin = sum of contributions incl. bias > 0 (equivalent to prob > 0.5)
- `config.support_rule`: features with contribution * sign(decision) > 0, ranked by magnitude (stable sort)
- `config.oppose_rule`: feature with the most negative contribution * sign(decision), only if < 0
- `config.key_priority`: ['degenerate key if the value is not meaningful for this flow', 'interval key (feature, interval, direction)', 'fallback key (feature, direction)']
- `config.value_rendering`: deterministic decoders; TCP flags read with the IP protocol; ICMP fields on non-ICMP flows rendered as raw number
- `config.registers`: ['analyst', 'operator']
- `config.summary_template`: <verdict> (attack probability <p:.2f>). Main evidence: <short names>. Main counter-evidence: <short name>.
- `config.payload_format.v`: format version (1)
- `config.payload_format.p`: attack probability, 3 dp
- `config.payload_format.y`: decision (1 attack / 0 benign)
- `config.payload_format.pr`: IP protocol number
- `config.payload_format.ev`: list of [key_id, raw value, contribution (6 dp), role (1 support / 0 oppose)]
- `short_names_sha256`: 4b19fc6658a7def6fd2f85c37240c1d69216d6e114f5d6ed98c997269fc6203f
- `pilot_checks.bank_version`: 3.2
- `pilot_checks.max_prob_diff`: 4.7683716e-07
- `pilot_checks.soc_reconstruction_mismatches`: 0
- `pilot_checks.evidence_key_kinds.interval`: 198
- `pilot_checks.evidence_key_kinds.degenerate`: 2
- `pilot_checks.evidence_bank_sources.llm`: 200
- `pilot_checks.evidence_audit_status.clean`: 200
- `pilot_checks.evidence_items_per_flow.4`: 50
- `pilot_checks.payload_bytes_mean`: 144.12
- `pilot_checks.payload_bytes_max`: 151
- `pilot_checks.repeated_unit_phrases`: 0
- `pilot_checks.causal_phrases`: 0

## File hashes
- `data/pilot50.parquet`: deed67484323e019… (38.8 KB)
- `data/test.parquet`: 5b649238f6aeda8a… (10603.1 KB)
- `data/train.parquet`: d31ba723a21649a9… (41227.6 KB)
- `models/xgb_pilot.json`: ff3317462a6c8e32… (3119.8 KB)
- `bank/audit_adjudication.csv`: e4bc221a8e156946… (0.2 KB)
- `bank/audit_v3.parquet`: 7419f87255727ac3… (25.7 KB)
- `bank/bank_keys.parquet`: a4cc8b983fc16906… (15.3 KB)
- `bank/bank_keys_full.parquet`: 8f41209b648b3e75… (34.8 KB)
- `bank/human_review_sample.csv`: 4e3b92db318cbd57… (28.2 KB)
- `bank/intervals.json`: 53e5df4ac42fc5ac… (28.1 KB)
- `bank/llm_payload.json`: d4ae5797abc5aaae… (159.7 KB)
- `bank/ndpi_ids.json`: 5baa576666048ee2… (8.9 KB)
- `bank/openrouter_catalog.csv`: 5ba5dad598e7a28b… (35.8 KB)
- `bank/openrouter_live_test.csv`: 7f0330c8503a2d57… (1.2 KB)
- `bank/phrase_bank.parquet`: 5d7475994db834f3… (107.6 KB)
- `bank/phrase_bank_device.json`: 593ad08cfe2bee25… (192.4 KB)
- `bank/system_prompt.txt`: 1cbe2762efd05157… (3.8 KB)
- `bank/system_prompt_judge.txt`: 71a3c38de84cf37f… (2.0 KB)
- `src/cdq_composer.py`: e2b9bab6f4f14c07… (7.3 KB)
- `src/cdq_decoders.py`: 6bc1ef434ce74532… (10.5 KB)
- `src/cdq_env.py`: 75fd8de7455fb0e9… (2.0 KB)
- `runtime/device_intervals.json`: 8f76d0f8cbfa7496… (3.7 KB)
- `runtime/device_lookup.json`: f94fbbae79ef5563… (25.7 KB)
- `runtime/pilot50_ours.jsonl`: 8894002dc021f673… (126.2 KB)