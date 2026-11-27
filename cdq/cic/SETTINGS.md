# Settings — Compile, Don't Query (pilot)
Generated 20261116T121810Z

## Methodological decisions
1. Dataset: NF-CSE-CIC-IDS2018-v3 (Kaggle mirror seyhed/nf-cicids2018-v3); second dataset, same pipeline as NF-ToN-IoT-v3.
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
14. Grounded wording (bank v3+): no causes or domain reasons (the classifier does not know why a value pushes the decision); size and frequency words only relative to the training data and checked against each key's grounded position (percentile range for numeric intervals, share of flows for codes); typical keys may state "in most training flows, such a value pushed the same way". Round-1 invented content caught by the deterministic checks: {'gives a cause or evaluation': 12, 'size/frequency word contradicts': 118, 'fallback phrase must not use': 20, 'names an attack type': 0} in 92 keys (12.7%).
15. Phrase bank v3.2 (only this version is used downstream): generator deepseek/deepseek-v4-pro-0813 via OpenRouter, temperature 0.0, one call per feature, <=3 regeneration rounds with error feedback; deterministic checks on each phrase and on its rendering with real in-interval values; round-1 pass 0.516, after retries 0.997, template fallback 2; generation cost $2.16 (all calls incl. cached); providers varied across calls (logged).
16. Semantic audit: judge anthropic/claude-haiku-5.5 (different model family from the generator); judge told that ranges are rounded and decoder context notes are correct; round 0 flagged 5/725, critical 1; final status {'clean': 718, 'fixed': 1, 'template': 2, 'clean_after_rejudge': 4}; audit cost $0.10. Policy: the judge proposes, it never forces a template; unresolved critical keys go to human adjudication (0 here). 'clean_after_rejudge' = no critical issue, fluency-only flag retained.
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
- 2 keys use deterministic template phrases (operator register of DST_TO_SRC_IAT_MAX failed the feature-mention check); correct but less fluent.
- First audit design produced judge false positives (rounded ranges read as exact; decoder context notes flagged); corrected by telling the judge both facts. Automated judges must be calibrated against human ratings before use.

## Environment
- `timestamp_utc`: 2026-11-16T12:18:10.609247+00:00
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

## cell2_cleaning
- `source`: kaggle:seyhed/nf-cicids2018-v3
- `raw_file`: NF-CICIDS2018-v3.csv
- `seed`: 42
- `sample_frac`: 0.15
- `sample_stratified_by`: Attack
- `test_size`: 0.2
- `target`: Label
- `dropped_columns`: ['IPV4_SRC_ADDR', 'IPV4_DST_ADDR', 'L4_SRC_PORT', 'FLOW_START_MILLISECONDS', 'FLOW_END_MILLISECONDS', 'DNS_QUERY_ID']
- `ttl_kept`: True
- `features`: list[47]
- `steps.raw`: 20115529
- `steps.sampled_15pct`: 3017330
- `steps.after_inf_nan`: 3017330
- `steps.after_conflicts`: 2412299
- `steps.after_dedup`: 1611631
- `steps.train`: 1289304
- `steps.test`: 322327
- `train_test_overlap`: 0
- `raw_attack_counts.Benign`: 17514626
- `raw_attack_counts.Bot`: 207703
- `raw_attack_counts.Brute_Force_-Web`: 1618
- `raw_attack_counts.Brute_Force_-XSS`: 480
- `raw_attack_counts.DDOS_attack-HOIC`: 1032311
- `raw_attack_counts.DDOS_attack-LOIC-UDP`: 3450
- `raw_attack_counts.DDoS_attacks-LOIC-HTTP`: 288589
- `raw_attack_counts.DoS_attacks-GoldenEye`: 61300
- `raw_attack_counts.DoS_attacks-Hulk`: 100076
- `raw_attack_counts.DoS_attacks-SlowHTTPTest`: 105550
- `raw_attack_counts.DoS_attacks-Slowloris`: 36040
- `raw_attack_counts.FTP-BruteForce`: 386720
- `raw_attack_counts.Infilteration`: 188152
- `raw_attack_counts.SQL_Injection`: 440
- `raw_attack_counts.SSH-Bruteforce`: 188474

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
- `best_iteration`: 352
- `n_trees`: 353
- `train_seconds`: 40.2
- `threshold`: 0.5
- `features`: list[47]
- `test_metrics.accuracy`: 0.9959513165201798
- `test_metrics.precision`: 0.9972941393518234
- `test_metrics.recall`: 0.9638346557308847
- `test_metrics.f1`: 0.9802789657413145
- `test_metrics.roc_auc`: 0.9955131466685594
- `confusion.TP`: 32434
- `confusion.TN`: 288588
- `confusion.FP`: 88
- `confusion.FN`: 1217
- `pilot_counts.TP`: 30
- `pilot_counts.FP`: 10
- `pilot_counts.FN`: 10
- `model_size_KB`: 1723.8

## cell4_intervals
- `params.K_MAX`: 6
- `params.MIN_MASS`: 0.001
- `params.MIN_SUPPORT`: 30
- `params.CODE_COVER`: 0.99
- `params.CODE_MAX`: 15
- `params.contrib_sample`: 100000
- `note`: 'bounds' are exact model thresholds (device-only, never sent to the LLM); 'bounds_display' are rounded
- `unused_features`: ['FTP_COMMAND_RET_CODE']
- `ttl_share`: 0.1353
- `coverage_test20k.slots`: 80000
- `coverage_test20k.hit`: 79988
- `coverage_test20k.rate`: 0.99985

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
- `position_classes.high`: 223
- `position_classes.middle`: 142
- `position_classes.low`: 86
- `position_classes.occasional`: 62
- `position_classes.rare`: 59
- `position_classes.common`: 37
- `icmp_check.ICMP_TYPE`: [{'value': '0', 'n': 1114587, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '49,920', 'n': 66651, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '62,976', 'n': 13563, 'icmp_share': 0.0, 'top_protocol': 6}, {'value':
- `icmp_check.ICMP_IPV4_TYPE`: [{'value': '0', 'n': 1114587, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '195', 'n': 66651, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '246', 'n': 13563, 'icmp_share': 0.0, 'top_protocol': 6}, {'value': '205'
- `icmp_artifacts.ICMP_TYPE`: [10496.0, 12288.0, 20992.0, 21248.0, 31488.0, 32000.0, 39424.0, 41984.0, 44544.0, 48384.0, 49920.0, 52480.0, 62720.0, 62976.0]
- `icmp_artifacts.ICMP_IPV4_TYPE`: [41.0, 48.0, 82.0, 83.0, 123.0, 125.0, 154.0, 164.0, 174.0, 189.0, 195.0, 205.0, 245.0, 246.0]
- `key_counts.context-dependent`: 309
- `key_counts.typical`: 300
- `key_counts.fallback`: 92
- `key_counts.degenerate`: 24
- `leak_check.threshold_matches`: 0
- `leak_check.forbidden_fields`: []
- `leak_check.bounds_3plus_sigdigits`: 31/221
- `degenerate.pilot50.slot_rate`: 0.0
- `degenerate.pilot50.flows_with_any`: 0.0
- `degenerate.pilot50.collapsed_flows`: 0.02
- `degenerate.test20k.slot_rate`: 0.0034125
- `degenerate.test20k.flows_with_any`: 0.01365
- `degenerate.test20k.collapsed_flows`: 0.0521

## cell6_bank_and_audit
- `bank_version`: 3.2
- `model`: deepseek/deepseek-v4-pro-0813
- `temperature`: 0.0
- `max_rounds`: 3
- `max_tokens`: 32000
- `system_prompt_sha256`: 1cbe2762efd05157c330287716fde9eb3fa8fa8ee45201e7d2659e09191eb64b
- `decoders_version`: 1.2
- `composer_version`: 1.1
- `payload_sha256`: 7d23367b38e96bcd54e6cb9c413a768fe86d5286ea2af0a816fc7536bf35e002
- `v3_changes`: ['rule 7: no causes or domain reasons (the classifier does not know why); causal / evaluative words rejected', 'rule 8: size and frequency words only relative to the training data and consistent with the grounded positio
- `v3.1_changes`: ['check only (prompt unchanged): broader IAT wording accepted for the feature mention', 'length limits 36 / 28 words (analyst / operator) to fit the required hedge + grounded position; prompt still asks 30 / 22', 'max_to
- `inherited_v2x`: ['{value} carries its unit; no repeated unit noun; do not start with {value}', 'rendering checks with real in-interval values (repeated unit, lowercase start, punctuation, singular/plural)', 'feature mention checked afte
- `keys`: 725
- `pass_round1`: 0.5158620689655172
- `pass_after_retries`: 0.9972413793103448
- `template_fallback`: 2
- `template_fallback_keys`: ['F034', 'F035']
- `round1_failures_by_check.the unit word repeats after inserting the value ({value} already contains its un`: 129
- `round1_failures_by_check.must refer to the client/source side`: 77
- `round1_failures_by_check.must say what the feature measures (e.g. 'flag')`: 74
- `round1_failures_by_check.must include 'in combination with other features'`: 50
- `round1_failures_by_check.size/frequency word contradicts the training position (middle for this feature)`: 50
- `round1_failures_by_check.size/frequency word contradicts the training position (low for this feature)`: 29
- `round1_failures_by_check.must say what the feature measures (e.g. 'inter-arrival')`: 24
- `round1_failures_by_check.fallback phrase must not use size words ()`: 20
- `round1_failures_by_check.size/frequency word contradicts the training position (high for this feature)`: 20
- `round1_failures_by_check.size/frequency word contradicts the training position (occasional for this featu`: 17
- `round1_failures_by_check.must refer to the server/destination side`: 16
- `round1_failures_by_check.must say the value is not meaningful for this flow`: 14
- `round1_failures_by_check.must state the packet-size range of this counter (e.g. 'up to 128 bytes')`: 12
- `round1_failures_by_check.gives a cause or evaluation; state only what the value did`: 12
- `round1_failures_by_check.must contain {value} exactly once`: 8
- `round1_failures_by_check.must say what the feature measures (e.g. 'packet')`: 6
- `round1_failures_by_check.numbers not allowed`: 4
- `round1_failures_by_check.longer than 28 words`: 4
- `round1_failures_by_check.size/frequency word contradicts the training position (rare for this feature)`: 2
- `round1_failures_by_check.must say what the feature measures (e.g. 'duration')`: 2
- `round1_failures_by_check.must say what the feature measures (e.g. 'throughput')`: 2
- `round1_failures_by_check.longer than 36 words`: 2
- `round1_invented_content.by_check.gives a cause or evaluation`: 12
- `round1_invented_content.by_check.size/frequency word contradicts`: 118
- `round1_invented_content.by_check.fallback phrase must not use`: 20
- `round1_invented_content.by_check.names an attack type`: 0
- `round1_invented_content.keys_affected`: 92
- `round1_invented_content.share_of_keys`: 0.12689655172413794
- `llm_calls`: 88
- `llm_calls_cached`: 0
- `tokens_in`: 212515
- `tokens_out`: 507722
- `bank_cost_usd_all_calls`: 2.158784118
- `spent_this_run_usd`: 2.158784118
- `wall_seconds`: 1101.5
- `providers.Wafer`: 29
- `providers.Sail Research`: 14
- `providers.DigitalOcean`: 13
- `providers.Together`: 12
- `providers.CoreWeave`: 11
- `providers.Novita`: 7
- `providers.AtlasCloud`: 1
- `providers.StreamLake`: 1
- `finish_reasons.stop`: 88
- `device_file_KB`: 197.8
- `device_file_gzip_KB`: 9.7
- `audit.judge`: anthropic/claude-haiku-5.5
- `audit.generator`: deepseek/deepseek-v4-pro-0813
- `audit.judge_family_differs_from_generator`: True
- `audit.issue_codes`: ['direction', 'feature', 'fluency', 'technical', 'unsupported', 'value']
- `audit.critical_issues`: ['direction', 'feature', 'technical', 'unsupported', 'value']
- `audit.rounds`: 2
- `audit.policy`: judge flags -> regeneration (deterministic checks re-applied) -> re-audit; keep the version with fewest critical issues; unresolved keys go to human adjudication (no automatic template)
- `audit.judge_prompt_notes`: ranges rounded for privacy; decoder context notes correct; required wordings correct by design
- `audit.round_stats`: [{'round': 0, 'keys': 725, 'flagged_any': 5, 'flagged_critical': 1, 'issues': {'fluency': 4, 'unsupported': 1}}, {'round': 1, 'regenerate_requested': 5, 'passed_deterministic_checks': 3, 'keys': 725, 'flagged_any': 2, 'f
- `audit.final_judge_view.keys`: 725
- `audit.final_judge_view.flagged_any`: 4
- `audit.final_judge_view.flagged_critical`: 0
- `audit.final_judge_view.issues.fluency`: 4
- `audit.status_counts.clean`: 718
- `audit.status_counts.fixed`: 1
- `audit.status_counts.template`: 2
- `audit.status_counts.clean_after_rejudge`: 4
- `audit.cost_usd.judge`: 0.0612792
- `audit.cost_usd.regeneration`: 0.035095129
- `audit.cost_usd.spent_this_run`: 0.096374329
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
- `pilot_checks.max_prob_diff`: 2.1606684e-07
- `pilot_checks.soc_reconstruction_mismatches`: 0
- `pilot_checks.evidence_key_kinds.interval`: 200
- `pilot_checks.evidence_bank_sources.llm`: 200
- `pilot_checks.evidence_audit_status.clean`: 200
- `pilot_checks.evidence_items_per_flow.4`: 50
- `pilot_checks.payload_bytes_mean`: 145.12
- `pilot_checks.payload_bytes_max`: 150
- `pilot_checks.repeated_unit_phrases`: 0
- `pilot_checks.causal_phrases`: 0

## File hashes
- `data/pilot50.parquet`: 96896cc9b8ac869d… (39.1 KB)
- `data/test.parquet`: 292aa757b84626a0… (18327.5 KB)
- `data/train.parquet`: 9ed02e7da2c5aec5… (72170.3 KB)
- `models/xgb_pilot.json`: 18eb0797915ce3de… (1723.8 KB)
- `bank/audit_adjudication.csv`: e4bc221a8e156946… (0.2 KB)
- `bank/audit_v3.parquet`: 36a50b2e607fb5d2… (25.6 KB)
- `bank/bank_keys.parquet`: 7bb787eb00505e56… (15.7 KB)
- `bank/bank_keys_full.parquet`: d0b07e5058f8b5fd… (35.6 KB)
- `bank/human_review_sample.csv`: 2e531096603bbfc7… (28.2 KB)
- `bank/intervals.json`: 1d715c02d01b2a98… (28.7 KB)
- `bank/llm_payload.json`: 7d23367b38e96bcd… (162.5 KB)
- `bank/ndpi_ids.json`: 5baa576666048ee2… (8.9 KB)
- `bank/phrase_bank.parquet`: bdea0c8a16d77f91… (110.8 KB)
- `bank/phrase_bank_device.json`: 7db048e1cd744490… (197.8 KB)
- `bank/system_prompt.txt`: 1cbe2762efd05157… (3.8 KB)
- `bank/system_prompt_judge.txt`: 71a3c38de84cf37f… (2.0 KB)
- `src/cdq_composer.py`: e2b9bab6f4f14c07… (7.3 KB)
- `src/cdq_decoders.py`: 6bc1ef434ce74532… (10.5 KB)
- `src/cdq_env.py`: 75fd8de7455fb0e9… (2.0 KB)
- `runtime/device_intervals.json`: 2f2404467068ccaf… (3.8 KB)
- `runtime/device_lookup.json`: ff3cc0f3c12d5d1f… (26.0 KB)
- `runtime/pilot50_ours.jsonl`: 0517e0e39a7c1372… (127.1 KB)