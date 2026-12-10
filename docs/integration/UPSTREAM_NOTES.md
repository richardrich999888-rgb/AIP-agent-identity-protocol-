# VANIAN integration: upstream behaviour notes

Read the section for an upstream before using it. Each section records how the code actually behaves at the commit pinned in [`deploy/integration/pins.lock`](../../deploy/integration/pins.lock), with `file:line` references into that tree. A path is relative to the upstream's root unless a section says otherwise. Model licences and revisions come from the Hugging Face model API (`https://huggingface.co/api/models/<id>`, `cardData.license`, `sha`), read on 2026-12-09. A model is recorded here only. Nothing was downloaded in I0.

Scope: the upstreams that tasks I1–I4 depend on. Upstreams for later tasks get their sections when those tasks start.

| Upstream | Pin | Licence (evidence) | Used in |
| --- | --- | --- | --- |
| microsoft/presidio | `b8b8a41f943e` | MIT | I1 |
| harshgupta2125/Indpy | `132553c97c8c` | MIT, `indpy/` only | I2 |
| urchade/GLiNER | `beb41b383926` | Apache-2.0 | I2 |
| AI4Bharat/IndicLID | `e4bfe42923c5` | MIT (README statement, [`third_party/licences/IndicLID.txt`](../../third_party/licences/IndicLID.txt)) | I3 |
| AI4Bharat/IndicXlit | `802803ee0afc` | MIT | I3 |
| AI4Bharat/IndicTrans2 | `4f08e39cc6bf` | MIT | I3 |
| NVIDIA-NeMo/Guardrails | `97ba4c163027` | Apache-2.0 | I3 |
| meta-llama/PurpleLlama, `LlamaFirewall/` only | `ecde23d7cf4b` | MIT (`LlamaFirewall/LICENSE`) | I4 |
| protectai/llm-guard | `168c1034ffdb` | MIT | I4 |
| StackOneHQ/defender | `0641a1ca96a5` | Apache-2.0 | I4 |

## Cross-cutting findings

These hold for more than one upstream and set rules for every adapter.

1. **Default constructors reach the network.** Presidio downloads a spaCy model. GLiNER, IndicLID, llm-guard and LlamaFirewall call `from_pretrained`. IndicXlit fetches zips at run time. NeMo sends telemetry. Each adapter therefore:
   - passes local, hash-pinned paths;
   - sets `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`;
   - fails at start-up if an artefact is missing.

   The adapter never downloads lazily on the request path.
2. **Silent truncation is common.** GLiNER, IndicLID's BERT, IndicTrans2, llm-guard (in `FULL` mode) and defender Tier 2 all truncate. An unscored tail is an unknown, not "clean". Every adapter either chunks the whole input or returns an error, and records the coverage it achieved.
3. **Several defaults fail open:**
   - defender with `requireTier2` unset;
   - NeMo regex detection with no config;
   - LlamaFirewall's RegexScanner on an invalid pattern.

   The Decision Point (`aip-gateway-dp`) is the only place where allow and block are decided. Adapters return a typed result with an explicit `unavailable` or `error` state, and the DP maps it to block.
4. **Some loaders execute pickled code:**
   - IndicLID: `torch.load(weights_only=False)`;
   - IndicXlit: fairseq checkpoints;
   - IndicTrans2: Hugging Face `trust_remote_code=True`.

   These artefacts are hash-pinned, scanned with picklescan or modelscan, and loaded only inside the sandboxed worker. Where a safetensors conversion is possible, that is preferred.

## microsoft/presidio (I1)

Paths are under `presidio-analyzer/presidio_analyzer/`.

| Topic | Behaviour and source |
| --- | --- |
| Construction | `AnalyzerEngine.__init__` builds the default NLP engine when none is passed (`analyzer_engine.py:71-106`). `conf/default.yaml` selects spaCy `en_core_web_lg`. |
| Network: model | `spacy_nlp_engine.py:74,78-82` runs `spacy.cli.download` when the spaCy model is not installed. That is a pip download at run time. Install the model wheel at build time with a pinned hash, and fail if it is missing. `spacy/en_core_web_lg` is MIT (Hugging Face sha `557bf758b8b0`). |
| Network: email | `email_recognizer.py:3,52` calls `tldextract.extract`. By default tldextract may fetch the Public Suffix List. I1 must pin tldextract and construct it with the bundled snapshot only (`suffix_list_urls=()`), then prove that with the network disabled. |
| Per-call cost | `analyze()` (`analyzer_engine.py:203`) runs `nlp_engine.process_text` on every call unless the caller passes `nlp_artifacts` (`analyzer_engine.py:289-290`). A regex-only path must use a no-op NLP engine to stay within budget. |
| Input size | `analyze()` has no length limit. The adapter enforces its own byte cap. |
| Regex timeouts | Presidio uses the `regex` module with `REGEX_TIMEOUT_SECONDS`, default 60 s from the environment (`analyzer_engine.py:40`, `pattern_recognizer.py:21,216-217`, `iban_recognizer.py:23`). That is three orders of magnitude above the 20 ms budget. Set the variable explicitly and treat a timeout as an error result. |
| India recognisers | `in_aadhaar` (Verhoeff check in `validate_result`), PAN, GSTIN (`validate_result` at line 81), passport, vehicle and voter ID all exist. All are `enabled: false` in `conf/default_recognizers.yaml` (around line 240), so they must be enabled explicitly. There is no IFSC or UPI recogniser. |
| GLiNER bridge | `gliner_recognizer.py:153` calls `GLiNER.from_pretrained` (see the GLiNER section). |
| Dependencies | spacy, regex, tldextract and phonenumbers (`presidio-analyzer/pyproject.toml:7-35`). Python `>=3.11,<3.15`. |

## harshgupta2125/Indpy (I2)

| Topic | Behaviour and source |
| --- | --- |
| Scope | Only `indpy/` (five files) is used. The repository also commits a `venv/` with 2,266 files, including GPL, LGPL and AGPL package licences. It is excluded and never copied. |
| Semantics | The validators are anchored `^…$` whole-string checks (`indpy/validators.py:8-23`), not span detectors. A detector needs candidate spans first and then runs these checks on each candidate. |
| Checks | <ul><li>`is_gstin`: mod-36 checksum (`validators.py:216-254`).</li><li>`is_aadhaar`: `[2-9]\d{11}` plus Verhoeff; strips spaces and dashes (`validators.py:257-277`).</li><li>`is_ifsc` (`validators.py:149-177`).</li><li>`is_credit_card`: Luhn (`validators.py:363-381`).</li></ul> |
| Weak check | `is_upi` is `^[\w.\-]+@[\w.\-]+$` (`validators.py:199-215`), which accepts any email address. On its own it cannot distinguish a UPI ID from an email. A known-handle list is needed. |
| Regex edge cases | `re.match` with `$` accepts a trailing `\n`. `\w` matches any Unicode letter or digit. Strip the input and use `re.fullmatch` with `re.ASCII` in the adapter, and add a test for each case. |
| Randomness | `indpy/generators.py` uses the unseeded global `random` from line 3 onwards. Test data must come from a seeded `random.Random` instance, never from these generators unseeded. |
| Network | None. |

## urchade/GLiNER (I2)

| Topic | Behaviour and source |
| --- | --- |
| Limits | The defaults are `max_len=384` and `max_width=12` (`gliner/config.py:132,143`). |
| Truncation | Input longer than `max_len` is truncated with only a logged warning (`gliner/data_processing/processor.py:516-525`, again around 830-837). The adapter must chunk on token boundaries with overlap, or reject the input. |
| Network | `from_pretrained` (`gliner/model.py:7105`, which accepts `revision`) uses `hf_hub_download` and `snapshot_download` (`model.py:20-21,818-946`). `local_files_only=True` disables network access (`model.py:405,895`). |
| Weights | safetensors is preferred. The `.bin` fallback uses `torch.load(..., weights_only=True)` (`model.py:988-1004,1505`). Require safetensors. |
| Dependencies | `torch>=2.0`, `transformers>=4.51.3,<5.23.0`, `huggingface_hub` (`pyproject.toml:37-40`). |
| Candidate models | <ul><li>`urchade/gliner_multi_pii-v1`: sha `1fcf13e85f4e`, apache-2.0. Base encoder `microsoft/mdeberta-v3-base` (MIT, sha `a0484667b223`), `max_len` 384.</li><li>`knowledgator/gliner-pii-base-v1.0`: sha `61726e0ad791`, apache-2.0. Base encoder `microsoft/deberta-v3-small` (MIT, sha `a36c739020e0`), `max_len` 2048.</li><li>`gretelai/gretel-gliner-bi-large-v1.0`: apache-2.0.</li><li>`nvidia/gliner-PII`: licence `other`, which is outside the rules. **Not used without an owner decision.**</li></ul> |

## AI4Bharat/IndicLID (I3)

Paths are under `Inference/ai4bharat/`.

| Topic | Behaviour and source |
| --- | --- |
| Licence | MIT, by README statement (`README.md:405`). There is no LICENSE file. The statement and commit are recorded in `third_party/licences/IndicLID.txt`. |
| Model paths | Model paths are relative to the current working directory (`IndicLID.py:64-66`). The adapter passes absolute paths. |
| Loading | fastText `load_model` (`IndicLID.py:68-69`). |
| Pickle loading | The BERT model is loaded with `torch.load(..., weights_only=False)` (`IndicLID.py:70`). That is arbitrary code execution from the checkpoint. Hash-pin the file, scan it, and preferably convert it once to safetensors offline. |
| Network | `AutoTokenizer.from_pretrained("ai4bharat/IndicBERTv2-MLM-only")` (`IndicLID.py:72`) fetches from the Hub at construction time. That model is MIT, sha `8598f13fe524`. Pin the revision and load it locally. |
| Limits | The BERT tokenizer uses `max_length=512` with truncation (`IndicLID.py:266`). Thresholds are 0.5 for the input and 0.6 for romanised text (`IndicLID.py:57`). |
| Artefacts | The models are GitHub release v1.0 zips (`README.md:131-135`), with no published hashes. I3 records our own SHA-256 values in the model manifest at download time. |

## AI4Bharat/IndicXlit (I3)

Paths are under `app/ai4bharat/transliteration/`.

| Topic | Behaviour and source |
| --- | --- |
| Network | `transformer/base_engine.py` downloads the model and dictionary zips at run time with `dload(..., max_time=None)` (`base_engine.py:65-89,93-115`), i.e. with no timeout. The URLs are GitHub release v1.0 assets (`transformer/en2indic.py:11-12`, `transformer/indic2en.py:11-12`). |
| Failure mode | On a download failure the code calls `exit()` (`base_engine.py:79,87,107,115`), which terminates the host process. **Never import this in the gateway process.** Run it only in an isolated worker with pre-fetched artefacts. |
| Archive handling | `zipfile.extractall` (`base_engine.py:81,109`) runs on downloaded archives. Verify the hash before extracting, and extract into an empty directory. |
| Inference | Beam search with `batch_size=32` (`base_engine.py:51`). Uses fairseq `checkpoint_utils.load_model_ensemble` (`transformer/custom_interactive.py:23,161`), which unpickles the checkpoint. |
| Dependencies | `app/dependencies.txt` is unpinned: pydload, flask, fairseq, urduhack, indic_nlp_library and others. I3 must produce its own hash-locked requirements file. |

## AI4Bharat/IndicTrans2 (I3)

| Topic | Behaviour and source |
| --- | --- |
| Remote code | The Hugging Face path loads with `trust_remote_code=True` (`huggingface_interface/example.py:105-108`). That executes repository code from the Hub, so pin `revision`, vendor the code under review, and load with `local_files_only`. |
| Limits | Tokenisation uses `truncation=True` (`example.py:134`). Generation uses `max_length=256` and `num_beams=5` (`example.py:146-147`). |
| Models | `ai4bharat/indictrans2-indic-en-dist-200M` (sha `d66a2122ad6d`) and `-1B` (sha `ac3daf0ecd37`). Both are MIT but `gated=auto`, so the owner or an approved Hugging Face account must accept the terms before download. **Stop and ask the owner.** |
| Engines | `inference/engine.py:123-187` uses either ctranslate2 (`max_batch_size=9216`) or fairseq (`batch_size=100`). |
| Dependencies | `inference/requirements.txt` pulls unpinned `git+https` fairseq and indic_nlp_library. I3 must replace them with pinned commits. |

## NVIDIA-NeMo/Guardrails (I3)

Paths are under `nemoguardrails/`.

| Topic | Behaviour and source |
| --- | --- |
| Telemetry | Usage events are posted to `https://events.telemetry.data.nvidia.com/v1.1/events/json` (`telemetry.py:41`). The endpoint can be overridden with `NEMO_GUARDRAILS_USAGE_STATS_SERVER` (`telemetry.py:93`). A heartbeat interval comes from `NEMO_GUARDRAILS_HEARTBEAT_INTERVAL_S`, default 600 s (`telemetry.py:98`). Sending uses `urlopen` with a 5 s timeout (`telemetry.py:763,783`). |
| Telemetry opt-out | `NEMO_GUARDRAILS_NO_USAGE_STATS`, `DO_NOT_TRACK`, `CI` or `PYTEST_CURRENT_TEST` (`telemetry.py:346-378`), or the opt-out file (`telemetry.py:897`). The worker sets `NEMO_GUARDRAILS_NO_USAGE_STATS=1` **and** runs with egress denied. |
| LLM | `LLMRails` takes an optional `llm` (`rails/llm/llmrails.py:294-327`). With neither a constructor LLM nor a `main` model, it only logs "No main LLM specified" (`llmrails.py:662`). LLM-backed rails (self-check, content safety) are not used. Only deterministic library actions are called. |
| Regex rail | Patterns are compiled with stdlib `re` at config load time (`library/regex/rail_config.py:45-50`), so there is no match timeout. **Fail-open:** with no `regex_detection` config the action returns no match (`library/regex/actions.py:93-96`). Our wrapper treats a missing config as a start-up error. |
| Jailbreak rail | With no `server_endpoint`, it runs in-process heuristics. These load `gpt2-large` from the Hub at import (`library/jailbreak_detection/heuristics/checks.py:22-24`; MIT, sha `32b71b12589c`) and log "NOT RECOMMENDED FOR PRODUCTION" (`library/jailbreak_detection/actions.py:81-92`). Perplexity uses a sliding window with stride 512 (`checks.py:36-44`). |
| Remote detector | The remote path uses a 30 s timeout (`library/jailbreak_detection/request.py:106`). Over-long input raises `JailbreakInputTooLongError` (`request.py:108`). Transport errors, non-200 responses, bad JSON and a missing boolean all raise `JailbreakDetectionError` (`request.py:124-137`), which the DP must map to block. |
| Embeddings | The default embedding model is `sentence-transformers/all-MiniLM-L6-v2` (`embeddings/basic.py:35,53-54`; apache-2.0, sha `1110a243fdf4`). It is downloaded on first use if embeddings are enabled. |

## meta-llama/PurpleLlama: `LlamaFirewall/` only (I4)

Paths are under `LlamaFirewall/src/llamafirewall/`.

| Topic | Behaviour and source |
| --- | --- |
| **Default loads Prompt Guard** | `LlamaFirewall()` with no argument configures `PROMPT_GUARD` for the USER and TOOL roles (`llamafirewall.py:88-98`). The predefined use cases in `config.py:23-28` do too. `scanners/promptguard_utils.py:40,55-73` then downloads `meta-llama/Llama-Prompt-Guard-2-86M` from the Hub. **That is forbidden (Llama licence).** The adapter must always pass an explicit scanner map containing only `REGEX` and `HIDDEN_ASCII`, and a test must assert that `PROMPT_GUARD` is never constructed. |
| Hidden ASCII | `scanners/hidden_ascii_scanner.py:29-33` blocks when any code point falls in U+E0000–U+E007F (Unicode tag characters). It is deterministic, with no I/O. |
| Regex scanner | Five default patterns (`scanners/regex_scanner.py:20-29`): prompt injection, email, US phone, credit card and US SSN. They are US-centric and contain no India identifiers. **Fail-open:** an invalid pattern is printed and skipped (`regex_scanner.py:56-61`). |
| Network calls | `scanners/custom_check_scanner.py:36` and `scanners/experimental/piicheck_scanner.py:47` call `https://api.together.xyz/v1`, a paid API. They are not used. |
| CodeShield | `scanners/code_shield_scanner.py:10-19` imports `codeshield`, which lives outside the approved subtree (`CodeShield/`, MIT). It runs `semgrep` as a subprocess (`CodeShield/insecure_code_detector/insecure_code_detector.py:139,217`), and semgrep is LGPL-2.1. Not used without an owner decision. |
| Dependencies | `pyproject.toml:14-18` requires `codeshield`, `torch>=2.4.1` and `transformers>=4.51.3` even for the regex-only path. I4 installs with `--no-deps` plus an explicit, minimal pinned set, or imports the two scanner modules directly. |

## protectai/llm-guard (I4)

Paths are under `llm_guard/`.

| Topic | Behaviour and source |
| --- | --- |
| Python and pins | Python `>=3.10,<3.13` (`pyproject.toml:19`). It pins `presidio-analyzer==2.2.358` and `transformers==4.51.3` exactly (`pyproject.toml:21-34`). That conflicts with the Presidio version pinned for I1 and with the system Python 3.13. llm-guard must run in its own Python 3.12 environment or worker process, never in the same environment as I1. |
| Prompt-injection models | Pinned revisions are in `input_scanners/prompt_injection.py:25-63`, with `max_length=512` and `truncation=True`. `protectai/deberta-v3-base-prompt-injection-v2` is apache-2.0; the Hub head is `90c9989b1a34`, while llm-guard pins `89b085cd3304`. `-small-v2` is apache-2.0 but `gated=auto`. |
| Match type | The default `MatchType.FULL` (`prompt_injection.py:130`) truncates at 512 tokens. `CHUNKS` and `SENTENCE` cover the whole input (`prompt_injection.py:74-110`). Use `CHUNKS`. The default threshold is 0.92 (`prompt_injection.py:129`). |
| Secrets scanner | Writes the prompt to `tempfile.NamedTemporaryFile(delete=False)` (`input_scanners/secrets.py:466-468`) and removes it at line 494, outside any `try`/`finally`. An exception during the scan leaves the plaintext prompt on disk. Run it with a private tmpfs `TMPDIR`. Uses `bc-detect-secrets==1.5.43`. |
| Invisible text | Flags the Unicode categories `Cf`, `Co` and `Cn` (`input_scanners/invisible_text.py:21-33`). It is deterministic. |
| Run-time downloads | `input_scanners/sentiment.py:28` calls `nltk.download`. `input_scanners/anonymize_helpers/analyzer.py:102` downloads a spaCy model. Neither scanner is used. |

## StackOneHQ/defender (I4)

TypeScript, Node `>=22`, npm package `@stackone/defender` 0.9.6 (`package.json`).

| Topic | Behaviour and source |
| --- | --- |
| **Fail-open default** | When Tier 2 (the ONNX classifier) cannot load, `tier2Available` becomes `false` and the verdict silently reflects Tier 1 only (`src/core/prompt-defense.ts:140-147`). `requireTier2` defaults to `false` (`prompt-defense.ts:1512`). The adapter must pass `requireTier2: true`, which throws at line 1585. |
| Model artefact | The Git blob for `src/classifiers/models/minilm-multihead-v5/model_quantized.onnx` is a 133-byte LFS pointer. It names a 22,984,191-byte object with SHA-256 `3d4a1ba798c395c140202992c50e6c8de02fb1b9bd5aba6540848705b9c1e92c`. `src/sfe/model.ftz` also uses LFS. Git LFS can download objects during checkout. I0 leaves pointers in fresh source checkouts. `scripts/copy-models.cjs` requires materialized objects at build time. |
| Model licence | `README.md:122-126` describes a fine-tuned MiniLM-L6. The base model and the source repository declare Apache-2.0. The tuned weights have no separate model card identified at this pin. I4 requires model-specific licence evidence and a verified manifest entry before downloading either weight. |
| Limits | `maxTextLength` 10,000 characters by default (`src/classifiers/tier2-classifier.ts:152-156`). Text beyond it is cut (`tier2-classifier.ts:336,524,656-657`), and the result reports `truncated`. Within the bound the text is chunked to the model window and the maximum score is taken (`tier2-classifier.ts:487-596`). The adapter rejects input above the bound rather than scoring a prefix. |
| Network | Tiers 1 and 2 run locally. Tier 3 is an OpenAI-compatible LLM call (`src/classifiers/tier3-openai-compatible.ts:86-105`; https required) with a default safety timeout of 30 s (`tier3-openai-compatible.ts:40-41`). Tier 3 is not enabled: it is a paid or external API. |
| Dependencies | Runtime `nanoid` 6.0.2. Peer dependencies `onnxruntime-node` and `@huggingface/transformers` (`package.json` dependencies, devDependencies and peerDependencies). |
