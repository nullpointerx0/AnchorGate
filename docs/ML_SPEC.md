# ML specification

What each model does, its input and output, how it is trained, and the baselines it must beat. Evaluation protocols are in [EVALUATION.md](EVALUATION.md).

## 1. Task definition

- **Unit:** a session (one client IP, one window; DATA_SPEC section 5).
- **Classes:** `benign`, `A`, `B`, `C`.
- **Output:** a decision in {`benign`, `A`, `B`, `C`, `undecided`, `unknown`}.
- **Constraint:** at inference the model sees only metadata features. Anchors are only labels ("learning using privileged information": privileged information is available in training, not at test time).

## 2. Model stack

| # | Model | Input | Output | Status |
|---|---|---|---|---|
| M0 | Beacon heuristic | `req_gap_cv`, `n_bursts_up` | malicious yes/no | Done (`baseline.beacon_heuristic`) |
| M1 | Gradient-boosted trees (sklearn HistGBM; LightGBM in ML-01) | `FEATURE_COLUMNS` | class probabilities | Done (starter) |
| M2 | Flow encoder (1D CNN or GRU) | `first_sizes`, `first_iats` per flow (32 x 2) | 64-d flow embedding | ML-02 |
| M3 | Session model (BiGRU with attention, or small transformer) | Sequence of flow embeddings + burst sequence | class probabilities | ML-03 (core) |
| M4 | Timing model (Gaussian mixture on log inter-request gaps of benign agents) | Request gaps | log-likelihood features | ML-04 |
| M5 | Open-set layer (isolation forest now; autoencoder optional) | Features or session embedding | outlier score -> `unknown` | Done (iforest) / ML-05 |
| M6 | Split conformal prediction | Class probabilities | prediction set -> `undecided` | Done |
| M7 | Adversarial training | Ladder samples (EVALUATION E3) | Robust M1/M3 | ML-08 |

### 2.1 M1: gradient-boosted trees (starter baseline)

- `HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, min_samples_leaf=clip(n_train/10, 2, 20))`.
- Why it matters: strong tabular baseline. If the deep models do not beat it, we report that honestly (week 7 gate).
- ML-01 adds LightGBM with the same features as the official "LightGBM baseline".

### 2.2 M2: flow encoder

- Input per flow: 32 steps x [signed size / 1500, log1p(iat)]; zero-padded with a mask.
- Architecture options: (a) 1D CNN, 3 conv layers (32/64/64 channels, kernel 3) + global max pool + linear(64); (b) GRU(hidden 64).
- Pretraining (optional): predict the flow's SNI category (LLM / tool / other) as a self-supervised task; no anchors needed.
- Output: 64-d embedding per flow.

### 2.3 M3: session model (core contribution)

- Input: ordered sequence (max 64) of per-burst tokens: [dir, log size, log duration, log gap since previous burst, SNI category one-hot, flow embedding from M2].
- Architecture: BiGRU(hidden 64) + additive attention pooling + linear(4), **or** a 2-layer transformer encoder (d=64, 4 heads) with a CLS token. Pick by validation macro-F1.
- Loss: cross-entropy with class weights (inverse frequency).
- Optimiser: AdamW, lr 1e-3, weight decay 1e-4, early stopping on calibration macro-F1, batch size 64.
- Size budget: under 1M parameters (Pi inference).
- Why session level: a single connection to an LLM API looks the same whoever makes it; the *sequence* (LLM call, tool call, LLM call with a growing context) is what separates agents from C2, LLM-querying malware and covert channels.

### 2.4 M4: timing model

- Fit a K-component GMM (K chosen by BIC, 2 to 8) to log inter-request gaps of benign agent sessions only.
- Features added to the session model: mean and min log-likelihood of the session's gaps, and the fraction of gaps below the 5th percentile likelihood.
- Why: RITA-style detectors fail because agents are irregular; the GMM learns what normal agent irregularity looks like instead of assuming regularity.

### 2.5 M5: open-set

- Current: `IsolationForest(n_estimators=200)` on training features; threshold = 1st percentile of training scores. Below it, the decision is `unknown`.
- ML-05: also try an autoencoder on M3 embeddings, and Mahalanobis distance to class means; choose by E4 (leave-one-framework-out) unknown detection AUROC.

### 2.6 M6: conformal abstention

- Split conformal with score `1 - p_true` (LAC). `qhat` is the ceil((n+1)(1-alpha))/n quantile of calibration scores.
- Decision = the only class in the set; otherwise `undecided`.
- Guarantee: marginal coverage ≥ 1 - alpha **only if** test data is exchangeable with calibration data. Under drift (E6) this can break, and we must report that.
- Optional ML-09: class-conditional (Mondrian) conformal so coverage holds per class.
- Measured coverage per class, standard and Mondrian: [results/p6/RESULTS.md](../results/p6/RESULTS.md), section 3.

### 2.7 M7: adversarial training

Add the evasive variants from the adversarial ladder (timing mimic, structure mimic, chaff) to training, keeping the learned evader (step 4) unseen for testing.

## 3. Training data rules

- P4 uses collection-specific time cuts and assigns each emulator run as a unit. Benign processes can cross splits. Framework and provider holdouts apply to their respective generalisation protocols.
- Calibration data is never used for fitting model weights.
- Class balance: report counts; use class weights rather than oversampling duplicates.
- Seeds: report mean ± std over 3 seeds for every learned model.

## 4. Deployment format

- M1: joblib bundle (scikit-learn available on the Pi).
- M2 + M3: export to ONNX (`torch.onnx.export`, opset ≥ 17) and wrap with an object exposing `predict_proba` over a session table, so the bundle contract in API.md section 1.5 still holds.
- Budget on the Pi: one 60 s window for all active clients processed in under 60 s (measured in E7).

### Demo model

The Docker demo defaults to `docker-candidate-b.joblib`, and the Windows solo and three-laptop demos default to `stage-i-hosted-candidate.joblib`.

After Ollama changed from 0.40.19 to 0.40.26, streamed replies grew by 23 bytes, and both the Stage I hosted candidate and the evaluation model recognised emulator A in 0 of 20 Docker test sessions (17 undecided, 3 called C, none called benign). The detector depends on the server version's exact reply size: a candidate retrained on recordings from the new version recognised 19 of 20 on the same laptop and setup that supplied its training cycles, and a further 40-byte increase dropped it to 6 of 20.

## 5. Metrics recorded by `train`

`macro_f1_top`, `report_top` (per-class precision/recall/F1), `conformal_coverage`, `abstain_rate`, `accuracy_when_decided`, `unknown_rate`, `binary_f1_model`, `binary_f1_beacon_heuristic`, split sizes and class counts. Definitions are in EVALUATION.md section 3.

## 6. What we will not claim

- Numbers from mock traffic (the smoke tests) are pipeline checks, not results.
- No accuracy target is promised before the week 5 dataset exists.
- Robustness is reported up to the ladder step where detection fails, not as "robust" in general.
