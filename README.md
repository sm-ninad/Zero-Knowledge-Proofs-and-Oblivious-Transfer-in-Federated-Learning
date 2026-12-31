# Zero-Knowledge Proofs and Oblivious Transfer in Federated Learning

Extends Assignment 2: five-class heartbeat classification (N, S, V, F, Q) on MIT-BIH with a 1D-CNN. This prototype adds zero-knowledge proofs (ZKP) on client updates, secure aggregation, and 1-of-5 oblivious transfer (OT).

## Repository contents

| Path | Content |
|---|---|
| `zkp-ot-in-fl.ipynb` | Kaggle notebook with the output of the reported run |
| `zkp.py` | Phase A: commitments, range, square and norm proofs |
| `ot.py` | Phase B: 1-of-N oblivious transfer |
| `fl.py` | Phase C: FedAvg, secure aggregation, attacks |
| `test_security.py` | ZKP, secure aggregation and OT tests |
| `main.py`, `report.py` | Experiment runner, tables and figures |
| `data.py`, `partition.py`, `model.py` | Data loading, client splits, 1D-CNN |
| `results/` | Metrics, per-round history, figures and configuration |

## Protocol design

**Setup.** A stratified 10% of the training data is treated as public. It pre-trains the 1D-CNN, whose layers are then frozen. Five clients split the remaining data (Dirichlet, alpha = 0.5) and federate only the final layer (325 parameters), so every shared value is covered by a proof.

**Each round**
1. (ZKP+OT only) Each client fetches, by 1-of-5 OT, 200 public beats of the class it has fewest of. The server does not learn which class.
2. Each client trains the final layer locally and forms the update.
3. The client clips and quantizes the update (step 0.01, 8 bits, L2 bound 5.0), commits to each value with a Pedersen commitment, and proves the per-value range and the L2 bound without opening the commitments (sigma protocols, Fiat-Shamir).
4. The server verifies the proofs and rejects failing clients.
5. Accepted clients add pairwise Diffie-Hellman masks. The server sees only masked values and checks that their sum opens the weighted sum of the verified commitments.
6. The server applies the sample-weighted average (FedAvg).

Plain FedAvg skips steps 1 and 3 to 5.

## Security assumptions

- Discrete log and CDH are hard in the Ed25519 prime-order group; hashes act as random oracles.
- The server is honest-but-curious: it follows the protocol but tries to learn client data.
- Clients may send invalid updates and proofs, but do not collude with the server.
- OT is secure against semi-honest parties only.
- Masking assumes accepted clients stay online and public keys are authentic. A wrong masked value is detected and stops the run, but the client is not identified.
- Sample counts used as weights are trusted.
- The server learns which clients were rejected and each round's aggregate.

## Experiments

Plain FedAvg, FedAvg + ZKP and FedAvg + ZKP + OT, each in a clean and an attack setting. 20 rounds, 1 local epoch, Adam (lr 0.001), batch size 128, seed 42.

In the attack setting, client 0 submits one attack per round, in turn: boosted update (-50 times), over-norm vector, tampered commitment, replayed proof, and sign flip. Plain FedAvg has no proofs, so in the tampered and replayed rounds the attacker sends the boosted update.

### Client data (training beats)

| Client | N | S | V | F | Q | Total |
|---|---|---|---|---|---|---|
| 0 (attacker) | 39,202 | 7 | 654 | 4 | 1,149 | 41,016 |
| 1 | 2,053 | 427 | 1,777 | 57 | 23 | 4,337 |
| 2 | 10,362 | 145 | 24 | 163 | 41 | 10,735 |
| 3 | 4,954 | 108 | 733 | 203 | 2,276 | 8,274 |
| 4 | 2,131 | 1,114 | 1,499 | 94 | 1,720 | 6,558 |

Client 0 holds about 58% of the training data, mostly class N. This affects the results below.

## Results

### Classification metrics at round 20

| Experiment | Accuracy | Precision (macro) | Precision (weighted) | Recall (macro) | Recall (weighted) | F1 (macro) | F1 (weighted) |
|---|---|---|---|---|---|---|---|
| Plain, clean | 0.9533 | 0.7412 | 0.9287 | 0.6315 | 0.9533 | 0.6689 | 0.9397 |
| ZKP, clean | 0.9537 | 0.7361 | 0.9289 | 0.6334 | 0.9537 | 0.6688 | 0.9401 |
| ZKP+OT, clean | 0.9547 | 0.9045 | 0.9559 | 0.6883 | 0.9547 | 0.6989 | 0.9424 |
| Plain, attack | 0.0254 | 0.0051 | 0.0006 | 0.2000 | 0.0254 | 0.0099 | 0.0013 |
| ZKP, attack | 0.8704 | 0.6409 | 0.9527 | 0.8489 | 0.8704 | 0.6598 | 0.9030 |
| ZKP+OT, attack | 0.8794 | 0.6709 | 0.9493 | 0.8359 | 0.8794 | 0.7063 | 0.9069 |

Round 20 of the attack setting is a sign-flip round, in which the malicious update is accepted. Round 19 (a rejected replay) gives macro F1 0.8140 (ZKP) and 0.8075 (ZKP+OT).

### Per-class recall at round 20

| Experiment | N | S | V | F | Q |
|---|---|---|---|---|---|
| Plain, clean | 0.9977 | 0.0000 | 0.8446 | 0.3765 | 0.9384 |
| ZKP, clean | 0.9974 | 0.0000 | 0.8536 | 0.3765 | 0.9397 |
| ZKP+OT, clean | 0.9964 | 0.0108 | 0.8460 | 0.6481 | 0.9403 |
| Plain, attack | 0.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0000 |
| ZKP, attack | 0.8726 | 0.7482 | 0.8163 | 0.8704 | 0.9372 |
| ZKP+OT, attack | 0.8790 | 0.7554 | 0.8874 | 0.7222 | 0.9353 |

### Malicious update rejection

| Attack (4 rounds each) | Plain | ZKP | ZKP+OT |
|---|---|---|---|
| Boosted update | 0% | 100% | 100% |
| Over-norm vector | 0% | 100% | 100% |
| Tampered commitment | 0% | 100% | 100% |
| Replayed proof | 0% | 100% | 100% |
| All invalid updates (16) | 0% | 100% | 100% |
| Sign flip (within bounds) | 0% | 0% | 0% |

Honest updates wrongly rejected: 0 of 360. All 15 tests in `results/security_tests.csv` passed.

### Overhead (clean setting, means)

| Measure | Plain | ZKP | ZKP+OT |
|---|---|---|---|
| Proof generation per client (s) | 0 | 2.41 | 2.58 |
| Verification per client (s) | 0 | 3.09 | 3.27 |
| Proof size per client (KB) | 0 | 575 | 575 |
| Secure aggregation per round (s) | 0 | 0.38 | 0.41 |
| OT time per client (s) | 0 | 0 | 0.013 |
| OT transfer per client (KB) | 0 | 0 | 748 |
| Total time per round (s) | 0.44 | 28.4 | 30.5 |

Times are from a Kaggle CPU session.

### Figures

![Macro F1, clean](results/curve_f1_macro_clean.png)

![Macro F1, attack](results/curve_f1_macro_attack.png)

![Accuracy, clean](results/curve_accuracy_clean.png)

![Accuracy, attack](results/curve_accuracy_attack.png)

![Overhead](results/overhead_time.png)

Confusion matrices:

| | Clean | Attack |
|---|---|---|
| Plain | ![](results/plain_clean/confusion_matrix.png) | ![](results/plain_attack/confusion_matrix.png) |
| ZKP | ![](results/zkp_clean/confusion_matrix.png) | ![](results/zkp_attack/confusion_matrix.png) |
| ZKP+OT | ![](results/zkp_ot_clean/confusion_matrix.png) | ![](results/zkp_ot_attack/confusion_matrix.png) |

## Discussion

**Cost of ZKP on accuracy.** Plain and ZKP runs are almost identical when clean (macro F1 0.6689 and 0.6688). Quantization had no visible effect, and no honest update needed clipping.

**Value of ZKP under attack.** Plain FedAvg collapsed to predicting only class S. With ZKP, all invalid updates were rejected and the model stayed usable.

**Sign flip gets through.** A negated honest update has a normal size, so it passes a norm proof. Macro F1 dropped in every sign-flip round and recovered afterwards. Detecting this needs a different defence, such as robust aggregation.

**Why some attack rounds beat the clean runs.** This is not a benefit of the attack. When client 0 is rejected, its large N-heavy share is left out of that round, and the other clients, which hold most S beats, carry more weight. The clean runs detect almost no S beats (recall 0 to 0.01), mainly because client 0 dominates the weighted average. This explanation was not tested separately.

**Effect of OT.** In the clean setting, ZKP+OT raised macro F1 from 0.6688 to 0.6989 and F recall from 0.38 to 0.65. The gain comes from the extra public examples; OT only hides which class each client asked for. It did not solve the S problem.

**Overhead.** ZKP raised round time from 0.44 s to 28.4 s. A proof (575 KB) is about 440 times larger than the 1.3 KB update it covers. This is why only the final layer is federated.

## Limitations

- A norm proof limits the size of an update, not its honesty.
- The clean model is weak on rare classes, especially S. Class weighting or balanced client weights could be tried.
- Only the final layer is federated, so results are not directly comparable with Assignment 2.
- The OT catalogue is public data, so it demonstrates choice privacy, not data secrecy. The OT privacy tests are sanity checks, not proofs.
- The dataset has no patient IDs, so the split is by beat and scores are likely optimistic.
- One seed and one non-IID split were used.
- Educational code: not audited and not constant-time.

## How to reproduce

### Kaggle

1. Import `zkp-ot-in-fl.ipynb`.
2. Add the dataset [`shayanfazeli/heartbeat`](https://www.kaggle.com/datasets/shayanfazeli/heartbeat).
3. Turn Internet on (to install PyNaCl). A GPU is optional.
4. Run all cells.

### Locally

1. `pip install -r requirements.txt`
2. Put `mitbih_train.csv` and `mitbih_test.csv` in `data/`.
3. `python test_security.py`
4. `python main.py`
