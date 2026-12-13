# Evaluation results

Dataset: 21 synthetic files + 22 URLs (labels by construction; see tools/samples_lib.py). Offline mode, default thresholds 30/70. Positive class = Suspicious or Malicious.

## FILE (21 samples)

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 3-class acc. |
|---|---|---|---|---|---|---|---|---|---|
| IOC-only baseline | 3 | 0 | 9 | 9 | 1.0 | 0.25 | 0.4 | 0.0 | 0.571 |
| Full scanner | 11 | 0 | 1 | 9 | 1.0 | 0.917 | 0.957 | 0.0 | 0.905 |

## URL (22 samples)

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 3-class acc. |
|---|---|---|---|---|---|---|---|---|---|
| IOC-only baseline | 4 | 0 | 8 | 10 | 1.0 | 0.333 | 0.5 | 0.0 | 0.636 |
| Full scanner | 11 | 0 | 1 | 10 | 1.0 | 0.917 | 0.957 | 0.0 | 0.955 |

## ALL (43 samples)

| Method | TP | FP | FN | TN | Precision | Recall | F1 | FPR | 3-class acc. |
|---|---|---|---|---|---|---|---|---|---|
| IOC-only baseline | 7 | 0 | 17 | 19 | 1.0 | 0.292 | 0.452 | 0.0 | 0.605 |
| Full scanner | 22 | 0 | 2 | 19 | 1.0 | 0.917 | 0.957 | 0.0 | 0.93 |

## Confusion matrix, full scanner (rows = true label)

| | Clean | Suspicious | Malicious |
|---|---|---|---|
| **Clean** | 19 | 0 | 0 |
| **Suspicious** | 2 | 10 | 1 |
| **Malicious** | 0 | 0 | 11 |

## Errors (for error analysis)

- `injector.dll`: expected Suspicious, got Malicious (score 85): YARA rule PE_Process_Injection_APIs: Executable imports several process-injection APIs (T1055)
- `installer.zip`: expected Suspicious, got Clean (score 20): Archive contains executable/script files: setup.exe
- `https://bit.ly/3xYzAbC`: expected Suspicious, got Clean (score 15): URL shortener hides the final destination

Mean scan time 6.08 ms, max 30.88 ms.

Threshold sweep: see results/threshold_sweep.csv.