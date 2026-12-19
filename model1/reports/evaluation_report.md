# SentinelX Model 1 - URL classifier evaluation

Test samples: **108490** (domain-grouped hold-out)

* Accuracy: **0.9226**
* Macro F1: **0.9140**
* Weighted F1: **0.9225**
* ROC-AUC (OvR macro): **0.9806**
* Malicious-vs-Genuine: precision 0.9591, recall 0.9139, F1 0.9359, FPR 0.0454

## Per-class

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| Genuine | 0.9049 | 0.9546 | 0.9291 | 50121 |
| Phishing | 0.9485 | 0.8951 | 0.9210 | 50036 |
| Malware | 0.8881 | 0.8955 | 0.8918 | 8333 |

## Confusion matrix (rows = actual, cols = predicted)

| | Genuine | Phishing | Malware |
|---|---|---|---|
| **Genuine** | 47845 | 2021 | 255 |
| **Phishing** | 4566 | 44785 | 685 |
| **Malware** | 461 | 410 | 7462 |

## Response engine (warn >= 0.750, block >= 0.964)

| True class | Allow | Warn | Block |
|---|---|---|---|
| Genuine | 97.90% | 1.86% | 0.24% |
| Phishing | 12.45% | 13.72% | 73.82% |
| Malware | 7.91% | 5.44% | 86.66% |

![cm](confusion_matrix.png)
![roc](roc_pr_curves.png)
![fi](feature_importance.png)

```
              precision    recall  f1-score   support

     Genuine     0.9049    0.9546    0.9291     50121
    Phishing     0.9485    0.8951    0.9210     50036
     Malware     0.8881    0.8955    0.8918      8333

    accuracy                         0.9226    108490
   macro avg     0.9139    0.9150    0.9140    108490
weighted avg     0.9237    0.9226    0.9225    108490

```