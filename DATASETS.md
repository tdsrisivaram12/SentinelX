# SentinelX — Datasets & Large Artifacts Setup Guide

To keep the GitHub repository fast, clean, and within GitHub's file-size and Git LFS quotas, **raw/processed training datasets** and the optional 645 MB Model 2 URL Random Forest artifact are excluded from Git (while remaining intact on the local development machine).

All **runtime ML models** required to run the unified SentinelX platform are tracked in **Git LFS** (~37.6 MB total) and download automatically when you clone with Git LFS enabled.

---

## 1. Runtime Models Included via Git LFS (Automatic on `git clone`)

| File Path | Size | Used By |
|---|---:|---|
| `model1/models/url_xgb_model.json` | 19.93 MB | Model 1 & Unified Backend (Primary URL Classifier) |
| `model1/models/url_lgb_model.txt` | 3.98 MB | Model 1 Ensemble |
| `model1/models/url_text_stack.joblib` | 3.97 MB | Model 1 URL Text Stack |
| `model2/artifacts/best_pdf_threat_model.joblib` | 1.55 MB | Model 2 PDF/Document Classifier |
| `model2/artifacts/xgb_model.joblib` | 1.55 MB | Model 2 XGBoost Artifact |
| `model2/artifacts/rf_model.joblib` | 5.60 MB | Model 2 Random Forest Artifact |
| `sentinelx_ml/model/sentinelx_url_rf.joblib` | 1.03 MB | Member 2 Secondary URL Classifier |
| `shared/ml/models/*.onnx` & `android/app/src/main/assets/*.onnx` | < 1 KB | Android / Edge ONNX models |

---

## 2. Excluded Large Files & How to Reproduce Them

### A. Model 1 Reputation Blocklists & Raw/Processed Training Data
Excluded paths:
- `model1/data/reputation/block_urls.tsv` (96.95 MB)
- `model1/data/reputation/block_hosts.tsv` (10.92 MB)
- `model1/data/raw/` (`phishing_database_active.txt`, `kaggle_malicious_phish.csv`, `kaggle_phishing_site_urls.csv`, `urlhaus_filter.txt`, `faizann24_data.csv`, `phiusiil.zip`, `incertum_mega.csv`, `tranco_top1m.csv.zip`, `phishing_filter.txt`)
- `model1/data/processed/` (`features.npz`, `dataset.csv`)

**Runtime impact:** The application runs immediately without these files (Tranco allowlists `allow_trusted.txt` & `allow_popular.txt` plus all ML models are included). To populate the full local URLhaus/OpenPhish/Phishing.Database blocklists, run:
```powershell
python -c "from model1.reputation_checker import update_feeds; update_feeds()"
```
To rebuild the full Model 1 training dataset & retrain:
```powershell
python -m model1.dataset_preparation
python -m model1.train_url_model
```

### B. Model 2 Training Datasets & Optional 645 MB URL RF Artifact
Excluded paths:
- `model2/artifacts/url_threat_model.joblib` (644.91 MB — exceeds GitHub's 100 MB file limit and 1 GB free LFS budget; not required by the unified backend, which uses Model 1's XGBoost + `sentinelx_ml` RF)
- `model2/data/PDFMalware2022.csv` (2.24 MB)
- `model2/data/user_datasets/` (`malicious_phish.csv`, `phishing_site_urls.csv`, `PDFMalware2022.csv`, `PDFMalware2022.parquet`)
- `model2/data/processed/` (`train.csv`, `val.csv`, `test.csv`)

**To reproduce Model 2 training locally:**
1. Place `PDFMalware2022.csv` (CIC-Evasive-PDFMal2022) in `model2/data/PDFMalware2022.csv`.
2. Run:
   ```powershell
   python -m model2.dataset_preparation
   python -m model2.train_model
   ```
3. (Optional) To rebuild `model2/artifacts/url_threat_model.joblib`, place `malicious_phish.csv` and `phishing_site_urls.csv` in `model2/data/user_datasets/` and run `python -m model2.url_threat_model`.
