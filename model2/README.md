# SentinelX – Model 2: Multi-Format Document Threat Detection

ML-based static security analysis and user-confirmation-based blocking for **PDF, Word, Excel, PowerPoint, CSV, TXT, and RTF** documents.

## Supported Formats
- **PDF**: `.pdf`
- **Microsoft Word**: `.doc`, `.docx`, `.docm`
- **Microsoft Excel**: `.xls`, `.xlsx`, `.xlsm`, `.csv`
- **Microsoft PowerPoint**: `.ppt`, `.pptx`, `.pptm`
- **Other documents**: `.txt`, `.rtf`

## Project Structure

```text
model2/
├── __init__.py
├── file_detector.py         # Signature & magic-byte format detection, mismatch & executable rejection
├── feature_extractor.py     # Unified format-aware dispatcher (preserves PDF compatibility)
├── pdf_features.py          # PDF security feature extractor
├── word_features.py         # Word (.doc/.docx/.docm) feature extractor
├── excel_features.py        # Excel (.xls/.xlsx/.xlsm) feature extractor
├── ppt_features.py          # PowerPoint (.ppt/.pptx/.pptm) feature extractor
├── csv_features.py          # CSV formula-injection & URL extractor
├── text_features.py         # TXT phishing, obfuscated-link & script extractor
├── rtf_features.py          # RTF embedded object, linking & exploit-marker extractor
├── preprocessing.py         # Format-specific schemas & leakage-free preprocessors
├── dataset_preparation.py   # CIC-Evasive-PDFMal2022 cleaning & stratified splitting
├── train_model.py           # Random Forest vs XGBoost training (PDF + multi-format support)
├── evaluate_model.py        # Held-out test evaluation, confusion matrix & ROC plots
├── url_threat_model.py      # Embedded URL threat classifier (trained on malicious_phish.csv)
├── predict_document.py      # Unified multi-format prediction CLI & Python API
├── predict_pdf.py           # Backward-compatible PDF prediction CLI & Python API
├── file_blocker.py          # User-confirmation blocking workflow & audit logging
├── quarantine.py            # Isolated .qtn quarantine vault & SHA-256 verified restoration
├── data/                    # Real-world Kaggle datasets & processed splits
├── quarantine_vault/        # Quarantined files, manifest, block registry & audit log
└── artifacts/               # Saved joblib models, evaluation JSON & diagnostic plots
```

## Usage (Windows PowerShell)

```powershell
# Unified multi-format prediction (JSON output)
python -m model2.predict_document "path\to\document.docx"

# Unified multi-format prediction + interactive user-confirmation blocking
python -m model2.predict_document "path\to\document.pdf" --interactive

# Train PDF model (default) or another format with a real-world Kaggle dataset
python -m model2.train_model
python -m model2.train_model --format word --dataset "path\to\word_dataset.csv"

# Evaluate trained model
python -m model2.evaluate_model --format pdf

# Quarantine management
python -m model2.quarantine list
python -m model2.quarantine verify <quarantine_id>
python -m model2.quarantine restore <quarantine_id> --authorized-by <analyst_id>
```
