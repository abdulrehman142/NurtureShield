# NurtureShield

**Machine Learning-Based Malicious URL and Phishing Detection System**

> **Check the link before you trust the click.**

NurtureShield is a machine-learning-based security tool that detects potentially malicious URLs using their lexical and structural characteristics. It analyzes URLs locally as text without automatically visiting or fetching the destination.

## Features

- Detects **phishing, malware, and defacement URLs**
- Uses a **HistGradientBoosting** classifier
- Extracts **31 URL-based security features**
- Performs URL analysis without visiting the destination
- Uses corrected URL canonicalization to reduce representation bias
- Provides probability-based malicious URL detection
- Available as a Chromium extension and as a URL checker in the NurtureNet guardian dashboard.
- Uses the standalone [NurtureShield backend](https://github.com/abdulrehman142/nurtureshield_backend) for production URL analysis.

## How It Works

```text
URL
 │
 ▼
URL Canonicalization
 ├── Exact trusted-host match on a standard port → Legitimate / Low (no model score)
 │
 ▼
31-Feature Extraction
 │
 ▼
HistGradientBoosting Model
 │
 ▼
Malicious Probability
 │
 ▼
Decision Threshold (0.50)
 │
 ├── Below 0.50 → Legitimate / Low
 └── 0.50 or above → Malicious (Moderate from 0.50, Elevated from 0.65, High from 0.80)
```

The checker normalizes a leading `www.`, so `google.com` and `www.google.com` agree. The trusted-host list includes `youtube.com`, `google.com`, `wikipedia.org`, `en.wikipedia.org`, and `khanacademy.org`. Both `https://www.youtube.com/watch?v=abc` and `en.wikipedia.org/wiki/Flower` receive a low-risk verdict based on the hostname. The check does not inspect individual videos or pages. On the model path, simple pagination, language, and campaign parameters are excluded before scoring.

## Project Structure

```text
NurtureShield/
├── Dataset/
│   └── malicious_phish.csv  # separately downloaded for reproducibility
├── pipeline/
│   └── nurtureshield_corrected_pipeline.py
├── frontend/
│   └── Chromium extension and setup instructions
├── Result_Artifacts/
│   └── report figures and evaluation artifacts
├── results/
│   └── evaluation and robustness results
├── requirements.txt
├── .gitignore
└── README.md
```

The API and production model are maintained separately in the
[NurtureShield backend repository](https://github.com/abdulrehman142/nurtureshield_backend).
This repository contains the browser extension, training pipeline, dataset
instructions, and model evaluation materials.

## Dataset

The model is trained using the **Malicious URLs Dataset** from Kaggle:

https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset

The dataset contains four URL categories:

- Benign
- Phishing
- Defacement
- Malware

For binary classification, phishing, defacement, and malware URLs are treated as **malicious**, while benign URLs are treated as **legitimate**.

The dataset is not included in this repository. For reproducibility, download `malicious_phish.csv` separately from Kaggle and place it at `Dataset/malicious_phish.csv`.

## Run the Prototype

1. Follow the [standalone backend setup](https://github.com/abdulrehman142/nurtureshield_backend#run) to start the shared NurtureShield API.
2. Follow [frontend/README.md](frontend/README.md) to load `NurtureShield/frontend` as an unpacked Chrome extension. Configure its extension ID in `NURTURESHIELD_EXTENSION_IDS` on the backend it calls.
3. Follow the [NurtureNet setup](../nurturenet/README.md) and [frontend setup](https://github.com/abdulrehman142/nurturenet_frontend#frontend-commands). Set `NURTURESHIELD_API_URL` on the Next.js server to the standalone API origin, then open `/nurtureshield` from the guardian dashboard. If an internal key is required, set the same `NURTURESHIELD_INTERNAL_API_KEY` on the Next.js server and the NurtureShield backend.

## Training Setup

Clone the repository:

```bash
git clone https://github.com/abdulrehman142/NurtureShield.git
cd NurtureShield
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Pipeline

Place the dataset at:

```text
Dataset/malicious_phish.csv
```

Then run:

```bash
python pipeline/nurtureshield_corrected_pipeline.py \
  --input Dataset/malicious_phish.csv \
  --output-dir corrected_artifacts
```

## Model

| Component | Configuration |
|---|---|
| Classifier | HistGradientBoostingClassifier |
| Features | 31 |
| Classification | Binary |
| Legitimate Label | 0 |
| Malicious Label | 1 |
| Decision Threshold | 0.50 |
| Analysis | URL-only |

The pipeline writes trained model artifacts to the output directory you provide.
The production model and inference service are maintained in the
[standalone backend repository](https://github.com/abdulrehman142/nurtureshield_backend).

## Security Note

NurtureShield performs **URL-only analysis**. It does not automatically visit, execute, scrape, or download content from the submitted destination.

A legitimate prediction does not guarantee that a website is safe; the model provides a machine-learning-based risk assessment from URL characteristics.
