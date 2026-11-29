## SMS Shield: NLP-Based SMS Spam & Phishing Classifier
## Problem Statement
Unsolicited promotional SMS messages and smishing (SMS phishing) links pose major security and spam risks to mobile users. This project builds an automated machine learning pipeline and real-time web dashboard to classify incoming SMS messages into legitimate (`ham`) or fraudulent/spam (`spam`) threats.

##Dataset & Column Information
- **Source:** [UCI SMS Spam Collection Dataset](https://archive.ics.uci.edu/dataset/228/sms+spam+collection)
- **Size:** 5,572 raw messages (5,169 unique records after deduplication).
- **Columns:**
  - `label`: Target class (`ham` for legitimate messages, `spam` for unsolicited/phishing messages).
  - `message`: Raw text content of the SMS.

## Libraries & Tools Used
- **Language:** Python 3
- **Data & Statistics:** `pandas`, `numpy`, `scipy` (Welch's T-Test)
- **NLP & Machine Learning:** `scikit-learn` (Regex preprocessing, Word & Char TF-IDF `FeatureUnion`, Multinomial Naive Bayes, Logistic Regression, `GridSearchCV`), `joblib`
- **Visualization & Deployment:** `matplotlib`, `seaborn`, `streamlit`

## Key Results & Model Scores
- **Statistical Significance:** Welch’s Two-Sample T-Test confirmed significant character-length divergence between spam and ham ($p < 0.0001$).
- **Winning Model:** Tuned Logistic Regression with Hybrid Word `(1, 2)` + Character `(3, 5)` TF-IDF features.
- **Performance:** Achieved **>98% Accuracy** and **~0.95+ Spam F1-Score** with strong ROC-AUC separation on unseen test data.

## Repository Structure
- `data/` – Dataset source link and column documentation (`dataset_info.txt`).
- `notebooks/` – Step-by-step Jupyter/Colab notebooks (EDA, Preprocessing, Modeling).
- `src/` – Streamlit web application (`app.py`) and serialized model (`sms_spam_model.pkl`).
- `docs/` – Final project report (PDF) and presentation slides (PPT).

## How to Run Locally
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Launch the Streamlit dashboard:
   ```bash
   streamlit run src/app.py
   ```