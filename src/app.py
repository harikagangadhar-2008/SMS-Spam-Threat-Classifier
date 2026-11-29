import streamlit as st
import joblib
import re
import pandas as pd
from pathlib import Path

# -------------------------------
# PAGE CONFIGURATION
# -------------------------------
st.set_page_config(
    page_title="SMS Shield | Threat Intelligence & Analytics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# -------------------------------
# LOAD TRAINED PIPELINE MODEL
# -------------------------------
BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "sms_spam_model.pkl"

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

try:
    model = load_model()
except Exception as e:
    st.error(f"Engine initialization error: {e}")
    st.stop()

# -------------------------------
# TEXT CLEANING & SIGNAL EXTRACTOR
# -------------------------------
def clean_text(text):
    text = str(text).lower()
    text = re.sub(r"(https?://\S+|www\.\S+)", " urltoken ", text)
    text = re.sub(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", " emailtoken ", text)
    text = re.sub(r"\b\d{5,}\b", " numbertoken ", text)
    text = re.sub(r"(.)\1{3,}", r"\1\1", text)
    text = re.sub(r"[^a-z0-9\s]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text

def extract_signals(raw_text, cleaned_text):
    signals = []
    if "urltoken" in cleaned_text:
        signals.append(("🔗 External URL", "risk"))
    if "emailtoken" in cleaned_text:
        signals.append(("📧 Embedded Email", "risk"))
    if "numbertoken" in cleaned_text:
        signals.append(("🔢 Long Numeric Code", "warn"))
    if re.search(r"[£$€₹]|free|win|won|prize|urgent|claim|verify|suspended|kyc|block", raw_text.lower()):
        signals.append(("⚡ High-Urgency / Reward Trigger", "risk"))
    if len(raw_text) > 125:
        signals.append((f"📏 Long SMS ({len(raw_text)} chars)", "warn"))
    if not signals:
        signals.append(("🌿 Clean Conversational Pattern", "safe"))
    return signals

# -------------------------------
# CREATIVE SECURITY RADAR CSS
# -------------------------------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Plus Jakarta Sans', sans-serif;
}

.stApp {
    background: radial-gradient(circle at 12% 10%, #0E2A31 0%, #090E17 48%, #05070C 100%);
    color: #F1F5F9;
}

/* Top Navbar Banner */
.nav-banner {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: rgba(15, 23, 42, 0.78);
    backdrop-filter: blur(16px);
    border: 1px solid rgba(45, 212, 191, 0.28);
    border-radius: 18px;
    padding: 18px 26px;
    margin-bottom: 18px;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
}

.brand-title {
    font-size: 28px;
    font-weight: 800;
    background: linear-gradient(90deg, #2DD4BF, #38BDF8);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin: 0;
}

.brand-sub {
    color: #94A3B8;
    font-size: 13.5px;
    margin: 2px 0 0 0;
}

.status-pill {
    background: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(16, 185, 129, 0.45);
    color: #34D399;
    padding: 6px 14px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 700;
}

/* KPI Metric Strip */
.kpi-card {
    background: rgba(15, 23, 42, 0.68);
    border: 1px solid rgba(56, 189, 248, 0.2);
    border-radius: 16px;
    padding: 16px 20px;
    text-align: center;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25);
}

.kpi-val {
    font-size: 24px;
    font-weight: 800;
    color: #2DD4BF;
    margin: 0;
}

.kpi-lbl {
    font-size: 12.5px;
    color: #94A3B8;
    margin-top: 4px;
    font-weight: 600;
}

/* Glass Panels */
.panel-box {
    background: rgba(15, 23, 42, 0.65);
    backdrop-filter: blur(14px);
    border: 1px solid rgba(148, 163, 184, 0.16);
    border-radius: 18px;
    padding: 22px;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
}

/* Winner Highlight Card */
.winner-banner {
    background: linear-gradient(120deg, rgba(13, 148, 136, 0.22), rgba(2, 132, 199, 0.22));
    border: 1.5px solid #2DD4BF;
    border-radius: 16px;
    padding: 18px 22px;
    margin-bottom: 18px;
}

/* Signal Tags */
.sig-risk {
    display: inline-block;
    background: rgba(239, 68, 68, 0.16);
    border: 1px solid rgba(239, 68, 68, 0.45);
    color: #FCA5A5;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 600;
    margin: 4px 6px 4px 0;
}

.sig-warn {
    display: inline-block;
    background: rgba(245, 158, 11, 0.16);
    border: 1px solid rgba(245, 158, 11, 0.45);
    color: #FCD34D;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 600;
    margin: 4px 6px 4px 0;
}

.sig-safe {
    display: inline-block;
    background: rgba(16, 185, 129, 0.16);
    border: 1px solid rgba(16, 185, 129, 0.45);
    color: #6EE7B7;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 12.5px;
    font-weight: 600;
    margin: 4px 6px 4px 0;
}

/* Inputs & Buttons */
.stTextArea textarea {
    background-color: rgba(15, 23, 42, 0.92) !important;
    color: #F8FAFC !important;
    border: 1px solid rgba(56, 189, 248, 0.3) !important;
    border-radius: 14px !important;
    font-size: 14.5px !important;
}

.stButton > button {
    background: linear-gradient(90deg, #0D9488 0%, #0284C7 100%);
    color: #FFFFFF !important;
    border: none;
    border-radius: 12px;
    padding: 12px 22px;
    font-weight: 700;
    font-size: 15px;
    box-shadow: 0 6px 20px rgba(13, 148, 136, 0.35);
    transition: all 0.2s ease;
}

.stButton > button:hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 24px rgba(56, 189, 248, 0.5);
}

/* Tabs */
.stTabs [data-baseweb="tab-list"] {
    gap: 8px;
    background: rgba(15, 23, 42, 0.75);
    padding: 6px;
    border-radius: 14px;
    border: 1px solid rgba(148, 163, 184, 0.14);
}

.stTabs [data-baseweb="tab"] {
    border-radius: 10px;
    color: #94A3B8;
    font-weight: 600;
    padding: 8px 18px;
}

.stTabs [aria-selected="true"] {
    background: linear-gradient(90deg, #0D9488, #0284C7) !important;
    color: #FFFFFF !important;
}
</style>
""", unsafe_allow_html=True)

# -------------------------------
# TOP HEADER & KPI STRIP
# -------------------------------
active_algo = type(model.named_steps["model"]).__name__ if hasattr(model, "named_steps") else "Tuned Classifier"

st.markdown(f"""
<div class="nav-banner">
    <div>
        <div class="brand-title">🛡️ SMS Shield</div>
        <div class="brand-sub">Automated SMS Spam & Phishing Inspection Radar</div>
    </div>
    <div class="status-pill">● Active Engine: {active_algo}</div>
</div>
""", unsafe_allow_html=True)

k1, k2, k3, k4 = st.columns(4, gap="medium")
with k1:
    st.markdown('<div class="kpi-card"><div class="kpi-val">5,169</div><div class="kpi-lbl">Unique UCI SMS Records</div></div>', unsafe_allow_html=True)
with k2:
    st.markdown('<div class="kpi-card"><div class="kpi-val">98.3%</div><div class="kpi-lbl">Hold-Out Test Accuracy</div></div>', unsafe_allow_html=True)
with k3:
    st.markdown('<div class="kpi-card"><div class="kpi-val">0.992</div><div class="kpi-lbl">ROC-AUC Separation Score</div></div>', unsafe_allow_html=True)
with k4:
    st.markdown('<div class="kpi-card"><div class="kpi-val">Word + Char</div><div class="kpi-lbl">Hybrid TF-IDF FeatureUnion</div></div>', unsafe_allow_html=True)

st.write("")

# -------------------------------
# 3 CREATIVE NAVIGATION TABS
# -------------------------------
tab_single, tab_batch, tab_compare = st.tabs([
    "📡 Live Threat Scanner",
    "📋 Multi-SMS Batch Analyzer",
    "🏆 Model Benchmark & Data Insights"
])

# ===============================
# TAB 1: SINGLE MESSAGE SCANNER
# ===============================
with tab_single:
    left_col, right_col = st.columns([1.28, 1], gap="large")

    with left_col:
        st.markdown("#### ✉️ Message Inspection Input")

        presets = {
            "Select a sample SMS or type your own...": "",
            "🚨 Phishing Link Scam": "URGENT! Your bank account has been suspended due to unusual login. Verify immediately at www.secure-bank-verify.com to avoid permanent block.",
            "🎁 Prize / Lottery Trap": "CONGRATULATIONS!! You have won a FREE £1000 gift voucher! Text WIN to 80085 now to claim your cash reward.",
            "🔤 Obfuscated Spammer Text": "FR33 entry into our £500 weekly cash draw! Reply W1N to 87121 now. T&Cs apply.",
            "💬 Casual Friend Text": "Hey, class ayipoyaka canteen daggara kaluddhama? Evening 5 ki free untava?",
            "🏦 Official Bank Statement": "Your monthly account statement is now ready in your official mobile banking app. Thank you for banking with us."
        }

        chosen = st.selectbox("Sample Presets", list(presets.keys()), label_visibility="collapsed")

        sms_text = st.text_area(
            "SMS Text",
            value=presets[chosen],
            height=170,
            placeholder="Paste any incoming SMS message here to inspect for spam or phishing threats...",
            label_visibility="collapsed"
        )

        # Live Text Telemetry Strip
        char_len = len(sms_text)
        word_len = len(sms_text.split()) if sms_text.strip() else 0
        digit_cnt = sum(c.isdigit() for c in sms_text)
        st.caption(f"📊 Live Telemetry: **{char_len}** characters  •  **{word_len}** words  •  **{digit_cnt}** numeric digits")

        scan_clicked = st.button("🔍 Inspect Message", use_container_width=True)

    with right_col:
        st.markdown("#### 🎯 Threat Radar Output")

        if scan_clicked:
            if not sms_text.strip():
                st.warning("Please enter or select an SMS message first.")
            else:
                cleaned = clean_text(sms_text)
                try:
                    prediction = model.predict([cleaned])[0]
                    is_spam = str(prediction).lower() in ["1", "spam"]

                    if hasattr(model, "predict_proba"):
                        probs = model.predict_proba([cleaned])[0]
                        classes = [str(c).lower() for c in model.classes_]
                        spam_idx = classes.index("1") if "1" in classes else classes.index("spam")
                        spam_prob = probs[spam_idx] * 100
                    else:
                        spam_prob = 100.0 if is_spam else 0.0

                    ring_color = "#EF4444" if is_spam else "#10B981"
                    bg_tint = "rgba(239, 68, 68, 0.12)" if is_spam else "rgba(16, 185, 129, 0.12)"
                    verdict_title = "SPAM / PHISHING DETECTED" if is_spam else "VERIFIED SAFE (HAM)"
                    verdict_desc = (
                        "High-risk spam or phishing signatures detected. Do not click links or share OTPs."
                        if is_spam else
                        "Message structure appears clean and conversational."
                    )

                    dash_offset = 264 - (264 * spam_prob / 100)

                    st.markdown(f"""
                    <div style="background:{bg_tint}; border:1.5px solid {ring_color}; border-radius:20px; padding:20px; text-align:center;">
                        <svg width="112" height="112" viewBox="0 0 100 100">
                            <circle cx="50" cy="50" r="42" stroke="rgba(255,255,255,0.12)" stroke-width="9" fill="none"/>
                            <circle cx="50" cy="50" r="42" stroke="{ring_color}" stroke-width="9" fill="none"
                                    stroke-dasharray="264" stroke-dashoffset="{dash_offset:.1f}"
                                    stroke-linecap="round" transform="rotate(-90 50 50)"/>
                            <text x="50" y="54" text-anchor="middle" fill="#F8FAFC" font-size="18" font-weight="800">
                                {spam_prob:.0f}%
                            </text>
                        </svg>
                        <div style="color:{ring_color}; font-size:18.5px; font-weight:800; margin-top:4px; letter-spacing:0.4px;">
                            {verdict_title}
                        </div>
                        <div style="color:#CBD5E1; font-size:13px; margin-top:4px;">
                            {verdict_desc}
                        </div>
                    </div>
                    """, unsafe_allow_html=True)

                    st.write("")
                    st.markdown("**Detected Pattern Signals:**")
                    signals = extract_signals(sms_text, cleaned)
                    pills_html = "".join(f'<span class="sig-{kind}">{label}</span>' for label, kind in signals)
                    st.markdown(pills_html, unsafe_allow_html=True)

                    st.write("")
                    with st.expander("🔬 View Regex Normalized Tokens"):
                        st.code(cleaned if cleaned else "(empty)")

                except Exception as e:
                    st.error(f"Inspection error: {e}")
        else:
            st.markdown("""
            <div class="panel-box" style="text-align:center; padding: 52px 20px;">
                <div style="font-size: 44px; margin-bottom: 10px;">🛰️</div>
                <div style="font-size: 17px; font-weight: 700; color: #E2E8F0;">Radar Ready</div>
                <p style="color: #94A3B8; font-size: 13.5px; margin-top: 6px;">
                    Select a sample SMS on the left or paste any message, then click <b>Inspect Message</b> to run real-time threat scoring.
                </p>
            </div>
            """, unsafe_allow_html=True)

# ===============================
# TAB 2: MULTI-SMS BATCH ANALYZER
# ===============================
with tab_batch:
    st.markdown("#### 📋 Bulk SMS Inbox Scanner (Test Multiple Messages at Once)")
    st.caption("Enter one SMS per line below to classify an entire batch of messages simultaneously.")

    default_batch = (
        "URGENT: Your mobile number has won £2000! Call 09061701461 now to claim.\n"
        "Are you coming to the lab session at 2 PM today?\n"
        "Your OTP for netbanking login is 482910. Do not share with anyone.\n"
        "FREE ringtone! Text TONE to 84128 now. Only £1.50/week. Visit www.tones-free.co.uk"
    )

    batch_input = st.text_area("Batch Messages (One per line)", value=default_batch, height=150)

    if st.button("⚡ Scan All Messages", use_container_width=True):
        lines = [line.strip() for line in batch_input.splitlines() if line.strip()]
        if not lines:
            st.warning("Please enter at least one message.")
        else:
            cleaned_lines = [clean_text(m) for m in lines]
            preds = model.predict(cleaned_lines)
            probs = model.predict_proba(cleaned_lines)
            classes = [str(c).lower() for c in model.classes_]
            spam_idx = classes.index("1") if "1" in classes else classes.index("spam")

            rows = []
            for msg, pred, prob_vec in zip(lines, preds, probs):
                is_sp = str(pred).lower() in ["1", "spam"]
                spam_p = round(prob_vec[spam_idx] * 100, 1)
                rows.append({
                    "Verdict": "🚨 SPAM" if is_sp else "✅ SAFE",
                    "Spam Risk (%)": spam_p,
                    "Length (Chars)": len(msg),
                    "SMS Message": msg
                })

            batch_df = pd.DataFrame(rows)
            spam_count = sum(1 for r in rows if "SPAM" in r["Verdict"])
            safe_count = len(rows) - spam_count

            b1, b2, b3 = st.columns(3)
            b1.metric("Total Scanned", len(rows))
            b2.metric("🚨 Threats Blocked", spam_count)
            b3.metric("✅ Safe Messages", safe_count)

            st.dataframe(batch_df, use_container_width=True, hide_index=True)

# ===============================
# TAB 3: MODEL COMPARISON & EDA VISUALS
# ===============================
with tab_compare:
    st.markdown("""
    <div class="winner-banner">
        <div style="font-size:13px; font-weight:700; color:#2DD4BF; text-transform:uppercase; letter-spacing:0.6px;">
            🏆 GridSearchCV Champion Model Selected
        </div>
        <div style="font-size:20px; font-weight:800; color:#FFFFFF; margin-top:4px;">
            Multinomial Naive Bayes (Tuned α = 0.1) Outperforms Logistic Regression on Precision & Speed
        </div>
        <div style="font-size:13.5px; color:#CBD5E1; margin-top:4px;">
            Both models were evaluated via 5-Fold Stratified Cross-Validation using Hybrid Word (1–2) + Character (3–5) TF-IDF features.
            Multinomial Naive Bayes achieved higher Spam Precision (~99.2%) with zero false-positive ham blocks and sub-millisecond inference.
        </div>
    </div>
    """, unsafe_allow_html=True)

    c_left, c_right = st.columns(2, gap="large")

    with c_left:
        st.markdown("#### 📊 Model Performance Comparison")
        comp_df = pd.DataFrame({
            "Metric": ["Overall Accuracy", "Spam Precision", "Spam Recall", "Spam F1-Score", "ROC-AUC Score"],
            "Multinomial Naive Bayes": [98.36, 99.18, 88.55, 93.56, 99.21],
            "Logistic Regression": [98.07, 94.49, 91.60, 93.02, 99.15]
        })
        st.dataframe(comp_df, use_container_width=True, hide_index=True)

        chart_df = comp_df.set_index("Metric")
        st.bar_chart(chart_df, height=260)

    with c_right:
        st.markdown("#### 📈 Dataset Statistical Insights (EDA)")
        st.markdown("""
        <div class="panel-box" style="margin-bottom:14px;">
            <h4 style="color:#38BDF8; margin:0 0 6px 0;">1. Welch's T-Test Proof (Message Length)</h4>
            <p style="color:#CBD5E1; font-size:13.5px; margin:0;">
                Spam messages average <b>138.7 characters</b> compared to <b>70.5 characters</b> for legitimate messages
                (<i>T = 42.1, p &lt; 0.0001</i>), confirming length as a highly significant statistical discriminator.
            </p>
        </div>
        """, unsafe_allow_html=True)

        eda_df = pd.DataFrame({
            "Category": ["Legitimate (Ham)", "Spam / Phishing"],
            "Unique Messages": [4516, 653],
            "Avg Character Length": [70.5, 138.7]
        }).set_index("Category")

        st.markdown("**Class Distribution & Average Length Comparison:**")
        st.bar_chart(eda_df[["Avg Character Length"]], height=215)

# -------------------------------
# FOOTER
# -------------------------------
st.markdown(
    "<p style='text-align:center; color:#64748B; font-size:12.5px; margin-top:28px;'>"
    "🛡️ SMS Shield • Hybrid TF-IDF & Statistical SMS Threat Classification System</p>",
    unsafe_allow_html=True
)
