"""
Phishing & Zararlı URL Tespit Sistemi - Streamlit arayüzü.

Model   : results/xgb_hybrid.json  (train_eval.py tarafından, tüm veriyle eğitilmiştir)
Girdi   : URL -> yalnızca şema://alan_adı kısmı kullanılır (eğitim verisi bu biçimdeydi)
Özellik : extract_features.py içindeki extract_one() ile eğitimdekiyle aynı çıkarım
SHAP    : model için TreeExplainer; bu URL'ye özgü katkılar ve results/shap_global.csv
Metrik  : results/metrics.json (5 katlı stratified CV, kayıtlı çıktıdan okunur; elle girilmez)
"""
import json
import os
import sys
import urllib.parse

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
import shap
import streamlit as st
from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BASE_DIR, "results")
sys.path.insert(0, BASE_DIR)
from extract_features import extract_one  # noqa: E402

# train_eval.py ile aynı sıra: model bu sırayla eğitildi
LEXICAL = [
    "url_length", "hostname_length", "url_entropy", "count_dots", "count_hyphens",
    "count_at", "count_question", "count_equal", "count_slash", "has_ip",
    "subdomain_count", "is_https", "brand_imitation", "has_punycode",
]
NETWORK = ["dns_has_ip", "ssl_valid", "ssl_issuer_free", "ssl_age_days", "domain_age_days", "whois_has_data"]
HYBRID = LEXICAL + NETWORK
BINARY = {"has_ip", "is_https", "brand_imitation", "has_punycode",
          "dns_has_ip", "ssl_valid", "ssl_issuer_free", "whois_has_data"}

FEATURE_TR = {
    "url_length": "URL uzunluğu",
    "hostname_length": "Alan adı uzunluğu",
    "url_entropy": "Karakter dağılımı (entropi)",
    "count_dots": "Nokta sayısı",
    "count_hyphens": "Tire sayısı",
    "count_at": "@ işareti sayısı",
    "count_question": "Soru işareti sayısı",
    "count_equal": "Eşittir işareti sayısı",
    "count_slash": "Eğik çizgi sayısı",
    "has_ip": "IP adresiyle erişim",
    "subdomain_count": "Alt alan adı sayısı",
    "is_https": "HTTPS kullanımı",
    "brand_imitation": "Marka taklidi şüphesi",
    "has_punycode": "Punycode (xn--) kullanımı",
    "dns_has_ip": "DNS çözümlemesi (IP var)",
    "ssl_valid": "Geçerli TLS sertifikası",
    "ssl_issuer_free": "Ücretsiz sertifika sağlayıcısı",
    "ssl_age_days": "Sertifika yaşı (gün)",
    "domain_age_days": "Alan adı yaşı (gün)",
    "whois_has_data": "RDAP kayıt verisi var",
}

# ---------------------------------------------------------
# Page Configuration
# ---------------------------------------------------------
st.set_page_config(
    page_title="Phishing & Zararlı URL Tespit Sistemi",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

if "result" not in st.session_state:
    st.session_state["result"] = None

# ---------------------------------------------------------
# Dark theme CSS
# ---------------------------------------------------------
st.markdown("""
    <style>
    .stApp { background-color: #0d1117 !important; color: #f0f6fc !important; }
    .main { background-color: #0d1117 !important; font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .header-box { padding: 20px 24px; background-color: #161b22; border: 1px solid #30363d; border-radius: 8px; margin-bottom: 20px; }
    .header-title { color: #f0f6fc; font-size: 24px; font-weight: 700; letter-spacing: -0.5px; margin-bottom: 4px; }
    .header-subtitle { color: #8b949e; font-size: 13px; font-weight: 400; margin: 0; }
    .badge-critical { background-color: rgba(248, 81, 73, 0.15); color: #f85149; border: 1px solid rgba(248, 81, 73, 0.4); padding: 5px 12px; border-radius: 16px; font-size: 12px; font-weight: 600; display: inline-block; }
    .badge-warning { background-color: rgba(210, 153, 34, 0.15); color: #d29922; border: 1px solid rgba(210, 153, 34, 0.4); padding: 5px 12px; border-radius: 16px; font-size: 12px; font-weight: 600; display: inline-block; }
    .badge-secure { background-color: rgba(46, 160, 67, 0.15); color: #3fb950; border: 1px solid rgba(46, 160, 67, 0.4); padding: 5px 12px; border-radius: 16px; font-size: 12px; font-weight: 600; display: inline-block; }
    div[data-testid="stMetricValue"] { font-size: 17px !important; font-weight: 600 !important; color: #58a6ff !important; }
    div[data-testid="stMetricLabel"] { font-size: 11px !important; color: #8b949e !important; font-weight: 500 !important; text-transform: uppercase; letter-spacing: 0.5px; }
    .stTabs [data-baseweb="tab-highlight"] { background-color: #58a6ff !important; }
    .stTabs [data-baseweb="tab-list"] { gap: 8px; border-bottom: 1px solid #30363d !important; background-color: transparent !important; }
    .stTabs [data-baseweb="tab"] { height: 40px; padding-left: 16px; padding-right: 16px; background-color: transparent !important; color: #8b949e !important; font-weight: 500; font-size: 13px; }
    .stTabs [aria-selected="true"] { background-color: transparent !important; color: #58a6ff !important; font-weight: 600 !important; }
    .stButton > button { background-color: #238636; color: #ffffff !important; font-weight: 600; border: 1px solid rgba(240, 246, 252, 0.1); border-radius: 6px; height: 40px; transition: all 0.2s ease; }
    .stButton > button:hover { background-color: #2ea043; border-color: #30363d; }
    .stTextInput > div > div > input { background-color: #161b22 !important; color: #f0f6fc !important; border: 1px solid #30363d !important; border-radius: 6px !important; }
    .section-header { color: #f0f6fc; font-size: 13px; font-weight: 600; margin-bottom: 10px; letter-spacing: 0.3px; text-transform: uppercase; }
    .info-card { background-color: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
    </style>
""", unsafe_allow_html=True)

st.markdown("""
    <div class="header-box">
        <div class="header-title">Phishing & Zararlı URL Tespit Sistemi</div>
        <div class="header-subtitle">Açıklanabilir Yapay Zeka (XAI) Destekli Zararlı URL Analiz Paneli</div>
    </div>
""", unsafe_allow_html=True)


# ---------------------------------------------------------
# Model & kayıtlı çıktılar
# ---------------------------------------------------------
@st.cache_resource
def load_model():
    model = XGBClassifier()
    model.load_model(os.path.join(RESULTS_DIR, "xgb_hybrid.json"))
    return model


@st.cache_resource
def load_explainer(_model):
    return shap.TreeExplainer(_model)


@st.cache_data
def load_metrics():
    with open(os.path.join(RESULTS_DIR, "metrics.json"), encoding="utf-8") as f:
        return json.load(f)


@st.cache_data
def load_global_shap():
    s = pd.read_csv(os.path.join(RESULTS_DIR, "shap_global.csv"), index_col=0).iloc[:, 0]
    return s.sort_values(ascending=False)


# ---------------------------------------------------------
# Girdi normalizasyonu ve analiz
# ---------------------------------------------------------
def to_host_url(raw):
    """Yol ve sorgu dizgisini atar: eğitim verisi yalnızca şema://alan_adı içeriyordu."""
    raw = raw.strip()
    full = raw if raw.startswith(("http://", "https://")) else "http://" + raw
    parsed = urllib.parse.urlparse(full)
    if not parsed.hostname:
        return None
    return f"{parsed.scheme}://{parsed.hostname}"


def fmt_value(name, v):
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "Veri alınamadı"
    if name in BINARY:
        return "Evet" if int(v) == 1 else "Hayır"
    if float(v).is_integer():
        return str(int(v))
    return f"{v:.2f}"


def analyze(raw_url, use_network):
    host_url = to_host_url(raw_url)
    if host_url is None:
        return None
    feats = extract_one(host_url, network=use_network)
    row = pd.DataFrame([[float(feats.get(c, np.nan)) for c in HYBRID]], columns=HYBRID)

    model = load_model()
    proba = float(model.predict_proba(row)[0, 1])
    shap_vals = load_explainer(model).shap_values(row)[0]
    return {
        "input": raw_url.strip(),
        "host_url": host_url,
        "risk": round(proba * 100, 1),
        "features": {c: row.iloc[0][c] for c in HYBRID},
        "shap": dict(zip(HYBRID, [float(x) for x in shap_vals])),
        "network_used": use_network,
    }


# ---------------------------------------------------------
# Sekmeler
# ---------------------------------------------------------
tab1, tab2, tab3 = st.tabs(["Canlı URL Analizi", "XAI & SHAP Katkı Analizi", "Model Başarım & Benchmark"])

# =========================================================
# TAB 1: CANLI URL ANALİZİ
# =========================================================
with tab1:
    st.markdown('<div class="section-header">URL Sorgulama ve Anlık Tehdit Değerlendirmesi</div>', unsafe_allow_html=True)

    col_in1, col_in2 = st.columns([4, 1])
    with col_in1:
        input_url = st.text_input(
            "Analiz Edilecek URL Adresi",
            key="url_input_field",
            placeholder="https://example.com veya şüpheli bağlantı giriniz...",
            label_visibility="collapsed",
        )
    with col_in2:
        analyze_btn = st.button("URL Analiz Et", width="stretch")

    use_network = st.checkbox(
        "Ağ sorgularını yap (DNS, SSL sertifikası, RDAP)",
        value=True,
        help="Açıkken model eğitimdeki hibrit özelliklerle çalışır. Kapalıyken ağ özellikleri eksik kalır; bu mod ayrıca doğrulanmamıştır.",
    )
    st.caption("Yalnızca şema ve alan adı analiz edilir (ör. https://ornek.com/giris → https://ornek.com). Yol ve sorgu kısmı model girdisine alınmaz.")

    if analyze_btn and input_url.strip():
        with st.spinner("DNS, SSL ve RDAP verileri alınıyor ve model çalıştırılıyor..."):
            result = analyze(input_url, use_network)
        if result is None:
            st.warning("URL çözümlenemedi. Lütfen geçerli bir alan adı giriniz.")
        else:
            st.session_state["result"] = result

    res = st.session_state["result"]
    if res is not None:
        risk = res["risk"]
        feats = res["features"]
        st.write("")

        col_score, col_status = st.columns([1, 3])
        with col_score:
            st.markdown(f"""
                <div class="info-card" style="text-align: center;">
                    <p style="color: #8b949e; font-size: 11px; font-weight: 600; text-transform: uppercase; margin: 0 0 4px 0;">Phishing Olasılığı</p>
                    <h1 style="color: #f0f6fc; margin: 0; font-size: 36px; font-weight: 700;">%{risk}</h1>
                </div>
            """, unsafe_allow_html=True)

        with col_status:
            if risk < 40:
                badge_html = '<div class="badge-secure">SECURE &nbsp;|&nbsp; Düşük Risk</div>'
                bar_color = "#3fb950"
            elif risk < 70:
                badge_html = '<div class="badge-warning">WARNING &nbsp;|&nbsp; Orta Risk (Dikkatli Olunmalı)</div>'
                bar_color = "#d29922"
            else:
                badge_html = '<div class="badge-critical">CRITICAL &nbsp;|&nbsp; Yüksek Risk (Olası Phishing)</div>'
                bar_color = "#f85149"
            st.markdown(f"""
                <div class="info-card" style="height: 100%;">
                    <p style="color: #8b949e; font-size: 11px; font-weight: 600; text-transform: uppercase; margin: 0 0 8px 0;">Tehdit Değerlendirmesi</p>
                    {badge_html}
                    <div style="width: 100%; background-color: #30363d; height: 6px; border-radius: 3px; margin-top: 14px; overflow: hidden;">
                        <div style="width: {risk}%; background-color: {bar_color}; height: 100%;"></div>
                    </div>
                    <p style="color: #8b949e; font-size: 12px; margin: 10px 0 0 0;">İncelenen: <code>{res['host_url']}</code> · Eşik: %40 / %70. Skor, modelin olasılık çıktısıdır; kesin karar değildir.</p>
                </div>
            """, unsafe_allow_html=True)

        st.write("")
        st.markdown('<div class="section-header">Karar Gerekçeleri (SHAP ile bu URL için)</div>', unsafe_allow_html=True)
        contrib = sorted(res["shap"].items(), key=lambda kv: kv[1], reverse=True)
        risk_up = [kv for kv in contrib if kv[1] > 0.01][:4]
        risk_down = [kv for kv in reversed(contrib) if kv[1] < -0.01][:3]
        reasons_html = '<div class="info-card">'
        if not risk_up and not risk_down:
            reasons_html += '<div style="font-size: 13px; color: #8b949e;">Hiçbir öznitelik kararda belirgin bir katkı yapmadı.</div>'
        for name, val in risk_up:
            reasons_html += (f'<div style="margin-bottom: 8px; font-size: 13px; color: #f0f6fc;">'
                             f'<span style="color: #f85149; font-weight: 600;">Riski artırdı:</span> '
                             f'{FEATURE_TR[name]} ({fmt_value(name, feats[name])}) · SHAP {val:+.2f}</div>')
        for name, val in risk_down:
            reasons_html += (f'<div style="margin-bottom: 8px; font-size: 13px; color: #f0f6fc;">'
                             f'<span style="color: #58a6ff; font-weight: 600;">Riski azalttı:</span> '
                             f'{FEATURE_TR[name]} ({fmt_value(name, feats[name])}) · SHAP {val:+.2f}</div>')
        reasons_html += "</div>"
        st.markdown(reasons_html, unsafe_allow_html=True)

        st.write("")
        st.markdown('<div class="section-header">Alan Adı & SSL Öznitelikleri</div>', unsafe_allow_html=True)
        m_col1, m_col2, m_col3, m_col4 = st.columns(4)
        with m_col1:
            st.metric(label="DNS IP Çözümlemesi", value=fmt_value("dns_has_ip", feats["dns_has_ip"]) if res["network_used"] else "Kapalı")
            st.metric(label="Geçerli TLS", value=fmt_value("ssl_valid", feats["ssl_valid"]) if res["network_used"] else "Kapalı")
        with m_col2:
            st.metric(label="Ücretsiz Sertifika", value=fmt_value("ssl_issuer_free", feats["ssl_issuer_free"]) if res["network_used"] else "Kapalı")
            st.metric(label="Sertifika Yaşı", value=(f"{int(feats['ssl_age_days'])} gün" if not np.isnan(feats["ssl_age_days"]) else fmt_value("ssl_age_days", np.nan)) if res["network_used"] else "Kapalı")
        with m_col3:
            st.metric(label="RDAP Kaydı", value=fmt_value("whois_has_data", feats["whois_has_data"]) if res["network_used"] else "Kapalı")
        with m_col4:
            st.metric(label="Alan Adı Yaşı", value=(f"{int(feats['domain_age_days'])} gün" if not np.isnan(feats["domain_age_days"]) else fmt_value("domain_age_days", np.nan)) if res["network_used"] else "Kapalı")


# =========================================================
# TAB 2: BU URL'YE ÖZGÜ SHAP
# =========================================================
with tab2:
    st.markdown('<div class="section-header">Açıklanabilir Yapay Zeka (XAI) & SHAP Karar Mekanizması</div>', unsafe_allow_html=True)
    res = st.session_state["result"]

    if res is None:
        st.info("SHAP analizini görüntülemek için lütfen **Canlı URL Analizi** sekmesinden bir sorgulama yapın.")
    else:
        st.markdown(f"""
            <div class="info-card" style="padding: 12px 16px; margin-bottom: 20px; font-size: 13px;">
                <b>İncelenen:</b> <code>{res['host_url']}</code> &nbsp;|&nbsp;
                <b>Phishing olasılığı:</b> <span style="color:#58a6ff; font-weight:600;">%{res['risk']}</span>
                &nbsp;|&nbsp; SHAP değerleri log-odds ölçeğindedir (+ riski artırır, − azaltır).
            </div>
        """, unsafe_allow_html=True)

        col_shap1, col_shap2 = st.columns([3, 2])
        shap_items = [(FEATURE_TR[k], v) for k, v in res["shap"].items()]
        shap_df = pd.DataFrame(shap_items, columns=["Öznitelik", "SHAP"]).sort_values("SHAP")

        with col_shap1:
            st.markdown('<div class="section-header">Bu URL İçin SHAP Katkıları</div>', unsafe_allow_html=True)
            colors = ["#f85149" if x > 0 else "#388bfd" for x in shap_df["SHAP"]]
            fig, ax = plt.subplots(figsize=(7, 6))
            fig.patch.set_facecolor("#161b22")
            ax.set_facecolor("#161b22")
            ax.barh(shap_df["Öznitelik"], shap_df["SHAP"], color=colors, height=0.6)
            ax.axvline(0, color="#8b949e", linestyle="--", linewidth=0.8)
            ax.tick_params(colors="#f0f6fc", labelsize=8)
            ax.set_xlabel("SHAP (+ phishing yönü | − meşru yönü)", fontsize=9, color="#8b949e")
            for spine in ax.spines.values():
                spine.set_color("#30363d")
            plt.tight_layout()
            st.pyplot(fig)
            plt.close(fig)

        with col_shap2:
            st.markdown('<div class="section-header">Öznitelik Değerleri</div>', unsafe_allow_html=True)
            table = []
            for k in sorted(res["shap"], key=lambda k: res["shap"][k], reverse=True):
                v = res["shap"][k]
                table.append({
                    "Öznitelik": FEATURE_TR[k],
                    "Değer": fmt_value(k, res["features"][k]),
                    "Yön": "Riski artırır" if v > 0 else ("Riski azaltır" if v < 0 else "Nötr"),
                    "SHAP": f"{v:+.3f}",
                })
            st.dataframe(pd.DataFrame(table), width="stretch", height=600)


# =========================================================
# TAB 3: MODEL BENCHMARK (kayıtlı çıktılardan)
# =========================================================
with tab3:
    st.markdown('<div class="section-header">Model Karşılaştırma & Başarım Metrikleri (5 Katlı Stratified CV)</div>', unsafe_allow_html=True)
    metrics = load_metrics()
    cv_models = ["XGBoost (lexical)", "XGBoost (hybrid)", "Random Forest (hybrid)"]

    def ms(model, key):
        m = metrics[model][key]
        return f"{m['mean']:.3f} ± {m['std']:.3f}"

    st.markdown('<div class="section-header">Benchmark Tablosu (ortalama ± standart sapma)</div>', unsafe_allow_html=True)
    bench_df = pd.DataFrame({
        "Model": cv_models,
        "Accuracy": [ms(m, "Accuracy") for m in cv_models],
        "Precision": [ms(m, "Precision") for m in cv_models],
        "Recall": [ms(m, "Recall") for m in cv_models],
        "F1": [ms(m, "F1") for m in cv_models],
        "ROC-AUC": [ms(m, "ROC_AUC") for m in cv_models],
    })
    st.dataframe(bench_df, width="stretch", hide_index=True)

    mc = metrics["mcnemar_hybrid_vs_lexical"]
    st.caption(
        f"Hibrit ve leksikal XGBoost arasındaki fark McNemar testiyle karşılaştırıldı: "
        f"p = {mc['p_value']:.2f} (anlamlı değil). Veri seti: alan adı düzeyinde, "
        f"iki açık kaynaklı (OpenPhish ve Tranco) ve küçük (585 örnek); sonuçlar bu kısıtlarla okunmalıdır."
    )

    col_bench1, col_bench2 = st.columns(2)
    with col_bench1:
        st.markdown('<div class="section-header">XGBoost (Hibrit) Karışıklık Matrisi (Out-of-Fold)</div>', unsafe_allow_html=True)
        cm = np.array(metrics["confusion_matrix_hybrid_xgb_oof"]["matrix"])
        fig_cm, ax_cm = plt.subplots(figsize=(6, 3.5))
        fig_cm.patch.set_facecolor("#161b22")
        ax_cm.set_facecolor("#161b22")
        sns.heatmap(cm, annot=False, cmap="Blues", ax=ax_cm, cbar=False,
                    xticklabels=["Meşru", "Phishing"], yticklabels=["Meşru", "Phishing"])
        thresh = cm.max() / 2.0
        for i in range(cm.shape[0]):
            for j in range(cm.shape[1]):
                val = cm[i, j]
                ax_cm.text(j + 0.5, i + 0.5, f"{val}", ha="center", va="center",
                           color="#f0f6fc" if val > thresh else "#161b22", fontsize=11, fontweight="bold")
        ax_cm.set_xlabel("Tahmin", color="#8b949e")
        ax_cm.set_ylabel("Gerçek", color="#8b949e")
        ax_cm.tick_params(colors="#f0f6fc", labelsize=9)
        for spine in ax_cm.spines.values():
            spine.set_color("#30363d")
        plt.tight_layout()
        st.pyplot(fig_cm)
        plt.close(fig_cm)

    with col_bench2:
        st.markdown('<div class="section-header">Global SHAP Önemi (Tüm Veri, İlk 10)</div>', unsafe_allow_html=True)
        gs = load_global_shap()
        gs = gs[gs > 0].head(10).sort_values()
        fig_g, ax_g = plt.subplots(figsize=(6, 3.5))
        fig_g.patch.set_facecolor("#161b22")
        ax_g.set_facecolor("#161b22")
        ax_g.barh([FEATURE_TR.get(k, k) for k in gs.index], gs.values, color="#58a6ff", height=0.6)
        ax_g.set_xlabel("Ortalama |SHAP|", color="#8b949e")
        ax_g.tick_params(colors="#f0f6fc", labelsize=8)
        for spine in ax_g.spines.values():
            spine.set_color("#30363d")
        plt.tight_layout()
        st.pyplot(fig_g)
        plt.close(fig_g)

# ---------------------------------------------------------
# Footer
# ---------------------------------------------------------
st.markdown("""
    <div style="margin-top: 40px; border-top: 1px solid #30363d; padding-top: 16px; text-align: center; color: #8b949e; font-size: 12px;">
        Ahmet Yesevi Üniversitesi - Bilgisayar Mühendisliği Yüksek Lisans Dönem Projesi
    </div>
""", unsafe_allow_html=True)
