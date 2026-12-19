"""
Model eğitimi ve değerlendirme (tez metodolojisiyle uyumlu).

- Stratified 5 katlı çapraz doğrulama, katman bazında ortalama ± standart sapma
- Leksikal-only vs hibrit öznitelik karşılaştırması (ablation)
- Hibrit XGBoost ile leksikal XGBoost arasında McNemar testi
- Son model tüm veriyle eğitilir, global SHAP önemleri üretilir

Kullanım:
    python train_eval.py --input features.csv
"""
import argparse
import json

import numpy as np
import pandas as pd
import shap
from scipy.stats import chi2
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from xgboost import XGBClassifier

LEXICAL = [
    'url_length', 'hostname_length', 'url_entropy', 'count_dots', 'count_hyphens',
    'count_at', 'count_question', 'count_equal', 'count_slash', 'has_ip',
    'subdomain_count', 'is_https', 'brand_imitation', 'has_punycode',
]
NETWORK = ['dns_has_ip', 'ssl_valid', 'ssl_issuer_free', 'ssl_age_days', 'domain_age_days', 'whois_has_data']
HYBRID = LEXICAL + NETWORK


def make_models():
    return {
        'XGBoost': XGBClassifier(eval_metric='logloss', random_state=42),
        'Random Forest': RandomForestClassifier(n_estimators=200, random_state=42),
    }


def prepare(X, model_name):
    # Random Forest NaN desteklemediği için eksik değer -1 ile doldurulur (sınırlılık olarak belirtilir).
    if model_name == 'Random Forest':
        return X.fillna(-1)
    return X


def cv_metrics(model_name, model, X, y, skf):
    rows = []
    for train_idx, test_idx in skf.split(X, y):
        m = model
        m.fit(prepare(X.iloc[train_idx], model_name), y.iloc[train_idx])
        Xt = prepare(X.iloc[test_idx], model_name)
        pred = m.predict(Xt)
        prob = m.predict_proba(Xt)[:, 1]
        yt = y.iloc[test_idx]
        rows.append({
            'Accuracy': accuracy_score(yt, pred),
            'Precision': precision_score(yt, pred, zero_division=0),
            'Recall': recall_score(yt, pred, zero_division=0),
            'F1': f1_score(yt, pred, zero_division=0),
            'ROC_AUC': roc_auc_score(yt, prob),
        })
    return pd.DataFrame(rows)


def mcnemar(correct_a, correct_b):
    """Eşleştirilmiş iki sınıflandırıcı için McNemar (süreklilik düzeltmeli) testi."""
    b = int(np.sum(correct_a & ~correct_b))
    c = int(np.sum(~correct_a & correct_b))
    if b + c == 0:
        return b, c, 1.0
    stat = (abs(b - c) - 1) ** 2 / (b + c)
    return b, c, float(chi2.sf(stat, 1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', default='features.csv')
    ap.add_argument('--out_dir', default='results')
    args = ap.parse_args()

    import os
    os.makedirs(args.out_dir, exist_ok=True)

    df = pd.read_csv(args.input).drop_duplicates('url').reset_index(drop=True)
    y = df['label'].astype(int)
    print(f'Örneklem: {len(df)} URL (phishing={y.sum()}, meşru={(1 - y).sum()})')

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    summary = {}

    # 1) Leksikal-only ve hibrit özniteliklerle modeller
    for feature_set_name, cols in [('lexical', LEXICAL), ('hybrid', HYBRID)]:
        X = df[cols]
        has_network = feature_set_name == 'hybrid'
        for model_name, model in make_models().items():
            if not has_network and model_name != 'XGBoost':
                continue  # ablation için yalnızca XGBoost yeterli
            res = cv_metrics(model_name, model, X, y, skf)
            key = f'{model_name} ({feature_set_name})'
            summary[key] = {
                metric: {'mean': round(res[metric].mean(), 4), 'std': round(res[metric].std(), 4)}
                for metric in res.columns
            }
            print(key, {m: f"{v['mean']:.4f} ± {v['std']:.4f}" for m, v in summary[key].items()})

    # 2) McNemar: hibrit XGBoost vs leksikal XGBoost (aynı OOF tahminleri üzerinden)
    xgb = XGBClassifier(eval_metric='logloss', random_state=42)
    pred_lex = cross_val_predict(xgb, df[LEXICAL], y, cv=skf)
    pred_hyb = cross_val_predict(xgb, df[HYBRID], y, cv=skf)
    corr_lex = pred_lex == y.values
    corr_hyb = pred_hyb == y.values
    b, c, p = mcnemar(corr_hyb, corr_lex)
    summary['mcnemar_hybrid_vs_lexical'] = {'hybrid_only_correct': b, 'lexical_only_correct': c, 'p_value': p}
    print(f'McNemar: hibrit-only doğru={b}, leksikal-only doğru={c}, p={p:.4g}')

    # OOF karışıklık matrisi (hibrit XGBoost)
    cm = confusion_matrix(y, pred_hyb)
    summary['confusion_matrix_hybrid_xgb_oof'] = {'labels': ['meşru(0)', 'phishing(1)'], 'matrix': cm.tolist()}
    print('Karışıklık matrisi (OOF, hibrit XGB):\n', cm)

    # 3) Son model: tüm veriyle eğitim + global SHAP
    final = XGBClassifier(eval_metric='logloss', random_state=42)
    final.fit(df[HYBRID], y)
    explainer = shap.TreeExplainer(final)
    sample = df[HYBRID].sample(min(500, len(df)), random_state=42)
    shap_vals = explainer.shap_values(sample)
    importance = pd.Series(np.abs(shap_vals).mean(axis=0), index=HYBRID).sort_values(ascending=False)
    importance.rename('mean_abs_shap').to_csv(os.path.join(args.out_dir, 'shap_global.csv'))
    print('Global SHAP (ilk 8):\n', importance.head(8).round(4))

    with open(os.path.join(args.out_dir, 'metrics.json'), 'w', encoding='utf-8') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    final.save_model(os.path.join(args.out_dir, 'xgb_hybrid.json'))
    print('Sonuçlar yazıldı:', args.out_dir)


if __name__ == '__main__':
    main()
