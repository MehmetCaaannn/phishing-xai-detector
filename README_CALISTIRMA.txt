Kurulum (Windows PowerShell, venv içinde):
  pip install tldextract scikit-learn xgboost shap scipy pandas requests

1) Ağ öznitelikleriyle öznitelik çıkarımı (DNS, SSL, RDAP) - birkaç saat sürebilir, kesintide kaldığı yerden devam eder:
  python extract_features.py --input dataset_domain.csv --output features_hybrid.csv

2) Eğitim ve değerlendirme (5 katlı CV, leksikal vs hibrit, McNemar, SHAP):
  python train_eval.py --input features_hybrid.csv --out_dir results

Çıktılar results/ klasöründe: metrics.json, shap_global.csv, xgb_hybrid.json
