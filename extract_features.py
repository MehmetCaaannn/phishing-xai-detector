"""
URL öznitelik çıkarımı (düzeltilmiş sürüm).

Girdi : dataset_raw.csv  (sütunlar: url, label)
Çıktı : features.csv     (her satır bir URL; öznitelikler + label)

Kullanım:
    python extract_features.py --input dataset_raw.csv --output features.csv
    python extract_features.py --input dataset_raw.csv --output features.csv --no-network

--no-network: DNS / SSL / RDAP sorgularını atlar (yalnızca leksikal öznitelikler).
Çıktı dosyası kaldığı yerden devam eder (zaten işlenmiş URL'ler tekrar sorgulanmaz).
"""
import argparse
import csv
import datetime as dt
import ipaddress
import math
import os
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from difflib import SequenceMatcher
from urllib.parse import urlparse

import pandas as pd
import requests
import tldextract

# Bundled suffix list kullanılır; ilk çalıştırmada ağa çıkmaz.
TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Marka listesi çalışma başlamadan önce sabitlenmiştir (veriye bakılarak değiştirilmedi).
TARGET_BRANDS = [
    'google', 'microsoft', 'apple', 'facebook', 'instagram', 'paypal', 'amazon',
    'netflix', 'binance', 'coinbase', 'metamask', 'ledger', 'trezor', 'roblox',
    'whatsapp', 'shopee', 'vinted', 'steam', 'discord', 'icloud', 'outlook',
    'garanti', 'ziraat', 'isbank', 'akbank', 'turkiye', 'edevlet',
]

FREE_SSL_ISSUERS = ("Let's Encrypt", 'Cloudflare', 'cPanel', 'ZeroSSL', 'Google Trust')

FEATURE_COLUMNS = [
    'url_length', 'hostname_length', 'url_entropy',
    'count_dots', 'count_hyphens', 'count_at', 'count_question', 'count_equal', 'count_slash',
    'has_ip', 'subdomain_count', 'is_https', 'brand_imitation', 'has_punycode',
    'dns_has_ip', 'ssl_valid', 'ssl_issuer_free', 'ssl_age_days',
    'domain_age_days', 'whois_has_data',
]


def shannon_entropy(text):
    if not text:
        return 0.0
    n = len(text)
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def parse_host(url):
    """Şemasız girdileri de ele alır; host adını küçük harfle döndürür."""
    full = url if url.startswith(('http://', 'https://')) else 'http://' + url
    parsed = urlparse(full)
    return parsed, (parsed.hostname or '').lower()


def brand_imitation(ext):
    """
    Marka adı, resmi olmayan bir kayıtlı alan adının içinde geçiyorsa 1.
    Tire ve noktalar atılarak karşılaştırılır. Tam eşleşme (resmi alan adı) 0 kabul edilir.
    Bilinen sınırlılık: 'pineapple' gibi kelimeler 'apple' ile eşleşebilir.
    """
    core = ext.domain.lower().replace('-', '')
    if not core:
        return 0
    for brand in TARGET_BRANDS:
        if core == brand:
            continue
        if brand in core:
            return 1
        if SequenceMatcher(None, core, brand).ratio() >= 0.8:
            return 1
    return 0


def lexical_features(url):
    parsed, host = parse_host(url)
    ext = TLD(url if '://' in url else 'http://' + url)
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0
    return {
        'url_length': len(url),
        'hostname_length': len(host),
        'url_entropy': shannon_entropy(url),
        'count_dots': url.count('.'),
        'count_hyphens': url.count('-'),
        'count_at': url.count('@'),
        'count_question': url.count('?'),
        'count_equal': url.count('='),
        'count_slash': url.count('/'),
        'has_ip': has_ip,
        'subdomain_count': len(ext.subdomain.split('.')) if ext.subdomain else 0,
        'is_https': 1 if parsed.scheme == 'https' else 0,
        'brand_imitation': brand_imitation(ext),
        'has_punycode': 1 if 'xn--' in host else 0,
    }, host, ext


def dns_feature(host):
    try:
        socket.setdefaulttimeout(3)
        socket.getaddrinfo(host, 443)
        return 1
    except OSError:
        return 0


def ssl_features(host):
    """Geçerli TLS el sıkışması, ücretsiz sertifika sağlayıcısı ve sertifika yaşı."""
    out = {'ssl_valid': 0, 'ssl_issuer_free': 0, 'ssl_age_days': float('nan')}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        out['ssl_valid'] = 1
        issuer = str(cert.get('issuer', ''))
        if any(name in issuer for name in FREE_SSL_ISSUERS):
            out['ssl_issuer_free'] = 1
        not_before = dt.datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
        out['ssl_age_days'] = (dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - not_before).days
    except Exception:
        pass
    return out


def rdap_features(registered_domain):
    """RDAP üzerinden kayıt tarihi. ccTLD'lerde veri yoksa NaN kalır (eksik ≠ 0)."""
    out = {'domain_age_days': float('nan'), 'whois_has_data': 0}
    if not registered_domain:
        return out
    try:
        resp = requests.get(f'https://rdap.org/domain/{registered_domain}', timeout=5,
                            headers={'User-Agent': 'Mozilla/5.0'})
        if resp.status_code != 200:
            return out
        for event in resp.json().get('events', []):
            if event.get('eventAction') in ('registration', 'created'):
                created = dt.datetime.fromisoformat(event['eventDate'].replace('Z', '+00:00'))
                age = (dt.datetime.now(dt.timezone.utc) - created).days
                out['domain_age_days'] = max(0, age)
                out['whois_has_data'] = 1
                break
    except Exception:
        pass
    time.sleep(0.2)  # RDAP sunucularını zorlamamak için
    return out


def extract_one(url, network):
    feats, host, ext = lexical_features(url)
    if network:
        feats['dns_has_ip'] = dns_feature(host)
        if feats['dns_has_ip']:
            feats.update(ssl_features(host))
        else:
            feats.update({'ssl_valid': 0, 'ssl_issuer_free': 0, 'ssl_age_days': float('nan')})
        feats.update(rdap_features(ext.registered_domain))
    else:
        feats.update({'dns_has_ip': float('nan'), 'ssl_valid': float('nan'),
                      'ssl_issuer_free': float('nan'), 'ssl_age_days': float('nan'),
                      'domain_age_days': float('nan'), 'whois_has_data': float('nan')})
    return feats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', default='dataset_raw.csv')
    ap.add_argument('--output', default='features.csv')
    ap.add_argument('--no-network', action='store_true')
    ap.add_argument('--workers', type=int, default=8)
    args = ap.parse_args()

    df = pd.read_csv(args.input).drop_duplicates('url').reset_index(drop=True)
    done = set()
    if os.path.exists(args.output):
        done = set(pd.read_csv(args.output, usecols=['url'])['url'])
    todo = df[~df['url'].isin(done)]
    print(f'Toplam {len(df)} URL, zaten işlenmiş {len(done)}, kalan {len(todo)}')

    write_header = not os.path.exists(args.output)
    with open(args.output, 'a', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['url'] + FEATURE_COLUMNS + ['label'])
        if write_header:
            writer.writeheader()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = pool.map(lambda r: (r.url, r.label, extract_one(r.url, not args.no_network)),
                               todo.itertuples(index=False))
            for i, (url, label, feats) in enumerate(futures, 1):
                row = {'url': url, 'label': label}
                row.update({k: feats.get(k, float('nan')) for k in FEATURE_COLUMNS})
                writer.writerow(row)
                if i % 100 == 0:
                    f.flush()
                    print(f'{i} / {len(todo)} tamamlandı')
    print('Bitti:', args.output)


if __name__ == '__main__':
    main()
