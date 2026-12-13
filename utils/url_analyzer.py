import ipaddress
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

# =====================================================================
# Module 8 (Part 2): Standalone URL Threat Analyzer
#   1. Levenshtein Distance Brand Typosquatting Detector (Malaysia + Global)
#   2. Lexical & Structural URL Phishing Heuristics
#   3. Strict SSRF Guard (Blocks Private / Loopback / AWS 169.254.169.254)
#   4. 2-Second Bounded Parallel Live DNS & TLS/SSL Certificate Probe
#      (Timeout -> UNKNOWN with +0 penalty; never follows HTTP redirects)
# =====================================================================

MAX_URL_LENGTH = 2048
LIVE_PROBE_TIMEOUT_SECONDS = 2.0

# Protected Official Brands (Malaysia Local + High-Value Global Targets)
PROTECTED_BRANDS = {
    'maybank2u': 'maybank2u.com.my',
    'cimbclicks': 'cimbclicks.com.my',
    'pbebank': 'pbebank.com',
    'rhbgroup': 'rhbgroup.com',
    'hongleong': 'hlb.com.my',
    'touchngo': 'touchngo.com.my',
    'shopee': 'shopee.com.my',
    'tarc': 'tarc.edu.my',
    'tarumt': 'tarc.edu.my',
    'posmalaysia': 'pos.com.my',
    'lhdn': 'hasil.gov.my',
    'paypal': 'paypal.com',
    'google': 'google.com',
    'microsoft': 'microsoft.com',
    'apple': 'apple.com',
    'github': 'github.com',
    'amazon': 'amazon.com',
    'netflix': 'netflix.com',
    'facebook': 'facebook.com',
    'instagram': 'instagram.com',
    'whatsapp': 'whatsapp.com',
}

OFFICIAL_ROOT_DOMAINS = set(PROTECTED_BRANDS.values())

HIGH_RISK_TLDS = {
    '.xyz', '.tk', '.top', '.ml', '.ga', '.cf', '.gq', '.pw',
    '.buzz', '.click', '.work', '.loan', '.zip', '.mov', '.ru', '.cn', '.cc'
}

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 'tiny.cc'
}

LURE_KEYWORDS = (
    'login', 'signin', 'verify', 'verification', 'secure', 'update',
    'account', 'password', 'confirm', 'suspend', 'wallet', 'banking',
    'unlock', 'billing', 'invoice', 'claim', 'reward', 'bonus', 'otp'
)

BLOCKED_HOSTNAMES = {'localhost', 'localhost.localdomain', 'ip6-localhost', 'metadata.google.internal'}

_IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')


def levenshtein_distance(s1, s2):
    """Compute exact Levenshtein edit distance between two strings (pure Python DP)."""
    if s1 == s2:
        return 0
    if not s1:
        return len(s2)
    if not s2:
        return len(s1)
    if len(s1) < len(s2):
        s1, s2 = s2, s1

    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1, 1):
        curr = [i]
        for j, c2 in enumerate(s2, 1):
            cost = 0 if c1 == c2 else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(text):
    """Normalize common visual lookalike substitutions (e.g. paypa1 -> paypal, g00gle -> google)."""
    s = text.lower()
    replacements = [
        ('rn', 'm'),
        ('vv', 'w'),
        ('0', 'o'),
        ('1', 'l'),
        ('3', 'e'),
        ('5', 's'),
        ('7', 't'),
        ('@', 'a'),
    ]
    for old, new in replacements:
        s = s.replace(old, new)
    return s


def _extract_root_and_sld(hostname):
    """Extract registrable root domain and second-level label (handles .com.my / .edu.my / .gov.my)."""
    host = (hostname or '').lower().strip('.')
    parts = [p for p in host.split('.') if p]
    if len(parts) < 2:
        return host, host
    if parts[-1] in ('my', 'uk', 'au', 'sg', 'jp') and len(parts) >= 3 and parts[-2] in ('com', 'edu', 'gov', 'org', 'net', 'co'):
        root = '.'.join(parts[-3:])
        sld = parts[-3]
    else:
        root = '.'.join(parts[-2:])
        sld = parts[-2]
    return root, sld


def detect_typosquatting(hostname):
    """
    Detect brand impersonation & typosquatting via exact domain check,
    homoglyph normalization + Levenshtein edit distance, and unauthorized brand embedding.
    """
    host = (hostname or '').lower().strip('.')
    if not host or _IPV4_RE.match(host):
        return {
            'status': 'NONE',
            'matched_brand': None,
            'official_domain': None,
            'edit_distance': None,
            'detail': 'Hostname is an IP address or empty; brand similarity skipped.',
            'penalty': 0.0,
        }

    root_domain, sld = _extract_root_and_sld(host)

    # 1. Exact official domain or legitimate subdomain
    if root_domain in OFFICIAL_ROOT_DOMAINS:
        return {
            'status': 'OFFICIAL',
            'matched_brand': sld,
            'official_domain': root_domain,
            'edit_distance': 0,
            'detail': f'Verified official brand domain ({root_domain}).',
            'penalty': 0.0,
        }

    norm_sld = _normalize_homoglyphs(sld)
    norm_host = _normalize_homoglyphs(host)
    best_match = None

    for brand_key, official_dom in PROTECTED_BRANDS.items():
        # A. Unauthorized brand name embedded inside a different domain (e.g. paypal-security.xyz, maybank2u-verify.com)
        if len(brand_key) >= 4 and (brand_key in norm_sld or brand_key in norm_host):
            return {
                'status': 'IMPERSONATION',
                'matched_brand': brand_key,
                'official_domain': official_dom,
                'edit_distance': 0,
                'detail': f'Brand "{brand_key}" embedded inside unauthorized domain "{root_domain}" (official: {official_dom}).',
                'penalty': 42.0,
            }

        # B. Levenshtein edit distance on SLD & hyphen-split tokens (catches paypa1, mayban2u, cimbcliks, g00gle)
        candidate_tokens = [sld, norm_sld] + [t for t in re.split(r'[-_.]', norm_host) if len(t) >= 4]
        for tok in candidate_tokens:
            max_dist = 1 if len(brand_key) <= 5 else 2
            dist = levenshtein_distance(tok, brand_key)
            if 0 <= dist <= max_dist and abs(len(tok) - len(brand_key)) <= 2:
                # Special guard: avoid false positives on very short unrelated words
                if len(brand_key) <= 4 and dist > 1:
                    continue
                if best_match is None or dist < best_match['edit_distance']:
                    best_match = {
                        'status': 'TYPOSQUATTING',
                        'matched_brand': brand_key,
                        'official_domain': official_dom,
                        'edit_distance': dist,
                        'detail': f'Lookalike typosquatting detected: "{host}" mimics "{official_dom}" (Levenshtein distance = {dist}).',
                        'penalty': 40.0 if dist <= 1 else 32.0,
                    }

    if best_match:
        return best_match

    return {
        'status': 'NONE',
        'matched_brand': None,
        'official_domain': None,
        'edit_distance': None,
        'detail': 'No protected Malaysia/global brand impersonation detected.',
        'penalty': 0.0,
    }


def is_blocked_ip(ip_str):
    """
    Strict SSRF IP Guard:
    Blocks loopback (127.0.0.0/8, ::1), private RFC-1918 (10/8, 172.16/12, 192.168/16),
    link-local / AWS EC2 IMDS (169.254.169.254), multicast, reserved, and unspecified IPs.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return True


def is_blocked_hostname(hostname):
    """Block local hostnames & raw private/metadata IPs prior to any network call."""
    h = (hostname or '').lower().strip('.')
    if not h:
        return True
    if h in BLOCKED_HOSTNAMES or h.endswith('.local') or h.endswith('.internal') or h.endswith('.localhost'):
        return True
    try:
        ipaddress.ip_address(h)
        return is_blocked_ip(h)
    except ValueError:
        return False


def _run_dns_and_ssl_task(hostname, port, deadline):
    """Worker executed inside a 2-second bounded thread pool (never follows HTTP redirects)."""
    result = {
        'dns_status': 'UNKNOWN',
        'resolved_ips': [],
        'ssrf_status': 'ALLOWED',
        'ssl_status': 'UNKNOWN',
        'ssl_subject': '—',
        'ssl_issuer': '—',
        'ssl_expiry': '—',
        'detail': '',
    }

    if is_blocked_hostname(hostname):
        result['dns_status'] = 'BLOCKED'
        result['ssrf_status'] = 'BLOCKED_SSRF'
        result['ssl_status'] = 'BLOCKED'
        result['detail'] = f'SSRF Protection: Blocked private, loopback, or cloud metadata target ({hostname}).'
        return result

    # Step 1: DNS Resolution
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        if not ips:
            result['dns_status'] = 'UNRESOLVED'
            result['detail'] = 'DNS lookup returned no IP records.'
            return result

        # Post-DNS SSRF check (prevents DNS rebinding into 127.0.0.1 / 169.254.169.254!)
        for ip in ips:
            if is_blocked_ip(ip):
                result['dns_status'] = 'BLOCKED'
                result['resolved_ips'] = ips[:4]
                result['ssrf_status'] = 'BLOCKED_SSRF'
                result['ssl_status'] = 'BLOCKED'
                result['detail'] = f'SSRF Protection: Hostname resolved to private/metadata IP ({ip}) — outbound connection blocked.'
                return result

        result['dns_status'] = 'RESOLVED'
        result['resolved_ips'] = ips[:4]
        result['ssrf_status'] = 'PUBLIC_IP_VERIFIED'
    except socket.gaierror:
        result['dns_status'] = 'UNRESOLVED'
        result['detail'] = 'Domain could not be resolved via DNS (non-existent or offline).'
        return result
    except Exception:
        result['dns_status'] = 'UNKNOWN'
        result['detail'] = 'DNS probe timed out or unavailable.'
        return result

    # Step 2: TLS/SSL Handshake Only (NO HTTP request, NO redirect following)
    remaining = max(0.35, deadline - time.perf_counter())
    if remaining <= 0.35:
        result['ssl_status'] = 'UNKNOWN'
        result['detail'] = 'DNS resolved; SSL check skipped due to 2-second time budget.'
        return result

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((result['resolved_ips'][0], port), timeout=remaining) as raw_sock:
            raw_sock.settimeout(remaining)
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                subj = dict(x[0] for x in cert.get('subject', ()))
                iss = dict(x[0] for x in cert.get('issuer', ()))
                result['ssl_status'] = 'VALID'
                result['ssl_subject'] = subj.get('commonName', hostname)
                result['ssl_issuer'] = iss.get('organizationName') or iss.get('commonName') or 'Trusted CA'
                raw_expiry = cert.get('notAfter', '—')
                try:
                    ts = ssl.cert_time_to_seconds(raw_expiry)
                    dt_myt = datetime.fromtimestamp(ts, tz=timezone(timedelta(hours=8)))
                    result['ssl_expiry'] = dt_myt.strftime('%b %d, %Y %H:%M:%S MYT')
                except Exception:
                    result['ssl_expiry'] = raw_expiry
                result['detail'] = f"Verified public IP ({result['resolved_ips'][0]}) with valid TLS certificate."
    except ssl.SSLCertVerificationError as cert_err:
        result['ssl_status'] = 'INVALID'
        result['detail'] = f'SSL certificate verification failed: {str(cert_err)[:120]}'
    except (socket.timeout, TimeoutError):
        result['ssl_status'] = 'UNKNOWN'
        result['detail'] = 'TLS handshake timed out within 2s budget (marked UNKNOWN, +0 penalty).'
    except Exception:
        result['ssl_status'] = 'UNKNOWN'
        result['detail'] = 'TLS port 443 unreachable or offline (marked UNKNOWN, +0 penalty).'

    return result


def probe_dns_and_ssl(hostname, port=443, timeout=LIVE_PROBE_TIMEOUT_SECONDS):
    """
    Execute SSRF-protected DNS + SSL probe with strict hard 2-second wall-clock cap.
    Timeouts always return UNKNOWN (+0 risk penalty).
    """
    if is_blocked_hostname(hostname):
        return {
            'dns_status': 'BLOCKED',
            'resolved_ips': [],
            'ssrf_status': 'BLOCKED_SSRF',
            'ssl_status': 'BLOCKED',
            'ssl_subject': '—',
            'ssl_issuer': '—',
            'ssl_expiry': '—',
            'detail': f'SSRF Protection: Blocked private, loopback, or cloud metadata target ({hostname}).',
        }

    deadline = time.perf_counter() + timeout
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_run_dns_and_ssl_task, hostname, port, deadline)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError:
        return {
            'dns_status': 'UNKNOWN',
            'resolved_ips': [],
            'ssrf_status': 'TIMEOUT_SAFE',
            'ssl_status': 'UNKNOWN',
            'ssl_subject': '—',
            'ssl_issuer': '—',
            'ssl_expiry': '—',
            'detail': 'Live DNS/SSL probe exceeded 2.0s limit — marked UNKNOWN (+0 penalty).',
        }
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def analyze_url(raw_url, source='url', run_live_probe=True):
    """
    Complete Module 8 (Part 2) URL & QR Code ("Quishing") Threat Analysis:
      - Normalizes & parses URL
      - Runs lexical / obfuscation / shortener / TLD heuristics
      - Runs Levenshtein Brand Typosquatting detection
      - Runs 2-second bounded SSRF-safe DNS & SSL probe (if enabled)
      - Returns transparent score breakdown (0..100) + LOW / MEDIUM / HIGH RISK verdict
    """
    t0 = time.perf_counter()
    url_str = (raw_url or '').strip()
    if not url_str:
        raise ValueError('Please enter a URL or decode a QR code image first.')
    if len(url_str) > MAX_URL_LENGTH:
        raise ValueError(f'URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters.')

    # Normalize bare domains like paypal-login.xyz -> http://paypal-login.xyz
    normalized_url = url_str
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', normalized_url):
        normalized_url = 'http://' + normalized_url

    parsed = urlparse(normalized_url)
    scheme = (parsed.scheme or 'http').lower()
    if scheme not in ('http', 'https'):
        raise ValueError(f'Unsupported URL scheme "{scheme}://". Only http:// and https:// URLs are analyzed.')

    hostname = (parsed.hostname or '').lower().strip('.')
    if not hostname:
        raise ValueError('Could not extract a valid hostname from the provided URL.')

    port = parsed.port or (443 if scheme == 'https' else 443)
    root_domain, _ = _extract_root_and_sld(hostname)
    dot_count = hostname.count('.')
    _, tld = os.path.splitext(hostname) if '.' in hostname else ('', '')
    full_lower = normalized_url.lower()

    findings = []
    risk_score = 0.0

    # 1. Typosquatting / Brand Impersonation (Levenshtein Distance)
    typo = detect_typosquatting(hostname)
    if typo['penalty'] > 0:
        risk_score += typo['penalty']
        findings.append({'label': 'Brand Impersonation / Typosquatting', 'points': f"+{int(typo['penalty'])}", 'severity': 'CRITICAL', 'detail': typo['detail']})
    elif typo['status'] == 'OFFICIAL':
        findings.append({'label': 'Official Verified Brand', 'points': '+0', 'severity': 'SAFE', 'detail': typo['detail']})

    # 2. Raw IPv4 Hostname
    has_ip = bool(_IPV4_RE.match(hostname))
    if has_ip:
        risk_score += 32.0
        findings.append({'label': 'Raw IPv4 Hostname', 'points': '+32', 'severity': 'CRITICAL', 'detail': f'URL connects directly to raw IP ({hostname}) instead of a registered domain.'})

    # 3. '@' Symbol Redirection / Credential Obfuscation
    has_at = '@' in (parsed.netloc or '') or '@' in url_str
    if has_at:
        risk_score += 26.0
        findings.append({'label': "'@' URL Obfuscation", 'points': '+26', 'severity': 'CRITICAL', 'detail': "Contains '@' symbol in URL authority, commonly used to disguise the true destination host."})

    # 4. High-Risk TLD
    if tld in HIGH_RISK_TLDS:
        risk_score += 20.0
        findings.append({'label': f'High-Risk TLD ({tld})', 'points': '+20', 'severity': 'HIGH', 'detail': f'Domain uses high-abuse top-level domain "{tld}".'})

    # 5. URL Shortener (Hidden Redirect Destination)
    if root_domain in URL_SHORTENERS or hostname in URL_SHORTENERS:
        risk_score += 18.0
        findings.append({'label': 'URL Shortener Detected', 'points': '+18', 'severity': 'MEDIUM', 'detail': f'Shortened URL ({hostname}) masks the true destination (PhishGuard does not blindly follow redirects for SSRF safety).'})

    # 6. Unencrypted HTTP Scheme
    if scheme != 'https':
        risk_score += 12.0
        findings.append({'label': 'Insecure HTTP Protocol', 'points': '+12', 'severity': 'MEDIUM', 'detail': 'URL uses unencrypted http:// instead of https://.'})

    # 7. Excessive Subdomains / Long URL
    if dot_count >= 4:
        risk_score += 12.0
        findings.append({'label': 'Excessive Subdomains', 'points': '+12', 'severity': 'HIGH', 'detail': f'Hostname contains {dot_count} dots — commonly used to mimic legitimate brand paths.'})
    if len(normalized_url) > 75:
        risk_score += 8.0
        findings.append({'label': 'Abnormally Long URL', 'points': '+8', 'severity': 'MEDIUM', 'detail': f'URL length is {len(normalized_url)} characters (> 75 chars).'})

    # 8. Phishing Lure Path Keywords
    matched_lures = [kw for kw in LURE_KEYWORDS if kw in (parsed.path + '?' + (parsed.query or '')).lower() or kw in hostname]
    if matched_lures and typo['status'] != 'OFFICIAL':
        pts = 12.0 if len(matched_lures) >= 2 else 7.0
        risk_score += pts
        findings.append({'label': 'Phishing Lure Keywords in URL', 'points': f'+{int(pts)}', 'severity': 'MEDIUM', 'detail': f"Matched sensitive tokens: {', '.join(matched_lures[:5])}."})

    # 9. Punycode / IDN Homograph Attack
    if 'xn--' in hostname:
        risk_score += 28.0
        findings.append({'label': 'IDN Punycode Homograph', 'points': '+28', 'severity': 'CRITICAL', 'detail': 'Hostname contains xn-- Punycode prefix often abused for internationalized lookalike domains.'})

    # 10. Bounded 2-Second Live DNS & SSL Probe (SSRF-Protected)
    if run_live_probe:
        probe = probe_dns_and_ssl(hostname, port=443 if scheme == 'https' else 443, timeout=LIVE_PROBE_TIMEOUT_SECONDS)
    else:
        probe = {
            'dns_status': 'SKIPPED',
            'resolved_ips': [],
            'ssrf_status': 'NOT_RUN',
            'ssl_status': 'SKIPPED',
            'ssl_subject': '—',
            'ssl_issuer': '—',
            'ssl_expiry': '—',
            'detail': 'Live DNS/SSL probe disabled by user (local analysis only).',
        }

    # Only penalize VERIFIED invalid SSL certificates — NEVER penalize UNKNOWN timeouts!
    if probe['ssl_status'] == 'INVALID':
        risk_score += 15.0
        findings.append({'label': 'Invalid SSL Certificate', 'points': '+15', 'severity': 'HIGH', 'detail': probe['detail']})
    elif probe['ssrf_status'] == 'BLOCKED_SSRF':
        findings.append({'label': 'SSRF Guard Triggered', 'points': '+0', 'severity': 'MEDIUM', 'detail': probe['detail']})

    # Official verified brand with clean HTTPS & no obfuscation stays LOW RISK
    if typo['status'] == 'OFFICIAL' and not has_at and not has_ip and scheme == 'https' and probe['ssl_status'] != 'INVALID':
        risk_score = min(risk_score, 10.0)

    final_score = round(min(100.0, risk_score), 1)
    if final_score < 35.0:
        risk_level = 'LOW RISK'
    elif final_score < 75.0:
        risk_level = 'MEDIUM RISK'
    else:
        risk_level = 'HIGH RISK'

    if not findings:
        findings.append({'label': 'Clean URL Structure', 'points': '+0', 'severity': 'SAFE', 'detail': 'No lexical, brand-impersonation, or SSL anomalies detected.'})

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        'url': normalized_url,
        'source': 'QR Code (Quishing)' if source == 'qr' else 'Direct URL Input',
        'scheme': scheme,
        'hostname': hostname,
        'root_domain': root_domain,
        'tld': tld or '(none)',
        'url_length': len(normalized_url),
        'dot_count': dot_count,
        'typosquatting': typo,
        'live_probe': probe,
        'findings': findings,
        'risk_score': final_score,
        'risk_level': risk_level,
        'elapsed_ms': elapsed_ms,
    }
