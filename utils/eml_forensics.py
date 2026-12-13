import csv
import email
import hashlib
import io
import os
import re
import time
import zipfile
from email import policy
from email.utils import parseaddr

from cv_and_risk_engine import calculate_hybrid_risk
from utils.feature_extractor import extract_header_features, extract_url_features
from utils.model_loader import predict_text_phishing_probability

# =====================================================================
# Module 7: Real .eml Email Forensics, Dual-Layer Authentication Checks,
# 3-Layer Attachment Scanner (Extension / MIME / Magic Bytes / SHA-256),
# and Resource-Bounded Batch Scanner (AWS t3.micro safe).
# =====================================================================

MAX_BATCH_EML_FILES = 20
MAX_BATCH_CSV_ROWS = 30
MAX_SINGLE_EML_BYTES = 5 * 1024 * 1024  # 5 MB per .eml file

# Layer 1: High-risk & macro-enabled extensions
CRITICAL_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.scr', '.pif', '.vbs', '.vbe',
    '.js', '.jse', '.ps1', '.msi', '.hta', '.jar', '.lnk', '.iso',
    '.img', '.dll', '.wsf', '.reg', '.sh'
}
MACRO_EXTENSIONS = {'.xlsm', '.docm', '.pptm', '.dotm', '.xltm', '.xlsb'}
ARCHIVE_EXTENSIONS = {'.zip', '.rar', '.7z', '.tar', '.gz'}
BENIGN_DOC_EXTENSIONS = {'.pdf', '.docx', '.xlsx', '.pptx', '.txt', '.csv', '.png', '.jpg', '.jpeg', '.gif'}

# Layer 2: Dangerous MIME types
DANGEROUS_MIME_TYPES = {
    'application/x-msdownload',
    'application/x-dosexec',
    'application/x-msdos-program',
    'application/x-executable',
    'application/x-sh',
    'application/x-bat',
    'application/javascript',
    'text/javascript',
    'application/x-javascript',
    'application/vnd.ms-excel.sheet.macroenabled.12',
    'application/vnd.ms-word.document.macroenabled.12',
    'application/vnd.ms-powerpoint.presentation.macroenabled.12',
    'application/hta',
}

# Layer 3: Binary Magic Byte Signatures (First N bytes -> true format)
MAGIC_SIGNATURES = [
    (b'MZ', 'Windows PE Executable (.exe/.dll)', 'executable'),
    (b'\x7fELF', 'Linux ELF Executable', 'executable'),
    (b'%PDF-', 'PDF Document', 'pdf'),
    (b'PK\x03\x04', 'ZIP / Office OpenXML Archive', 'zip_office'),
    (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'Legacy OLE Office Document (.doc/.xls)', 'ole_office'),
    (b'\x89PNG\r\n\x1a\n', 'PNG Image', 'image'),
    (b'\xff\xd8\xff', 'JPEG Image', 'image'),
    (b'GIF87a', 'GIF Image', 'image'),
    (b'GIF89a', 'GIF Image', 'image'),
    (b'Rar!\x1a\x07', 'RAR Archive', 'archive'),
    (b'7z\xbc\xaf\x27\x1c', '7-Zip Archive', 'archive'),
    (b'#!/', 'Unix Shell Script', 'script'),
]

# Expected magic category per common file extension (for spoofing detection)
EXTENSION_EXPECTED_CATEGORY = {
    '.pdf': 'pdf',
    '.png': 'image',
    '.jpg': 'image',
    '.jpeg': 'image',
    '.gif': 'image',
    '.docx': 'zip_office',
    '.xlsx': 'zip_office',
    '.pptx': 'zip_office',
    '.xlsm': 'zip_office',
    '.docm': 'zip_office',
    '.zip': 'zip_office',
    '.doc': 'ole_office',
    '.xls': 'ole_office',
}


def _extract_domain(address_str):
    """Extract lowercase registrable/host domain from an email address string."""
    if not address_str:
        return ''
    _, addr = parseaddr(str(address_str))
    target = addr if addr else str(address_str)
    match = re.search(r'@([a-zA-Z0-9.-]+)', target)
    return match.group(1).lower().strip('.') if match else ''


def _domains_align(dom_a, dom_b):
    """Check relaxed organizational alignment (exact match or subdomain of same root)."""
    if not dom_a or not dom_b:
        return False
    a = dom_a.lower().strip('.')
    b = dom_b.lower().strip('.')
    if a == b:
        return True
    parts_a = a.split('.')
    parts_b = b.split('.')
    if len(parts_a) >= 2 and len(parts_b) >= 2:
        root_a = '.'.join(parts_a[-2:])
        root_b = '.'.join(parts_b[-2:])
        # Handle two-level ccTLDs like .edu.my / .com.my / .co.uk
        if parts_a[-1] in ('my', 'uk', 'au', 'sg', 'jp') and len(parts_a) >= 3 and len(parts_b) >= 3:
            root_a = '.'.join(parts_a[-3:])
            root_b = '.'.join(parts_b[-3:])
        return root_a == root_b
    return False


def _strip_html(html_text):
    """Strip HTML tags safely for fallback body extraction."""
    no_script = re.sub(r'<(script|style)[^>]*>.*?</\1>', ' ', html_text, flags=re.IGNORECASE | re.DOTALL)
    no_tags = re.sub(r'<[^>]+>', ' ', no_script)
    return re.sub(r'\s+', ' ', no_tags).strip()


def parse_eml_bytes(raw_bytes):
    """
    Parse raw .eml bytes completely in memory using Python stdlib email parser.
    Extracts headers, plain/HTML body, and in-memory attachments.
    """
    if not raw_bytes:
        raise ValueError("Uploaded .eml file is empty.")
    if len(raw_bytes) > MAX_SINGLE_EML_BYTES:
        raise ValueError("Single .eml file exceeds the 5 MB safety limit.")

    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    from_raw = str(msg.get('From', '') or '')
    to_raw = str(msg.get('To', '') or '')
    reply_to_raw = str(msg.get('Reply-To', '') or '')
    return_path_raw = str(msg.get('Return-Path', '') or '')
    subject = str(msg.get('Subject', '') or '(No Subject)')
    date_hdr = str(msg.get('Date', '') or '')
    message_id = str(msg.get('Message-ID', '') or '')

    auth_results_list = [str(v) for v in (msg.get_all('Authentication-Results') or [])]
    received_spf_list = [str(v) for v in (msg.get_all('Received-SPF') or [])]
    dkim_sig_list = [str(v) for v in (msg.get_all('DKIM-Signature') or [])]
    received_hops = [str(v) for v in (msg.get_all('Received') or [])]

    plain_parts = []
    html_parts = []
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get_content_disposition() or '').lower()
            filename = part.get_filename()
            content_type = str(part.get_content_type() or 'application/octet-stream').lower()

            if filename or content_disposition == 'attachment':
                payload = part.get_payload(decode=True) or b''
                attachments.append({
                    'filename': str(filename or 'unnamed_attachment'),
                    'mime_type': content_type,
                    'payload': payload,
                    'size_bytes': len(payload),
                })
            elif content_type == 'text/plain' and content_disposition != 'attachment':
                try:
                    plain_parts.append(part.get_content())
                except Exception:
                    raw_p = part.get_payload(decode=True) or b''
                    plain_parts.append(raw_p.decode('utf-8', errors='replace'))
            elif content_type == 'text/html' and content_disposition != 'attachment':
                try:
                    html_parts.append(part.get_content())
                except Exception:
                    raw_h = part.get_payload(decode=True) or b''
                    html_parts.append(raw_h.decode('utf-8', errors='replace'))
    else:
        content_type = str(msg.get_content_type() or 'text/plain').lower()
        try:
            content = msg.get_content()
        except Exception:
            raw_p = msg.get_payload(decode=True) or b''
            content = raw_p.decode('utf-8', errors='replace')
        if content_type == 'text/html':
            html_parts.append(str(content))
        else:
            plain_parts.append(str(content))

    plain_body = "\n".join(p for p in plain_parts if p).strip()
    html_body = "\n".join(h for h in html_parts if h).strip()
    effective_body = plain_body if plain_body else _strip_html(html_body)

    # Extract display name and bare address from From header
    from_display, from_addr = parseaddr(from_raw)
    _, reply_to_addr = parseaddr(reply_to_raw)
    _, return_path_addr = parseaddr(return_path_raw)

    return {
        'from_raw': from_raw,
        'from_display': from_display,
        'from_addr': from_addr or from_raw,
        'from_domain': _extract_domain(from_addr or from_raw),
        'to_raw': to_raw,
        'reply_to_raw': reply_to_raw,
        'reply_to_addr': reply_to_addr,
        'reply_to_domain': _extract_domain(reply_to_addr),
        'return_path_raw': return_path_raw,
        'return_path_addr': return_path_addr,
        'return_path_domain': _extract_domain(return_path_addr),
        'subject': subject,
        'date': date_hdr,
        'message_id': message_id,
        'received_count': len(received_hops),
        'auth_results_raw': " ; ".join(auth_results_list),
        'received_spf_raw': " ; ".join(received_spf_list),
        'dkim_signatures': dkim_sig_list,
        'body_text': effective_body,
        'has_html': bool(html_body),
        'attachments': attachments,
    }


def _parse_auth_token(header_blob, protocol):
    """
    Extract PASS / FAIL / SOFTFAIL / NEUTRAL / NONE for spf/dkim/dmarc from header text.
    Strips parenthesized sub-clauses (such as arc=pass (i=1 spf=pass ...)) first so
    top-level mx.google.com results are read accurately on real Gmail/Microsoft 365 .eml files.
    """
    if not header_blob:
        return 'NONE'
    # Remove nested parenthesized comments like arc=pass (i=1 spf=pass ...)
    cleaned = re.sub(r'\([^()]*\)', ' ', header_blob)
    cleaned = re.sub(r'\([^()]*\)', ' ', cleaned)
    pattern = rf'(?:^|[;\s]){protocol}\s*=\s*(pass|fail|softfail|hardfail|neutral|temperror|permerror|none)\b'
    m = re.search(pattern, cleaned, flags=re.IGNORECASE)
    if m:
        val = m.group(1).upper()
        return 'FAIL' if val in ('FAIL', 'HARDFAIL') else val
    return 'NONE'


def analyze_email_authentication(parsed):
    """
    Dual-Layer Email Authentication Forensics:
      Layer 1: Header-Reported Authentication (Authentication-Results / Received-SPF)
               Explicitly marked as untrusted metadata reported by mail headers.
      Layer 2: PhishGuard Independent Structural Verification:
               - From vs Return-Path alignment
               - From vs Reply-To alignment
               - DKIM-Signature d= domain alignment
               - Display-Name Spoofing detection
               - Header-Contradiction / Forgery detection (e.g., claims PASS yet domains mismatch)
    Returns a structured dict + auth_penalty (0..20).
    """
    auth_blob = parsed.get('auth_results_raw', '')
    spf_blob = parsed.get('received_spf_raw', '')

    # ---- Layer 1: Header-Reported Authentication ----
    reported_spf = _parse_auth_token(auth_blob, 'spf')
    if reported_spf == 'NONE' and spf_blob:
        m_spf = re.match(r'\s*(pass|fail|softfail|neutral|none)\b', spf_blob, flags=re.IGNORECASE)
        if m_spf:
            reported_spf = m_spf.group(1).upper()

    reported_dkim = _parse_auth_token(auth_blob, 'dkim')
    reported_dmarc = _parse_auth_token(auth_blob, 'dmarc')

    header_reported = {
        'spf': reported_spf,
        'dkim': reported_dkim,
        'dmarc': reported_dmarc,
        'raw_header': auth_blob or spf_blob or 'No Authentication-Results header present',
    }

    # ---- Layer 2: PhishGuard Independent Checks ----
    from_dom = parsed.get('from_domain', '')
    rp_dom = parsed.get('return_path_domain', '')
    rt_dom = parsed.get('reply_to_domain', '')
    from_display = parsed.get('from_display', '')

    independent_checks = []
    penalty = 0.0

    # Check 2.1: From vs Return-Path Alignment
    if rp_dom and from_dom:
        if _domains_align(from_dom, rp_dom):
            independent_checks.append({
                'name': 'Return-Path Domain Alignment',
                'status': 'PASS',
                'detail': f'From ({from_dom}) aligns with Return-Path ({rp_dom}).'
            })
        else:
            penalty += 8.0
            independent_checks.append({
                'name': 'Return-Path Domain Alignment',
                'status': 'FAIL',
                'detail': f'Spoofing risk: From ({from_dom}) does NOT match Return-Path ({rp_dom}).'
            })
    else:
        independent_checks.append({
            'name': 'Return-Path Domain Alignment',
            'status': 'UNKNOWN',
            'detail': 'Return-Path header missing from .eml file.'
        })

    # Check 2.2: From vs Reply-To Hijacking
    if rt_dom and from_dom:
        if _domains_align(from_dom, rt_dom):
            independent_checks.append({
                'name': 'Reply-To Domain Alignment',
                'status': 'PASS',
                'detail': f'Reply-To ({rt_dom}) matches From ({from_dom}).'
            })
        else:
            penalty += 6.0
            independent_checks.append({
                'name': 'Reply-To Domain Alignment',
                'status': 'FAIL',
                'detail': f'Reply redirection detected: replies routed to {rt_dom} instead of {from_dom}.'
            })
    else:
        independent_checks.append({
            'name': 'Reply-To Domain Alignment',
            'status': 'PASS',
            'detail': 'No cross-domain Reply-To redirection present.'
        })

    # Check 2.3: DKIM-Signature d= Signing Domain Verification
    dkim_sigs = parsed.get('dkim_signatures', [])
    dkim_d_domain = ''
    if dkim_sigs:
        m_d = re.search(r'\bd\s*=\s*([a-zA-Z0-9.-]+)', dkim_sigs[0], flags=re.IGNORECASE)
        if m_d:
            dkim_d_domain = m_d.group(1).lower().strip('.')

    if dkim_d_domain and from_dom:
        if _domains_align(from_dom, dkim_d_domain):
            independent_checks.append({
                'name': 'DKIM Signing Domain (d=)',
                'status': 'PASS',
                'detail': f'DKIM signature domain (d={dkim_d_domain}) aligns with From ({from_dom}).'
            })
        else:
            penalty += 7.0
            independent_checks.append({
                'name': 'DKIM Signing Domain (d=)',
                'status': 'FAIL',
                'detail': f'DKIM signed by unrelated domain (d={dkim_d_domain}) vs From ({from_dom}).'
            })
    else:
        independent_checks.append({
            'name': 'DKIM Signing Domain (d=)',
            'status': 'MISSING',
            'detail': 'No cryptographic DKIM-Signature header found in raw .eml.'
        })

    # Check 2.4: Display-Name Email Spoofing
    embedded_email = re.search(r'[a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)', from_display or '')
    if embedded_email and from_dom and not _domains_align(from_dom, embedded_email.group(1)):
        penalty += 8.0
        independent_checks.append({
            'name': 'Display-Name Spoofing Check',
            'status': 'FAIL',
            'detail': f'Display name embeds "{embedded_email.group(0)}" while actual sender is @{from_dom}.'
        })
    else:
        independent_checks.append({
            'name': 'Display-Name Spoofing Check',
            'status': 'PASS',
            'detail': 'No embedded spoofed email address in From display name.'
        })

    # Check 2.5: Header Forgery / Contradiction Check
    contradiction_notes = []
    if reported_spf == 'PASS' and rp_dom and from_dom and not _domains_align(from_dom, rp_dom):
        contradiction_notes.append('Header claims spf=PASS, yet Return-Path domain mismatches From.')
    if reported_dkim == 'PASS' and (not dkim_d_domain or (from_dom and not _domains_align(from_dom, dkim_d_domain))):
        contradiction_notes.append('Header claims dkim=PASS, yet DKIM-Signature d= is missing or misaligned.')

    if contradiction_notes:
        penalty += 10.0
        independent_checks.append({
            'name': 'Header Forgery Consistency Check',
            'status': 'FAIL',
            'detail': ' '.join(contradiction_notes)
        })
    else:
        independent_checks.append({
            'name': 'Header Forgery Consistency Check',
            'status': 'PASS',
            'detail': 'No contradiction between Authentication-Results and structural headers.'
        })

    # Penalty for explicit FAIL reported in headers
    if reported_spf in ('FAIL', 'SOFTFAIL'):
        penalty += 5.0
    if reported_dkim == 'FAIL':
        penalty += 5.0
    if reported_dmarc == 'FAIL':
        penalty += 6.0

    auth_penalty = min(20.0, penalty)
    fail_count = sum(1 for c in independent_checks if c['status'] == 'FAIL')
    header_fail_count = sum(1 for v in (reported_spf, reported_dkim, reported_dmarc) if v in ('FAIL', 'SOFTFAIL'))

    if fail_count > 0 or header_fail_count > 0:
        overall_auth_status = 'FAIL'
    elif reported_spf == 'PASS' and (reported_dkim == 'PASS' or reported_dmarc == 'PASS'):
        overall_auth_status = 'PASS'
    else:
        overall_auth_status = 'UNVERIFIED'

    return {
        'overall_status': overall_auth_status,
        'header_reported': header_reported,
        'independent_checks': independent_checks,
        'auth_penalty': round(auth_penalty, 1),
        'fail_count': fail_count + header_fail_count,
    }


def _detect_magic_signature(payload):
    """Identify true binary format from file header magic bytes."""
    if not payload:
        return ('Empty File (0 bytes)', 'empty')
    for sig, desc, cat in MAGIC_SIGNATURES:
        if payload.startswith(sig):
            return (desc, cat)
    # Check if printable plain text
    sample = payload[:256]
    if all((32 <= b <= 126) or b in (9, 10, 13) for b in sample):
        return ('Plain Text / ASCII Script', 'text')
    return ('Unknown Binary Format', 'unknown')


def _check_office_zip_macros(payload):
    """Inspect ZIP/Office OpenXML payload in memory for embedded VBA macro binaries."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            names = zf.namelist()
            for n in names:
                low = n.lower()
                if 'vbaproject.bin' in low or low.endswith('.exe') or low.endswith('.js') or low.endswith('.vbs'):
                    return True, n
    except Exception:
        pass
    return False, None


def scan_attachments(attachments):
    """
    3-Layer Attachment Security Scanner (100% in-memory, zero disk writes):
      Layer 1: Extension & Double-Extension Masquerading check
      Layer 2: Declared MIME Type check
      Layer 3: Magic Bytes Binary Signature Verification + Office VBA Macro scan + SHA-256
    Returns (results_list, attachment_penalty: float 0..30).
    """
    results = []
    total_penalty = 0.0

    for att in attachments:
        filename = att.get('filename', 'unnamed')
        mime_type = att.get('mime_type', 'application/octet-stream').lower()
        payload = att.get('payload', b'')
        size_bytes = len(payload)

        sha256_hash = hashlib.sha256(payload).hexdigest()
        lower_name = filename.lower().strip()
        _, primary_ext = os.path.splitext(lower_name)

        # Detect double extension e.g. invoice.pdf.exe
        parts = [p for p in lower_name.split('.') if p]
        double_ext_detected = False
        if len(parts) >= 3:
            prev_ext = '.' + parts[-2]
            last_ext = '.' + parts[-1]
            if prev_ext in BENIGN_DOC_EXTENSIONS and (last_ext in CRITICAL_EXTENSIONS or last_ext in MACRO_EXTENSIONS):
                double_ext_detected = True

        magic_desc, magic_cat = _detect_magic_signature(payload)

        # Check VBA macros inside OpenXML / ZIP containers
        has_embedded_macro = False
        macro_entry = None
        if magic_cat == 'zip_office':
            has_embedded_macro, macro_entry = _check_office_zip_macros(payload)

        # Magic-byte spoofing mismatch check
        expected_cat = EXTENSION_EXPECTED_CATEGORY.get(primary_ext)
        magic_mismatch = False
        if expected_cat and magic_cat not in ('empty', expected_cat):
            if magic_cat in ('executable', 'script') or (expected_cat == 'pdf' and magic_cat != 'pdf'):
                magic_mismatch = True

        flags = []
        severity = 'SAFE'
        item_penalty = 0.0

        if double_ext_detected:
            flags.append(f'Double-extension masquerading detected ({filename})')
            severity = 'CRITICAL'
            item_penalty += 25.0
        if primary_ext in CRITICAL_EXTENSIONS:
            flags.append(f'High-risk executable/script extension ({primary_ext})')
            severity = 'CRITICAL'
            item_penalty += 22.0
        if primary_ext in MACRO_EXTENSIONS:
            flags.append(f'Macro-enabled Office extension ({primary_ext})')
            if severity != 'CRITICAL':
                severity = 'HIGH'
            item_penalty += 15.0
        if mime_type in DANGEROUS_MIME_TYPES:
            flags.append(f'Dangerous declared MIME type ({mime_type})')
            if severity == 'SAFE':
                severity = 'HIGH'
            item_penalty += 10.0
        if magic_mismatch:
            flags.append(f'Magic-byte spoofing: claims {primary_ext}, true binary is {magic_desc}')
            severity = 'CRITICAL'
            item_penalty += 25.0
        if magic_cat == 'executable' and primary_ext not in CRITICAL_EXTENSIONS:
            flags.append(f'Disguised binary executable header ({magic_desc})')
            severity = 'CRITICAL'
            item_penalty += 25.0
        if has_embedded_macro:
            flags.append(f'Embedded malicious macro/binary inside archive ({macro_entry})')
            severity = 'CRITICAL'
            item_penalty += 20.0
        if primary_ext in ARCHIVE_EXTENSIONS and severity == 'SAFE':
            flags.append(f'Compressed archive container ({primary_ext}) — inspect contents carefully')
            severity = 'MEDIUM'
            item_penalty += 6.0

        if not flags:
            flags.append(f'Verified {magic_desc}; no dangerous extension, MIME, or signature anomalies.')

        total_penalty = min(30.0, total_penalty + min(30.0, item_penalty))

        results.append({
            'filename': filename,
            'extension': primary_ext or '(none)',
            'mime_type': mime_type,
            'size_bytes': size_bytes,
            'size_kb': round(size_bytes / 1024.0, 2),
            'sha256': sha256_hash,
            'magic_signature': magic_desc,
            'magic_mismatch': magic_mismatch,
            'double_extension': double_ext_detected,
            'has_embedded_macro': has_embedded_macro,
            'severity': severity,
            'flags': flags,
        })

    return results, round(total_penalty, 1)


def analyze_eml_bytes(raw_bytes, source_filename='uploaded.eml'):
    """
    End-to-End Module 7 Real .eml Forensic Pipeline:
      1. Parse .eml in memory
      2. Dual-layer SPF / DKIM / DMARC & Header Spoofing forensics
      3. 3-Layer Attachment Scanner + SHA-256
      4. Existing Module 2 & 3 Hybrid 60-20-20 ML Engine
      5. Combined Forensic Risk Score (0..100)
    """
    t0 = time.perf_counter()

    parsed = parse_eml_bytes(raw_bytes)
    auth_report = analyze_email_authentication(parsed)
    attachment_reports, att_penalty = scan_attachments(parsed['attachments'])

    # Run core ML + 60-20-20 hybrid engine
    body_for_ml = parsed['body_text'] or parsed['subject']
    svm_prob, _, nnz = predict_text_phishing_probability(body_for_ml)

    url_features = extract_url_features(body_for_ml)
    effective_reply = parsed['reply_to_addr'] or parsed['return_path_addr'] or parsed['from_addr']
    header_features = extract_header_features(parsed['from_addr'], effective_reply, parsed['subject'])

    base_level, base_score = calculate_hybrid_risk(svm_prob, url_features, header_features)

    # Combine base 60-20-20 score + forensic auth penalty + attachment penalty (capped at 100)
    combined_score = min(100.0, float(base_score) + auth_report['auth_penalty'] + att_penalty)
    if combined_score < 35.0:
        final_level = 'LOW RISK'
    elif combined_score < 75.0:
        final_level = 'MEDIUM RISK'
    else:
        final_level = 'HIGH RISK'

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        'filename': source_filename,
        'parsed': {
            'from_raw': parsed['from_raw'],
            'from_addr': parsed['from_addr'],
            'from_domain': parsed['from_domain'],
            'to_raw': parsed['to_raw'],
            'reply_to_raw': parsed['reply_to_raw'] or '—',
            'return_path_raw': parsed['return_path_raw'] or '—',
            'subject': parsed['subject'],
            'date': parsed['date'] or '—',
            'message_id': parsed['message_id'] or '—',
            'received_count': parsed['received_count'],
            'body_preview': (parsed['body_text'] or '')[:1200],
            'body_full': parsed['body_text'] or '',
        },
        'authentication': auth_report,
        'attachments': attachment_reports,
        'attachment_penalty': att_penalty,
        'ml_metrics': {
            'svm_prob_pct': round(svm_prob * 100.0, 2),
            'svm_vote': 1 if svm_prob >= 0.5 else 0,
            'base_hybrid_score': round(float(base_score), 1),
            'base_hybrid_level': base_level,
            'feature_nnz': nnz,
        },
        'url_features': url_features,
        'header_features': header_features,
        'final_score': round(combined_score, 1),
        'final_level': final_level,
        'final_prediction': 1 if (combined_score >= 50.0 or final_level in ('MEDIUM RISK', 'HIGH RISK')) else 0,
        'elapsed_ms': elapsed_ms,
    }


def analyze_batch_csv_bytes(raw_csv_bytes, source_filename='batch.csv'):
    """
    Resource-bounded Batch CSV Scanner (capped at MAX_BATCH_CSV_ROWS for AWS t3.micro).
    Supports flexible column headers: sender/from, subject, body/text/content.
    """
    t0 = time.perf_counter()
    text_stream = io.StringIO(raw_csv_bytes.decode('utf-8-sig', errors='replace'))
    reader = csv.DictReader(text_stream)

    if not reader.fieldnames:
        raise ValueError("CSV file has no header row. Expected columns: sender, subject, body.")

    field_map = {f.strip().lower(): f for f in reader.fieldnames if f}
    body_col = field_map.get('body') or field_map.get('text') or field_map.get('content') or field_map.get('email_body')
    sender_col = field_map.get('sender') or field_map.get('from') or field_map.get('email_sender')
    subject_col = field_map.get('subject') or field_map.get('email_subject')

    if not body_col:
        raise ValueError("CSV must contain a 'body' (or 'text'/'content') column.")

    rows_out = []
    truncated = False

    for idx, row in enumerate(reader, 1):
        if idx > MAX_BATCH_CSV_ROWS:
            truncated = True
            break
        body = (row.get(body_col) or '').strip()
        sender = (row.get(sender_col) or 'unknown@sender').strip() if sender_col else 'unknown@sender'
        subject = (row.get(subject_col) or f'Row #{idx}').strip() if subject_col else f'Row #{idx}'
        if not body:
            continue

        svm_prob, _, _ = predict_text_phishing_probability(body)
        u_feats = extract_url_features(body)
        h_feats = extract_header_features(sender, sender, subject)
        r_level, r_score = calculate_hybrid_risk(svm_prob, u_feats, h_feats)

        rows_out.append({
            'item_label': f'CSV Row #{idx}',
            'sender': sender,
            'subject': subject,
            'body_snippet': body[:500],
            'auth_status': 'N/A (CSV)',
            'attachments_count': 0,
            'attachments_flagged': 0,
            'svm_prob_pct': round(svm_prob * 100.0, 2),
            'svm_vote': 1 if svm_prob >= 0.5 else 0,
            'final_score': round(float(r_score), 1),
            'final_level': r_level,
            'final_prediction': 1 if (float(r_score) >= 50.0 or r_level in ('MEDIUM RISK', 'HIGH RISK')) else 0,
            'error_notes': [f'SVM Prob {round(svm_prob * 100.0, 1)}%'] + (
                ['Suspicious URL flags'] if (u_feats.get('has_ip_address') or u_feats.get('has_at_symbol')) else []
            ) + (
                ['Header/Urgency flags'] if (h_feats.get('has_urgent_keyword') or h_feats.get('suspicious_sender_domain')) else []
            ),
        })

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return _build_batch_summary(rows_out, source_filename, 'CSV Batch', elapsed_ms, truncated, MAX_BATCH_CSV_ROWS)


def analyze_batch_eml_files(file_tuples):
    """
    Resource-bounded Batch .eml Scanner (capped at MAX_BATCH_EML_FILES for AWS t3.micro).
    file_tuples: list of (filename, raw_bytes).
    """
    t0 = time.perf_counter()
    truncated = len(file_tuples) > MAX_BATCH_EML_FILES
    limited = file_tuples[:MAX_BATCH_EML_FILES]

    rows_out = []
    for fname, raw in limited:
        try:
            rep = analyze_eml_bytes(raw, source_filename=fname)
            flagged_atts = [a for a in rep['attachments'] if a['severity'] in ('CRITICAL', 'HIGH')]
            auth_fails = [c['name'] for c in rep['authentication']['independent_checks'] if c['status'] == 'FAIL']
            notes = [
                (
                    f"Score Breakdown: Base 60-20-20 Hybrid = {rep['ml_metrics']['base_hybrid_score']}/100 "
                    f"(SVM Prob: {rep['ml_metrics']['svm_prob_pct']}%) + Header Auth (+{rep['authentication']['auth_penalty']}) "
                    f"+ Attachments (+{rep['attachment_penalty']}) = {rep['final_score']}/100"
                )
            ]
            for af in auth_fails[:2]:
                notes.append(f'Auth: {af}')
            for fa in flagged_atts[:2]:
                notes.append(f"Attachment: {fa['filename']} ({fa['severity']})")
            if len(notes) == 1:
                notes.append('All header & attachment checks passed')

            rows_out.append({
                'item_label': fname,
                'sender': rep['parsed']['from_addr'],
                'subject': rep['parsed']['subject'],
                'body_snippet': (rep['parsed']['body_full'] or rep['parsed']['subject'])[:500],
                'auth_status': rep['authentication']['overall_status'],
                'attachments_count': len(rep['attachments']),
                'attachments_flagged': len(flagged_atts),
                'svm_prob_pct': rep['ml_metrics']['svm_prob_pct'],
                'svm_vote': rep['ml_metrics']['svm_vote'],
                'final_score': rep['final_score'],
                'final_level': rep['final_level'],
                'final_prediction': rep['final_prediction'],
                'error_notes': notes,
            })
        except Exception as exc:
            rows_out.append({
                'item_label': fname,
                'sender': 'Parse Error',
                'subject': str(exc)[:100],
                'body_snippet': '',
                'auth_status': 'ERROR',
                'attachments_count': 0,
                'attachments_flagged': 0,
                'svm_prob_pct': 0.0,
                'svm_vote': 0,
                'final_score': 0.0,
                'final_level': 'ERROR',
                'final_prediction': 0,
                'error_notes': [str(exc)[:120]],
            })

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return _build_batch_summary(rows_out, f'{len(limited)} .eml file(s)', '.eml Batch', elapsed_ms, truncated, MAX_BATCH_EML_FILES)


def analyze_mixed_batch(eml_tuples, csv_tuples):
    """
    Unified Resource-Bounded Batch Scanner supporting .eml files, .csv files,
    or BOTH uploaded together in a single drop zone (AWS t3.micro safe).
    """
    t0 = time.perf_counter()
    combined_rows = []
    truncated = False
    modes = []

    if eml_tuples:
        modes.append('.eml')
        eml_res = analyze_batch_eml_files(eml_tuples)
        combined_rows.extend(eml_res['rows'])
        if eml_res['truncated']:
            truncated = True

    if csv_tuples:
        modes.append('.csv')
        remaining_csv_budget = MAX_BATCH_CSV_ROWS
        for csv_name, csv_bytes in csv_tuples:
            if remaining_csv_budget <= 0:
                truncated = True
                break
            csv_res = analyze_batch_csv_bytes(csv_bytes, source_filename=csv_name)
            rows_slice = csv_res['rows'][:remaining_csv_budget]
            if len(csv_res['rows']) > remaining_csv_budget or csv_res['truncated']:
                truncated = True
            for r in rows_slice:
                r['item_label'] = f"{csv_name} · {r['item_label']}"
            combined_rows.extend(rows_slice)
            remaining_csv_budget -= len(rows_slice)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    mode_label = ' + '.join(modes) + ' Batch' if modes else 'Batch'
    parts = []
    if eml_tuples:
        parts.append(f"{min(len(eml_tuples), MAX_BATCH_EML_FILES)} .eml")
    if csv_tuples:
        parts.append(f"{len(csv_tuples)} .csv")
    source_label = ' + '.join(parts) if parts else 'Batch Upload'
    cap_desc = f"{MAX_BATCH_EML_FILES} .eml / {MAX_BATCH_CSV_ROWS} CSV rows"

    return _build_batch_summary(combined_rows, source_label, mode_label, elapsed_ms, truncated, cap_desc)


def _build_batch_summary(rows_out, source_label, mode_label, elapsed_ms, truncated, cap):
    high_cnt = sum(1 for r in rows_out if r['final_level'] == 'HIGH RISK')
    med_cnt = sum(1 for r in rows_out if r['final_level'] == 'MEDIUM RISK')
    low_cnt = sum(1 for r in rows_out if r['final_level'] == 'LOW RISK')
    auth_fail_cnt = sum(1 for r in rows_out if r['auth_status'] == 'FAIL')
    att_flag_cnt = sum(r['attachments_flagged'] for r in rows_out)

    return {
        'mode': mode_label,
        'source_label': source_label,
        'total': len(rows_out),
        'high_count': high_cnt,
        'medium_count': med_cnt,
        'low_count': low_cnt,
        'auth_failed_count': auth_fail_cnt,
        'attachments_flagged': att_flag_cnt,
        'elapsed_ms': elapsed_ms,
        'truncated': truncated,
        'max_cap': cap,
        'rows': rows_out,
    }
