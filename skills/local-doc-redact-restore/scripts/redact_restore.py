#!/usr/bin/env python3
"""Local Document Bidirectional Redaction, Residual Audit & Restore Engine.

Zero-dependency (Python 3.9+ stdlib only), 100% offline local engine for the
`local-doc-redact-restore` Agent Skill.

Capabilities:
- Bilingual (Chinese + English) PII, business entity & secret detection with
  mathematical validators (GB 11643-1999 Chinese ID, GB 32100-2015 USCC, Luhn).
- Multi-format support without external packages:
  TXT / MD / LOG / JSON / YAML / ENV / XML / HTML / CSV (UTF-8 & GBK/GB18030) /
  DOCX (paragraphs, split XML runs, tables, headers, footers, footnotes, comments,
  text boxes, docProps metadata + embedded image warning) /
  XLSX (sharedStrings, inlineStr, docProps metadata).
- Fail-closed handling for binary/scanned PDFs, images, archives, and encrypted
  OOXML documents (verdict UNVERIFIED, never falsely certified safe).
- Consistent collision-proof placeholders (e.g. [[COMPANY_01]], [[PERSON_01]])
  shared across multi-file sessions, stored in a local-only vault outside the
  shareable output folder.
- Second-pass residual risk audit proving zero vault values or detectable PII
  remain in redacted outputs.
- Smart restore for both unaltered round-trip verification and AI-edited replies
  (detecting mangled or hallucinated placeholders).
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import datetime
import difflib
import secrets
import stat
import tempfile
import hashlib
import io
import json
import os
import platform
import re
import shutil
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


SCHEMA_VERSION = "2.0"
PLACEHOLDER_RE = re.compile(r"\[\[([A-Z_]+_\d{2,})\]\]")
FUZZY_PLACEHOLDER_RE = re.compile(
    r"(?:\[\[|\[|【)\s*([A-Za-z_]+)[ _-]?(\d+)\s*(?:\]\]|\]|】)"
)

TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".log", ".yaml", ".yml",
    ".ini", ".cfg", ".toml", ".xml", ".html", ".htm", ".sql",
}
JSON_EXTENSIONS = {".json"}
ENV_EXTENSIONS = {".env"}
CSV_EXTENSIONS = {".csv", ".tsv"}
DOCX_EXTENSIONS = {".docx"}
XLSX_EXTENSIONS = {".xlsx"}
UNSUPPORTED_BINARY_EXTENSIONS = {
    ".pdf": ("SCANNED_OR_BINARY_PDF", "PDF binary/scanned pages require verified local OCR + raster redaction; refusing to certify safe with text-only redaction."),
    ".png": ("IMAGE_REQUIRES_LOCAL_OCR", "Image file cannot be safely redacted without verified local OCR and visual inspection."),
    ".jpg": ("IMAGE_REQUIRES_LOCAL_OCR", "Image file cannot be safely redacted without verified local OCR and visual inspection."),
    ".jpeg": ("IMAGE_REQUIRES_LOCAL_OCR", "Image file cannot be safely redacted without verified local OCR and visual inspection."),
    ".webp": ("IMAGE_REQUIRES_LOCAL_OCR", "Image file cannot be safely redacted without verified local OCR and visual inspection."),
    ".bmp": ("IMAGE_REQUIRES_LOCAL_OCR", "Image file cannot be safely redacted without verified local OCR and visual inspection."),
    ".doc": ("LEGACY_BINARY_OFFICE", "Legacy binary .doc format is unsupported; convert locally to .docx first."),
    ".xls": ("LEGACY_BINARY_OFFICE", "Legacy binary .xls format is unsupported; convert locally to .xlsx or .csv first."),
    ".ppt": ("LEGACY_BINARY_OFFICE", "Legacy binary .ppt format is unsupported."),
    ".pptx": ("UNSUPPORTED_OFFICE_FORMAT", ".pptx is not yet supported for guaranteed complete redaction in v0.1.0."),
    ".zip": ("ARCHIVE_FAIL_CLOSED", "Archive files fail closed; extract locally before redacting individual documents."),
    ".7z": ("ARCHIVE_FAIL_CLOSED", "Archive files fail closed; extract locally before redacting individual documents."),
    ".tar": ("ARCHIVE_FAIL_CLOSED", "Archive files fail closed; extract locally before redacting individual documents."),
    ".gz": ("ARCHIVE_FAIL_CLOSED", "Archive files fail closed; extract locally before redacting individual documents."),
}

# CSV header keywords that trigger automatic entity seeding across files in a session
CSV_ENTITY_COLUMNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"^(姓名|员工姓名|真实姓名|联系人|紧急联系人|收件人|法定代表人|法人代表|甲方代表|乙方代表|客户姓名|签字人|经办人|负责人|户名|员工|name|full[_\s]?name|real[_\s]?name|first[_\s]?name|last[_\s]?name|user[_\s]?name|owner[_\s]?name|employee(?:[_\s]?name)?|customer[_\s]?name|client[_\s]?name|contact(?:[_\s]?(?:name|person))?|recipient(?:[_\s]?name)?|signer(?:[_\s]?name)?)$", re.IGNORECASE), "PERSON"),
    (re.compile(r"^(公司|公司名称|单位|单位名称|企业名称|客户名称|供应商|供应商名称|用人单位|开户单位|甲方|乙方|company(?:[_\s]?name)?|organization(?:[_\s]?name)?|org[_\s]?name|employer(?:[_\s]?name)?|vendor(?:[_\s]?name)?|supplier(?:[_\s]?name)?|merchant[_\s]?name|enterprise[_\s]?name)$", re.IGNORECASE), "COMPANY"),
    (re.compile(r"^(地址|住址|住所|通讯地址|联系地址|收货地址|家庭住址|注册地址|办公地址|address|street(?:[_\s]?address)?|(?:home|mailing|shipping|billing|office|registered|residential|contact)[_\s]?address)$", re.IGNORECASE), "ADDRESS"),
    (re.compile(r"^(身份证|身份证号|身份证号码|证件号|证件号码|护照号|id[_\s]?card|id[_\s]?number|id[_\s]?no|national[_\s]?id|citizen[_\s]?id|identity[_\s]?number|passport(?:[_\s]?(?:no|number))?)$", re.IGNORECASE), "ID_CARD"),
    (re.compile(r"^(手机|手机号|手机号码|联系电话|电话|电话号码|座机|phone(?:[_\s]?(?:number|no))?|mobile(?:[_\s]?(?:phone|number))?|telephone|tel|cellphone|(?:contact|owner|user)[_\s]?phone)$", re.IGNORECASE), "PHONE"),
    (re.compile(r"^(银行卡|银行卡号|银行账号|收款账号|账号|卡号|bank[_\s]?card|bank[_\s]?account|account[_\s]?(?:no|number)|card[_\s]?(?:no|number)|credit[_\s]?card|iban)$", re.IGNORECASE), "BANK_CARD"),
    (re.compile(r"^(邮箱|电子邮箱|联系邮箱|email|e-mail|email[_\s]?address|(?:work|personal|contact|owner|user)[_\s]?email)$", re.IGNORECASE), "EMAIL"),
    (re.compile(r"^(车牌|车牌号|车牌号码|plate|license[_\s]?plate|plate[_\s]?number|vehicle[_\s]?plate)$", re.IGNORECASE), "PLATE"),
    (re.compile(r"^(统一社会信用代码|社会信用代码|税号|uscc|unified[_\s]?social[_\s]?credit[_\s]?code|credit[_\s]?code|tax[_\s]?id)$", re.IGNORECASE), "USCC"),
    (re.compile(r"^(ssn|us[_\s]?ssn|social[_\s]?security[_\s]?number)$", re.IGNORECASE), "SSN"),
]

NON_SECRET_FIELD_NAMES = {
    "tokens", "max_tokens", "min_tokens", "total_tokens", "prompt_tokens",
    "completion_tokens", "input_tokens", "output_tokens", "estimated_tokens",
    "cached_tokens", "reasoning_tokens", "token_count", "token_limit",
    "token_budget", "token_usage", "tokenizer", "token_type",
    "secret_enabled", "has_password", "is_secret", "password_required",
    "password_policy", "password_min_length", "password_max_length",
    "key_id", "public_key", "pubkey", "ssh_public_key",
}
NON_SECRET_FIELD_SUFFIXES = (
    "_token_count", "_tokens_count", "_max_tokens", "_min_tokens",
    "_token_limit", "_policy", "_min_length", "_max_length",
    "_required", "_enabled", "_disabled", "_expired",
    "_algorithm", "_expires_at", "_expires_in", "_ttl",
)
EXACT_SECRET_FIELD_NAMES = {
    "password", "passwd", "pwd", "passphrase", "passcode", "secret",
    "api_key", "apikey", "secret_key", "private_key", "access_key",
    "secret_access_key", "encryption_key", "signing_key", "master_key",
    "auth_key", "client_secret", "app_secret", "jwt_secret",
    "webhook_secret", "signing_secret", "shared_secret", "consumer_secret",
    "mfa_secret", "totp_secret", "token", "access_token", "refresh_token",
    "id_token", "auth_token", "bearer_token", "session_token", "api_token",
    "bot_token", "csrf_token", "oauth_token", "webhook_token",
    "personal_access_token", "pat", "authorization", "proxy_authorization",
    "auth_header", "x_api_key", "credential", "credentials",
    "connection_string", "conn_str", "conn_string", "dsn",
    "database_url", "db_url", "redis_url", "mongo_url", "mongodb_url",
    "amqp_url", "pin", "pin_code", "otp", "otp_code", "totp",
    "verification_code", "verify_code", "security_code", "cvv", "cvc",
}
SECRET_FIELD_SUFFIXES = (
    "_password", "_passwd", "_pwd", "_passphrase", "_passcode", "_secret",
    "_api_key", "_apikey", "_secret_key", "_private_key", "_access_key",
    "_encryption_key", "_signing_key", "_master_key", "_auth_key",
    "_token", "_pat", "_credentials", "_credential",
    "_connection_string", "_dsn", "_otp", "_pin",
)
CN_SECRET_FIELD_RE = re.compile(r"(?:密码|口令|密钥|私钥|访问令牌|接口令牌|安全令牌|验证码|安全码)$")
CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
ENV_ASSIGN_RE = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.\-]*)(\s*=\s*)(.*)$")


def _normalize_field_identifier(raw_name: str) -> str:
    cleaned = raw_name.strip().strip("\"'")
    if not cleaned:
        return ""
    s = CAMEL_BOUNDARY_RE.sub(r"\1_\2", cleaned)
    s = re.sub(r"[\s\-\./]+", "_", s)
    return re.sub(r"_+", "_", s).strip("_").lower()


def classify_sensitive_field_name(field_name: str, mode: str = "pii") -> Optional[str]:
    """Shared structured field/column classifier for JSON, CSV, and .env."""
    if not isinstance(field_name, str):
        return None
    raw_clean = field_name.strip().strip("\"'")
    if not raw_clean:
        return None
    norm = _normalize_field_identifier(raw_clean)

    # 1. Secret / credential fields (active in both secrets_only and pii modes)
    if norm not in NON_SECRET_FIELD_NAMES and not norm.endswith(NON_SECRET_FIELD_SUFFIXES):
        if (
            norm in EXACT_SECRET_FIELD_NAMES
            or norm.endswith(SECRET_FIELD_SUFFIXES)
            or CN_SECRET_FIELD_RE.search(raw_clean) is not None
        ):
            return "SECRET"

    if mode == "secrets_only":
        return None

    # 2. PII fields (active only when mode != 'secrets_only')
    for candidate in (raw_clean, norm):
        if not candidate:
            continue
        for pat, cat in CSV_ENTITY_COLUMNS:
            if pat.match(candidate):
                return cat
    return None


def classify_file_extension(path: Path) -> str:
    """Resolve logical file extension, supporting dotfiles such as '.env' and '.env.redacted'."""
    raw_ext = path.suffix.lower()
    if raw_ext in (UNSUPPORTED_BINARY_EXTENSIONS.keys() | DOCX_EXTENSIONS | XLSX_EXTENSIONS | CSV_EXTENSIONS | JSON_EXTENSIONS):
        return raw_ext
    low_name = path.name.lower()
    if low_name == ".env" or low_name.startswith(".env.") or raw_ext == ".env":
        return ".env"
    return raw_ext

# Contextual label-value patterns in Chinese & English documents
LABEL_PATTERNS: List[Tuple[str, re.Pattern]] = [
    (
        "COMPANY",
        re.compile(
            r"(?:甲方|乙方|丙方|用人单位|委托方|受托方|出租方|承租方|公司名称|单位名称|开户单位)\s*(?:[（(][^）)]{1,12}[）)])?\s*[:：]\s*"
            r"([\u4e00-\u9fa5A-Za-z0-9·()（）&.\- ]{2,45}?(?:有限责任公司|股份有限公司|有限公司|合伙企业|事务所|研究院|医院|集团|学校|Inc\.|LLC|Ltd\.|Corp\.|Co\.,?\s*Ltd\.))"
        ),
    ),
    (
        "PERSON",
        re.compile(
            r"(?:姓名|员工姓名|联系人|法定代表人|授权代表|经办人|收件人|签字人|签章人|甲方代表|乙方代表|员工)\s*[:：]\s*"
            r"([\u4e00-\u9fa5·]{2,6})(?=$|[\s,，。；;）)\]|])"
        ),
    ),
    (
        "PERSON",
        re.compile(
            r"(?:Full\s+Name|Employee\s+Name|Contact\s+Person|Prepared\s+by|Recipient|Signer|Name)\s*[:：]\s*"
            r"([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})(?=$|[\s,;)\]|.])"
        ),
    ),
    (
        "ADDRESS",
        re.compile(
            r"(?:住址|住所|家庭住址|通讯地址|联系地址|收货地址|注册地址|办公地址|地址)\s*[:：]\s*"
            r"([\u4e00-\u9fa5A-Za-z0-9#\-\s]{6,60}?)(?=$|[\r\n；;。|])"
        ),
    ),
    (
        "ADDRESS",
        re.compile(
            r"(?:Mailing\s+Address|Home\s+Address|Street\s+Address|Address)\s*[:：]\s*"
            r"([A-Za-z0-9#.,\-\s]{8,70}?)(?=$|[\r\n;|])"
        ),
    ),
]

# Standalone Chinese & English company names
CN_COMPANY_RE = re.compile(
    r"(?<![\u4e00-\u9fa5A-Za-z0-9])"
    r"([\u4e00-\u9fa5]{2,18}(?:科技|信息|网络|电子|贸易|咨询|实业|文化|传媒|医疗|生物|软件|数据|智能|金融|资产|投资|建设|工程|管理|服务|商贸|制造|物流|供应链|汽车|能源|环保|农业|教育|食品|医药|精密|机电|新材料|化工|控股)?(?:有限责任公司|股份有限公司|有限公司|合伙企业(?:[（(]有限合伙[）)])?))"
)
EN_COMPANY_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z][A-Za-z0-9&\-]+(?:\s+[A-Z][A-Za-z0-9&\-]+){0,4}\s+(?:Inc\.|LLC|Ltd\.|Corp\.|Corporation|Co\.,\s*Ltd\.))(?=$|[\s,;/|）)\"'<>。；])"
)

# Structured PII & Secret regexes
SECRET_PATTERNS: List[re.Pattern] = [
    re.compile(r"(?i)\b(?:pin|otp|verification[_ -]?code)\s*[:=]\s*['\"]?(\d{4,12})\b"),
    re.compile(r"(?:密码|口令|验证码)\s*[:：=]\s*['\"]?([^\s'\"\[\],;；]{1,80})"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,4096}?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,})\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:[^@\s/]+@[^\s'\"`<>]+", re.IGNORECASE),
    re.compile(r"(?i)(?:Bearer\s+)([A-Za-z0-9\-._~+/]{24,}=*)"),
    re.compile(r"(?i)(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9_]*_)?(?:api[_\-]?key|access[_\-]?token|refresh[_\-]?token|auth[_\-]?token|secret[_\-]?key|client[_\-]?secret|jwt[_\-]?secret|app[_\-]?secret|private[_\-]?key|password|passwd|pwd|passphrase)['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9!@#$%^&*_\-+=/.]{8,})['\"]?"),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
CN_ID_RE = re.compile(r"(?<![0-9A-Za-z])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![0-9A-Za-z])")
USCC_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10})(?![0-9A-Za-z])")
CN_MOBILE_RE = re.compile(r"(?<![0-9])((?:\+?86[-\s]?)?1[3-9]\d[-\s]?\d{4}[-\s]?\d{4})(?![0-9])")
CN_LANDLINE_RE = re.compile(r"(?<![0-9])(0\d{2,3}-\d{7,8})(?![0-9])")
INTL_PHONE_RE = re.compile(r"(?<![0-9])(\+(?!86\b)\d{1,3}[-\s]\(?\d{2,4}\)?[-\s]\d{3,4}[-\s]\d{3,4})(?![0-9])")
BANK_CARD_RE = re.compile(r"(?<![0-9])((?:\d{4}[-\s]?){3}\d{4,7}|\d{16,19})(?![0-9])")
SSN_RE = re.compile(r"(?<![0-9])(\d{3}-\d{2}-\d{4})(?![0-9])")
IPV4_RE = re.compile(r"(?<![0-9.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![0-9.])")
CN_PLATE_RE = re.compile(
    r"(?<![\u4e00-\u9fa5A-Za-z0-9])([京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-HJ-NP-Z][·\-\s]?[A-HJ-NP-Z0-9]{4,5}[A-HJ-NP-Z0-9挂学警港澳])(?![A-Za-z0-9])"
)

SAFE_LOOPBACK_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_now_iso() -> str:
    return datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def validate_cn_id_card(value: str) -> bool:
    """Validate 18-digit Chinese Resident ID Card per GB 11643-1999."""
    s = value.strip().upper()
    if len(s) != 18 or not s[:17].isdigit() or s[17] not in "0123456789X":
        return False
    # Check plausible calendar date
    try:
        datetime.date(int(s[6:10]), int(s[10:12]), int(s[12:14]))
    except ValueError:
        return False
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_map = "10X98765432"
    total = sum(int(s[i]) * weights[i] for i in range(17))
    return check_map[total % 11] == s[17]


def validate_uscc(value: str) -> bool:
    """Validate 18-char Chinese Unified Social Credit Code per GB 32100-2015."""
    s = value.strip().upper()
    alphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"
    if len(s) != 18 or any(ch not in alphabet for ch in s):
        return False
    if s[0] not in "159Y":
        return False
    weights = [1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28]
    total = sum(alphabet.index(s[i]) * weights[i] for i in range(17))
    expected = (31 - (total % 31)) % 31
    return alphabet[expected] == s[17]


def validate_luhn(digits_or_spaced: str) -> bool:
    """Validate bank / credit card number via ISO/IEC 7812 BIN prefix + Luhn checksum."""
    digits = re.sub(r"[\s\-]", "", digits_or_spaced)
    if not digits.isdigit() or not (15 <= len(digits) <= 19):
        return False
    # Reject trivial repeating digits like 0000... or 1111...
    if len(set(digits)) <= 2:
        return False
    # Check standard ISO/IEC 7812 payment network prefixes (reduces false positives on date-based order IDs like 2026...)
    p2 = int(digits[:2])
    p4 = int(digits[:4])
    valid_bin = (
        digits.startswith("62")                       # China UnionPay (16-19)
        or digits.startswith("4")                     # Visa (16/19)
        or (51 <= p2 <= 55)                           # Mastercard (16)
        or (2221 <= p4 <= 2720)                       # Mastercard 2-series (16)
        or digits.startswith(("6011", "65"))          # Discover
        or (644 <= int(digits[:3]) <= 649)            # Discover
        or (3528 <= p4 <= 3589)                       # JCB
        or (len(digits) == 15 and digits.startswith(("34", "37")))  # Amex
    )
    if not valid_bin:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def validate_us_ssn(value: str) -> bool:
    parts = value.split("-")
    if len(parts) != 3:
        return False
    a, b, c = parts
    if a in {"000", "666"} or a.startswith("9") or b == "00" or c == "0000":
        return False
    return True


def mask_preview(raw: str, category: str) -> str:
    """No value fragments, domains, or suffixes are exposed in a report."""
    return "***"


def detect_text_encoding(raw_bytes: bytes) -> str:
    """Detect UTF-8-SIG, UTF-8, or Chinese GB18030/GBK without third-party chardet."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    for enc in ("utf-8", "gb18030", "gbk"):
        try:
            raw_bytes.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    raise ValueError("Unrecognized or damaged text encoding; refusing lossy replacement.")


class RedactionVault:
    """Local-only bidirectional mapping store between raw values and [[CATEGORY_NN]] tokens."""

    def __init__(self, vault_path: Optional[Path] = None) -> None:
        self.vault_path = vault_path
        self.namespace = "S" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(16))
        self.created_at_utc: str = utc_now_iso()
        self.value_to_token: Dict[str, str] = {}
        self.token_to_value: Dict[str, str] = {}
        self.token_to_category: Dict[str, str] = {}
        self.category_counters: Dict[str, int] = {}
        self.file_records: List[Dict[str, Any]] = []

    def get_or_create_token(self, raw_value: str, category: str) -> str:
        clean = raw_value.strip()
        if not clean:
            return raw_value
        # Literal source placeholders are encoded into the current session, never reused.
        if FUZZY_PLACEHOLDER_RE.fullmatch(clean):
            category = "LITERAL"
        existing = self.value_to_token.get(clean)
        if existing:
            return existing
        cat = re.sub(r"[^A-Z_]", "_", category.upper()).strip("_") or "CUSTOM"
        count = self.category_counters.get(cat, 0) + 1
        self.category_counters[cat] = count
        token = f"[[{self.namespace}_{cat}_{count:02d}]]"
        self.value_to_token[clean] = token
        self.token_to_value[token] = clean
        self.token_to_category[token] = cat
        return token

    def add_custom_terms(self, terms: Sequence[Tuple[str, str]]) -> None:
        for raw, cat in terms:
            if raw and raw.strip():
                self.get_or_create_token(raw.strip(), cat)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "namespace": self.namespace,
            "LOCAL_ONLY_DO_NOT_SHARE": True,
            "warning": "Contains raw sensitive values. Keep strictly local; NEVER upload to an LLM or commit to Git.",
            "created_at_utc": self.created_at_utc,
            "updated_at_utc": utc_now_iso(),
            "category_counters": self.category_counters,
            "entries": [
                {
                    "token": token,
                    "category": self.token_to_category[token],
                    "raw_value": self.token_to_value[token],
                    "masked_preview": mask_preview(self.token_to_value[token], self.token_to_category[token]),
                }
                for token in sorted(self.token_to_value.keys())
            ],
            "files": self.file_records,
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as fh:
            fh.write(json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n")
        self.vault_path = path

    @classmethod
    def load(cls, path: Path) -> "RedactionVault":
        if not path.is_file():
            raise FileNotFoundError(f"Vault file not found: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("Unsupported vault version; retain the original vault and its matching engine.")
        namespace = data.get("namespace", "")
        if not re.fullmatch(r"S[A-Z]{16}", namespace):
            raise ValueError("Invalid vault identity.")
        vault = cls(vault_path=path)
        vault.namespace = namespace
        vault.created_at_utc = str(data.get("created_at_utc", utc_now_iso()))
        vault.category_counters = {k: int(v) for k, v in data.get("category_counters", {}).items()}
        vault.file_records = list(data.get("files", []))
        for item in data["entries"]:
            tok, cat, val = item["token"], item["category"], item["raw_value"]
            match = re.fullmatch(r"\[\[" + namespace + r"_([A-Z_]+)_(\d{2,})\]\]", tok)
            if (not match or cat != match[1] or not isinstance(val, str) or not val
                    or tok in vault.token_to_value or val in vault.value_to_token
                    or vault.category_counters.get(cat, 0) < int(match[2])):
                raise ValueError("Invalid vault mapping.")
            vault.token_to_value[tok] = val
            vault.value_to_token[val] = tok
            vault.token_to_category[tok] = cat
        return vault


def find_entities_in_text(
    text: str,
    mode: str = "pii",
    strict: bool = False,
) -> List[Tuple[str, str]]:
    """Detect sensitive entities in text and return list of (raw_value, category)."""
    found: List[Tuple[str, str]] = []
    if not text:
        return found

    # 1. Secrets & credentials (always enabled in secrets_only / pii / strict)
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            val = m.group(1) if m.lastindex else m.group(0)
            if val and not PLACEHOLDER_RE.fullmatch(val.strip()):
                found.append((val.strip(), "SECRET"))

    if mode == "secrets_only":
        return found

    # 2. Structured PII with strict mathematical validation
    for m in EMAIL_RE.finditer(text):
        found.append((m.group(0), "EMAIL"))

    for m in CN_ID_RE.finditer(text):
        val = m.group(1)
        if validate_cn_id_card(val):
            found.append((val, "ID_CARD"))

    for m in USCC_RE.finditer(text):
        val = m.group(1)
        if validate_uscc(val):
            found.append((val, "USCC"))

    for m in CN_MOBILE_RE.finditer(text):
        found.append((m.group(1), "PHONE"))

    for m in CN_LANDLINE_RE.finditer(text):
        found.append((m.group(1), "PHONE"))

    for m in INTL_PHONE_RE.finditer(text):
        found.append((m.group(1), "PHONE"))

    for m in BANK_CARD_RE.finditer(text):
        val = m.group(1)
        digits = re.sub(r"[\s\-]", "", val)
        # Skip if already validated as an 18-digit Chinese ID card
        if len(digits) == 18 and validate_cn_id_card(digits):
            continue
        if validate_luhn(val):
            found.append((val, "BANK_CARD"))

    for m in SSN_RE.finditer(text):
        val = m.group(1)
        if validate_us_ssn(val):
            found.append((val, "SSN"))

    for m in CN_PLATE_RE.finditer(text):
        found.append((m.group(1), "PLATE"))

    for m in IPV4_RE.finditer(text):
        val = m.group(1)
        if strict or val not in SAFE_LOOPBACK_IPS:
            found.append((val, "IP_ADDR"))

    # 3. Contextual labeled fields (Name / Person / Address / Company)
    for cat, pat in LABEL_PATTERNS:
        for m in pat.finditer(text):
            val = m.group(1).strip()
            if len(val) >= 2 and not PLACEHOLDER_RE.search(val):
                found.append((val, cat))

    # 4. Standalone company names
    for m in CN_COMPANY_RE.finditer(text):
        val = m.group(1).strip()
        if len(val) >= 4 and not PLACEHOLDER_RE.search(val):
            found.append((val, "COMPANY"))

    for m in EN_COMPANY_RE.finditer(text):
        val = m.group(1).strip()
        if len(val) >= 5 and not PLACEHOLDER_RE.search(val):
            found.append((val, "COMPANY"))

    return found


def _boundary_escaped_value(raw: str) -> str:
    """Escape a vault literal with ASCII alphanumeric boundaries so short names (e.g. 'Ann') never match 'Annual'."""
    esc = re.escape(raw)
    if raw[0].isascii() and raw[0].isalnum():
        esc = r"(?<![A-Za-z0-9])" + esc
    if raw[-1].isascii() and raw[-1].isalnum():
        esc = esc + r"(?![A-Za-z0-9])"
    return esc


def _value_present_in_text(raw: str, text: str) -> bool:
    if not raw or raw not in text:
        return False
    return re.search(_boundary_escaped_value(raw), text) is not None


def apply_redaction_to_text(
    text: str,
    vault: RedactionVault,
    mode: str = "pii",
    strict: bool = False,
) -> Tuple[str, Dict[str, int]]:
    """Detect entities, register in vault, and replace longest-match-first with word-boundary safety."""
    if not text:
        return text, {}

    for literal in FUZZY_PLACEHOLDER_RE.finditer(text):
        vault.get_or_create_token(literal.group(0), "LITERAL")
    # Discover new entities in this text
    for raw_val, cat in find_entities_in_text(text, mode=mode, strict=strict):
        vault.get_or_create_token(raw_val, cat)

    if not vault.value_to_token:
        return text, {}

    # Longest-match-first replacement prevents substring collisions
    ordered_values = sorted(vault.value_to_token.keys(), key=len, reverse=True)
    # Filter to values actually present in text for speed
    present = [v for v in ordered_values if v and v in text]
    if not present:
        return text, {}

    pattern = re.compile("|".join(_boundary_escaped_value(v) for v in present))
    hit_counts: Dict[str, int] = {}

    def _sub(match: re.Match) -> str:
        raw = match.group(0)
        tok = vault.value_to_token[raw]
        cat = vault.token_to_category[tok]
        hit_counts[cat] = hit_counts.get(cat, 0) + 1
        return tok

    redacted = pattern.sub(_sub, text)
    return redacted, hit_counts


def apply_restore_to_text(
    text: str,
    vault: RedactionVault,
    fix_mangled: bool = False,
) -> Tuple[str, Dict[str, Any]]:
    """Restore [[CATEGORY_NN]] placeholders back to real values and audit placeholder health."""
    restored_counts: Dict[str, int] = {}
    unknown_tokens: List[str] = []
    mangled_tokens: List[Dict[str, str]] = []
    normalized_upper_map = {
        tok.strip("[]").upper(): tok for tok in vault.token_to_value.keys()
    }

    working = text

    # 1. Detect mangled placeholder variants (e.g., fullwidth 【COMPANY_01】, single bracket [COMPANY_01], wrong case)
    def _inspect_fuzzy(match: re.Match) -> str:
        full = match.group(0)
        # Already exact valid placeholder syntax [[...]]
        if full.startswith("[[") and full.endswith("]]"):
            inner = full[2:-2]
            if f"[[{inner}]]" in vault.token_to_value:
                return full
        cat_part = match.group(1).upper().strip("_")
        num_part = match.group(2)
        cand_key_padded = f"{cat_part}_{int(num_part):02d}"
        cand_key_raw = f"{cat_part}_{num_part}"
        matched_canonical = normalized_upper_map.get(cand_key_padded) or normalized_upper_map.get(cand_key_raw)
        if matched_canonical and full != matched_canonical:
            mangled_tokens.append({"found": full, "canonical": matched_canonical})
            if fix_mangled:
                return matched_canonical
        elif not matched_canonical and re.match(r"S[A-Z]{16}_", cat_part):
            unknown_tokens.append(f"[[{cat_part}_{int(num_part):02d}]]")
        return full

    working = FUZZY_PLACEHOLDER_RE.sub(_inspect_fuzzy, working)

    # 2. Replace exact [[CATEGORY_NN]] placeholders
    def _sub_exact(match: re.Match) -> str:
        full = match.group(0)
        if full in vault.token_to_value:
            cat = vault.token_to_category[full]
            restored_counts[cat] = restored_counts.get(cat, 0) + 1
            return vault.token_to_value[full]
        unknown_tokens.append(full)
        return full

    restored = PLACEHOLDER_RE.sub(_sub_exact, working)
    # Do not reclassify original literal placeholders restored in the substitution.
    leftover = sorted(set(PLACEHOLDER_RE.findall(PLACEHOLDER_RE.sub(lambda m: "" if m.group(0) in vault.token_to_value else m.group(0), working))))
    return restored, {
        "restored_counts": restored_counts,
        "unknown_tokens": sorted(set(unknown_tokens)),
        "mangled_tokens": mangled_tokens,
        "leftover_placeholders": [f"[[{x}]]" for x in leftover],
    }


def residual_audit_text(
    text: str,
    vault: Optional[RedactionVault] = None,
    mode: str = "pii",
    strict: bool = False,
) -> Dict[str, Any]:
    """Second-pass audit verifying zero vault values or detectable PII remain."""
    # Generated placeholders contain a nonce, not the original data.
    inspect_text = PLACEHOLDER_RE.sub("", text)
    leaked_vault_entries: List[Dict[str, str]] = []
    if vault is not None:
        for raw, tok in vault.value_to_token.items():
            if raw and _value_present_in_text(raw, inspect_text):
                cat = vault.token_to_category[tok]
                leaked_vault_entries.append(
                    {"token": tok, "category": cat, "masked_preview": mask_preview(raw, cat)}
                )

    residual_detected: List[Dict[str, str]] = []
    seen = set()
    for raw, cat in find_entities_in_text(text, mode=mode, strict=strict):
        if PLACEHOLDER_RE.search(raw):
            continue
        key = (cat, raw)
        if key not in seen:
            seen.add(key)
            residual_detected.append({"category": cat, "masked_preview": mask_preview(raw, cat)})

    clean = (len(leaked_vault_entries) == 0) and (len(residual_detected) == 0)
    return {
        "clean": clean,
        "leaked_vault_count": len(leaked_vault_entries),
        "leaked_vault_entries": leaked_vault_entries,
        "residual_detected_count": len(residual_detected),
        "residual_detected": residual_detected,
    }


def _merge_residual_audits(
    base_audits: Sequence[Dict[str, Any]],
    structured_hits: Sequence[Tuple[str, str]] = (),
) -> Dict[str, Any]:
    leaked_by_tok: Dict[str, Dict[str, str]] = {}
    residual_entries: List[Dict[str, str]] = []
    seen_struct: Set[Tuple[str, str]] = set()

    for a in base_audits:
        for item in a.get("leaked_vault_entries", []):
            leaked_by_tok.setdefault(item["token"], item)
        residual_entries.extend(a.get("residual_detected", []))

    for raw, cat in structured_hits:
        clean = raw.strip()
        if not clean or PLACEHOLDER_RE.fullmatch(clean):
            continue
        key = (cat, clean)
        if key not in seen_struct:
            seen_struct.add(key)
            residual_entries.append({"category": cat, "masked_preview": mask_preview(clean, cat)})

    leaked_list = list(leaked_by_tok.values())
    clean_flag = (len(leaked_list) == 0) and (len(residual_entries) == 0)
    return {
        "clean": clean_flag,
        "leaked_vault_count": len(leaked_list),
        "leaked_vault_entries": leaked_list,
        "residual_detected_count": len(residual_entries),
        "residual_detected": residual_entries,
    }


def _redact_field_string(
    raw: str,
    category: str,
    vault: RedactionVault,
    hit_totals: Dict[str, int],
) -> str:
    stripped = raw.strip()
    if not stripped or PLACEHOLDER_RE.fullmatch(stripped):
        return raw
    tok = vault.get_or_create_token(stripped, category)
    actual_cat = vault.token_to_category[tok]
    hit_totals[actual_cat] = hit_totals.get(actual_cat, 0) + 1
    start = raw.find(stripped)
    end = start + len(stripped)
    return raw[:start] + tok + raw[end:]


# ---------------------------------------------------------------------------
# Format-specific handlers (CSV, JSON, ENV, DOCX, XLSX, Plain Text)
# ---------------------------------------------------------------------------

def classify_csv_columns(headers: Sequence[str], mode: str = "pii") -> Dict[int, str]:
    """Identify sensitive CSV columns using the shared field classification rules."""
    col_categories: Dict[int, str] = {}
    for idx, header in enumerate(headers):
        cat = classify_sensitive_field_name(header, mode=mode)
        if cat is not None:
            col_categories[idx] = cat
    return col_categories


def seed_vault_from_csv(path: Path, vault: RedactionVault, mode: str = "pii") -> Tuple[str, List[str]]:
    """Pre-scan CSV columns matching sensitive headers to seed cross-file entity vault."""
    try:
        raw_bytes = path.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        text = raw_bytes.decode(enc, errors="strict")
        delim = "\t" if path.suffix.lower() == ".tsv" else ","
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim, strict=True))
    except (ValueError, UnicodeDecodeError, csv.Error):
        return "unknown", []
    seeded_cols: List[str] = []
    if not rows:
        return enc, seeded_cols
    headers = [h.strip() for h in rows[0]]
    col_categories = classify_csv_columns(headers, mode=mode)
    for idx, cat in sorted(col_categories.items()):
        seeded_cols.append(f"{headers[idx]}->{cat}")
    for row in rows[1:]:
        for idx, cat in col_categories.items():
            if idx < len(row):
                cell = row[idx].strip()
                if len(cell) >= 1 and not PLACEHOLDER_RE.fullmatch(cell):
                    vault.get_or_create_token(cell, cat)
    return enc, seeded_cols


def audit_csv_file(
    src: Path,
    vault: Optional[RedactionVault],
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    """Audit CSV using the same sensitive column rules as redaction without generating a vault."""
    try:
        raw_bytes = src.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        text = raw_bytes.decode(enc, errors="strict")
        delim = "\t" if src.suffix.lower() == ".tsv" else ","
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim, strict=True))
    except (ValueError, UnicodeDecodeError, csv.Error):
        return {
            "unverified": True,
            "reason_code": "CSV_PARSE_ERROR",
            "reason": "CSV encoding or syntax could not be parsed cleanly.",
        }

    cell_audits: List[Dict[str, Any]] = []
    structured_hits: List[Tuple[str, str]] = []
    col_categories = classify_csv_columns([h.strip() for h in rows[0]], mode=mode) if rows else {}

    for r_idx, row in enumerate(rows):
        for c_idx, cell in enumerate(row):
            if cell:
                cell_audits.append(residual_audit_text(cell, vault=vault, mode=mode, strict=strict))
            if r_idx >= 1 and c_idx in col_categories:
                stripped = cell.strip()
                if stripped and not PLACEHOLDER_RE.fullmatch(stripped):
                    structured_hits.append((stripped, col_categories[c_idx]))

    return {"residual_audit": _merge_residual_audits(cell_audits, structured_hits)}


def redact_csv_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    try:
        raw_bytes = src.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        text = raw_bytes.decode(enc, errors="strict")
        delim = "\t" if src.suffix.lower() == ".tsv" else ","
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim, strict=True))
    except (ValueError, UnicodeDecodeError, csv.Error):
        return {
            "unverified": True,
            "reason_code": "CSV_PARSE_ERROR",
            "reason": "CSV encoding or syntax could not be parsed cleanly.",
        }

    col_categories = classify_csv_columns([h.strip() for h in rows[0]], mode=mode) if rows else {}
    hit_totals: Dict[str, int] = {}
    out_rows: List[List[str]] = []

    for r_idx, row in enumerate(rows):
        new_row: List[str] = []
        for c_idx, cell in enumerate(row):
            if r_idx >= 1 and c_idx in col_categories and cell.strip():
                red_cell = _redact_field_string(cell, col_categories[c_idx], vault, hit_totals)
            else:
                red_cell, hits = apply_redaction_to_text(cell, vault, mode=mode, strict=strict)
                for k, v in hits.items():
                    hit_totals[k] = hit_totals.get(k, 0) + v
            new_row.append(red_cell)
        out_rows.append(new_row)

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delim, lineterminator="\r\n")
    writer.writerows(out_rows)
    out_text = buf.getvalue()
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out_text.encode("utf-8"))
    audit_info = audit_csv_file(dst, vault=vault, mode=mode, strict=strict)
    if audit_info.get("unverified"):
        return audit_info
    return {
        "encoding_detected": enc,
        "output_encoding": "utf-8",
        "rows": len(rows),
        "hits": hit_totals,
        "warnings": [],
        "residual_audit": audit_info["residual_audit"],
    }


def _collect_json_sensitive_values(
    node: Any,
    mode: str,
    strict: bool,
    inherited_cat: Optional[str] = None,
) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Walk parsed JSON AST and return (structured_field_hits, all_strings_for_text_scan)."""
    structured_hits: List[Tuple[str, str]] = []
    all_strings: List[str] = []

    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            all_strings.append(key_str)
            cat = classify_sensitive_field_name(key_str, mode=mode)
            sub_hits, sub_strings = _collect_json_sensitive_values(v, mode, strict, inherited_cat=cat)
            structured_hits.extend(sub_hits)
            all_strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_hits, sub_strings = _collect_json_sensitive_values(item, mode, strict, inherited_cat=inherited_cat)
            structured_hits.extend(sub_hits)
            all_strings.extend(sub_strings)
    elif isinstance(node, str):
        all_strings.append(node)
        if inherited_cat is not None:
            stripped = node.strip()
            if stripped and not PLACEHOLDER_RE.fullmatch(stripped):
                structured_hits.append((stripped, inherited_cat))
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        if inherited_cat in {"SECRET", "ID_CARD", "PHONE", "BANK_CARD", "SSN"}:
            structured_hits.append((str(node), inherited_cat))

    return structured_hits, all_strings


def seed_vault_from_json(path: Path, vault: RedactionVault, mode: str = "pii", strict: bool = False) -> None:
    """Pre-seed structured sensitive fields from valid JSON inputs before cross-file redaction."""
    try:
        raw_bytes = path.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        parsed = json.loads(raw_bytes.decode(enc, errors="strict"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return
    structured_hits, _ = _collect_json_sensitive_values(parsed, mode=mode, strict=strict)
    for raw_val, cat in structured_hits:
        vault.get_or_create_token(raw_val, cat)


def audit_json_file(
    src: Path,
    vault: Optional[RedactionVault],
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    """Audit JSON structurally using the exact same field rules as redaction."""
    try:
        raw_bytes = src.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        text = raw_bytes.decode(enc, errors="strict")
    except (ValueError, UnicodeDecodeError):
        return {
            "unverified": True,
            "reason_code": "JSON_PARSE_ERROR",
            "reason": "JSON file text encoding could not be decoded cleanly.",
        }
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return {
            "unverified": True,
            "reason_code": "JSON_PARSE_ERROR",
            "reason": f"JSON parse failed at line {exc.lineno}, column {exc.colno}.",
        }

    structured_hits, all_strings = _collect_json_sensitive_values(parsed, mode=mode, strict=strict)
    leaf_audits = [residual_audit_text(s, vault=vault, mode=mode, strict=strict) for s in all_strings if s]
    return {"residual_audit": _merge_residual_audits(leaf_audits, structured_hits)}


def redact_json_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    try:
        raw_bytes = src.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        text = raw_bytes.decode(enc, errors="strict")
    except (ValueError, UnicodeDecodeError):
        return {
            "unverified": True,
            "reason_code": "JSON_PARSE_ERROR",
            "reason": "JSON file text encoding could not be decoded cleanly.",
        }
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return {
            "unverified": True,
            "reason_code": "JSON_PARSE_ERROR",
            "reason": f"JSON parse failed at line {exc.lineno}, column {exc.colno}.",
        }

    # Pass 1: Discover all structured field values & inline entities across the whole JSON tree
    structured_hits, all_strings = _collect_json_sensitive_values(parsed, mode=mode, strict=strict)
    for s in all_strings:
        for literal in FUZZY_PLACEHOLDER_RE.finditer(s):
            vault.get_or_create_token(literal.group(0), "LITERAL")
    for raw_val, cat in structured_hits:
        vault.get_or_create_token(raw_val, cat)
    for s in all_strings:
        for raw_val, cat in find_entities_in_text(s, mode=mode, strict=strict):
            vault.get_or_create_token(raw_val, cat)

    hit_totals: Dict[str, int] = {}

    def _transform_node(node: Any, inherited_cat: Optional[str] = None) -> Any:
        if isinstance(node, dict):
            new_dict: Dict[str, Any] = {}
            for k, v in node.items():
                key_str = str(k)
                red_key, k_hits = apply_redaction_to_text(key_str, vault, mode=mode, strict=strict)
                for hk, hv in k_hits.items():
                    hit_totals[hk] = hit_totals.get(hk, 0) + hv
                cat = classify_sensitive_field_name(key_str, mode=mode)
                new_dict[red_key] = _transform_node(v, inherited_cat=cat)
            return new_dict
        if isinstance(node, list):
            return [_transform_node(item, inherited_cat=inherited_cat) for item in node]
        if isinstance(node, str):
            if inherited_cat is not None and node.strip():
                return _redact_field_string(node, inherited_cat, vault, hit_totals)
            red_val, v_hits = apply_redaction_to_text(node, vault, mode=mode, strict=strict)
            for hk, hv in v_hits.items():
                hit_totals[hk] = hit_totals.get(hk, 0) + hv
            return red_val
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            if inherited_cat in {"SECRET", "ID_CARD", "PHONE", "BANK_CARD", "SSN"}:
                return _redact_field_string(str(node), inherited_cat, vault, hit_totals)
        return node

    redacted_obj = _transform_node(parsed)
    out_text = json.dumps(redacted_obj, ensure_ascii=False, indent=2) + "\n"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out_text.encode("utf-8"))
    audit_info = audit_json_file(dst, vault=vault, mode=mode, strict=strict)
    if audit_info.get("unverified"):
        return audit_info
    return {
        "encoding_detected": enc,
        "output_encoding": "utf-8",
        "hits": hit_totals,
        "warnings": [],
        "residual_audit": audit_info["residual_audit"],
    }


def restore_json_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    fix_mangled: bool,
) -> Dict[str, Any]:
    try:
        raw_bytes = src.read_bytes()
        enc = detect_text_encoding(raw_bytes)
        text = raw_bytes.decode(enc, errors="strict")
        parsed = json.loads(text)
    except (ValueError, UnicodeDecodeError):
        return {"unverified": True, "reason_code": "JSON_PARSE_ERROR", "reason": "Invalid JSON encoding."}
    except json.JSONDecodeError as exc:
        return {
            "unverified": True,
            "reason_code": "JSON_PARSE_ERROR",
            "reason": f"JSON parse failed at line {exc.lineno}, column {exc.colno}.",
        }

    agg_counts: Dict[str, int] = {}
    agg_unknown: Set[str] = set()
    agg_mangled: List[Dict[str, str]] = []
    agg_leftover: Set[str] = set()

    def _restore_str(s: str) -> str:
        restored, st = apply_restore_to_text(s, vault, fix_mangled=fix_mangled)
        for k, n in st["restored_counts"].items():
            agg_counts[k] = agg_counts.get(k, 0) + n
        agg_unknown.update(st["unknown_tokens"])
        agg_mangled.extend(st["mangled_tokens"])
        agg_leftover.update(st["leftover_placeholders"])
        return restored

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            return {_restore_str(str(k)): _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, str):
            return _restore_str(node)
        return node

    restored_obj = _walk(parsed)
    out_text = json.dumps(restored_obj, ensure_ascii=False, indent=2) + "\n"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out_text.encode("utf-8"))
    return {
        "restored_counts": agg_counts,
        "unknown_tokens": sorted(agg_unknown),
        "mangled_tokens": agg_mangled,
        "leftover_placeholders": sorted(agg_leftover),
    }


def _split_env_rhs(rhs: str) -> Tuple[str, str, str]:
    """Split a .env value right-hand side into (prefix_quote, inner_value, suffix_quote_and_comment)."""
    stripped_r = rhs.rstrip()
    trailing_ws = rhs[len(stripped_r):]
    if len(stripped_r) >= 2 and stripped_r[0] in {"\"", "'"} and stripped_r[-1] == stripped_r[0]:
        q = stripped_r[0]
        return q, stripped_r[1:-1], q + trailing_ws
    if " #" in rhs:
        idx = rhs.index(" #")
        return "", rhs[:idx], rhs[idx:]
    return "", rhs, ""


def audit_env_file(
    src: Path,
    vault: Optional[RedactionVault],
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    raw_bytes = src.read_bytes()
    enc = detect_text_encoding(raw_bytes)
    text = raw_bytes.decode(enc, errors="strict")
    structured_hits: List[Tuple[str, str]] = []
    for line in text.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        m = ENV_ASSIGN_RE.match(line)
        if not m:
            continue
        key = m.group(2)
        _, inner_val, _ = _split_env_rhs(m.group(4))
        cat = classify_sensitive_field_name(key, mode=mode)
        if cat is not None:
            clean_val = inner_val.strip()
            if clean_val and not PLACEHOLDER_RE.fullmatch(clean_val):
                structured_hits.append((clean_val, cat))
    base_audit = residual_audit_text(text, vault=vault, mode=mode, strict=strict)
    return {"residual_audit": _merge_residual_audits([base_audit], structured_hits)}


def redact_env_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    raw_bytes = src.read_bytes()
    enc = detect_text_encoding(raw_bytes)
    text = raw_bytes.decode(enc, errors="strict")

    # Pass 1: Pre-register structured .env values and free-text entities
    for line in text.splitlines():
        for literal in FUZZY_PLACEHOLDER_RE.finditer(line):
            vault.get_or_create_token(literal.group(0), "LITERAL")
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue
        m = ENV_ASSIGN_RE.match(line)
        if m:
            cat = classify_sensitive_field_name(m.group(2), mode=mode)
            _, inner_val, _ = _split_env_rhs(m.group(4))
            if cat is not None and inner_val.strip() and not PLACEHOLDER_RE.fullmatch(inner_val.strip()):
                vault.get_or_create_token(inner_val.strip(), cat)
    for raw_val, cat in find_entities_in_text(text, mode=mode, strict=strict):
        vault.get_or_create_token(raw_val, cat)

    hit_totals: Dict[str, int] = {}
    out_chunks: List[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        trimmed = body.strip()
        m = ENV_ASSIGN_RE.match(body) if (trimmed and not trimmed.startswith("#")) else None
        if m:
            prefix, key, eq_sep, rhs = m.group(1), m.group(2), m.group(3), m.group(4)
            cat = classify_sensitive_field_name(key, mode=mode)
            q_open, inner_val, suffix_tail = _split_env_rhs(rhs)
            if cat is not None and inner_val.strip():
                red_inner = _redact_field_string(inner_val, cat, vault, hit_totals)
            else:
                red_inner, hits = apply_redaction_to_text(inner_val, vault, mode=mode, strict=strict)
                for hk, hv in hits.items():
                    hit_totals[hk] = hit_totals.get(hk, 0) + hv
            if suffix_tail.startswith(" #"):
                red_tail, thits = apply_redaction_to_text(suffix_tail, vault, mode=mode, strict=strict)
                for hk, hv in thits.items():
                    hit_totals[hk] = hit_totals.get(hk, 0) + hv
                suffix_tail = red_tail
            out_chunks.append(f"{prefix}{key}{eq_sep}{q_open}{red_inner}{suffix_tail}{eol}")
        else:
            red_body, hits = apply_redaction_to_text(body, vault, mode=mode, strict=strict)
            for hk, hv in hits.items():
                hit_totals[hk] = hit_totals.get(hk, 0) + hv
            out_chunks.append(f"{red_body}{eol}")

    out_text = "".join(out_chunks)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out_text.encode("utf-8"))
    audit_info = audit_env_file(dst, vault=vault, mode=mode, strict=strict)
    return {
        "encoding_detected": enc,
        "output_encoding": "utf-8",
        "hits": hit_totals,
        "warnings": [],
        "residual_audit": audit_info["residual_audit"],
    }


def restore_csv_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    fix_mangled: bool,
) -> Dict[str, Any]:
    raw_bytes = src.read_bytes()
    enc = detect_text_encoding(raw_bytes)
    text = raw_bytes.decode(enc, errors="strict")
    delim = "\t" if src.suffix.lower() == ".tsv" else ","
    rows = csv.reader(io.StringIO(text, newline=""), delimiter=delim, strict=True)
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, delimiter=delim, lineterminator="\r\n")
    stats = {"restored_counts": {}, "unknown_tokens": [], "mangled_tokens": [], "leftover_placeholders": []}
    for row in rows:
        values = []
        for field in row:
            restored, st = apply_restore_to_text(field, vault, fix_mangled=fix_mangled)
            values.append(restored)
            for key, n in st["restored_counts"].items():
                stats["restored_counts"][key] = stats["restored_counts"].get(key, 0) + n
            for key in ("unknown_tokens", "mangled_tokens", "leftover_placeholders"):
                stats[key].extend(st[key])
        writer.writerow(values)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(buf.getvalue().encode("utf-8"))
    return stats


def _local_tag(tag: str) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_office_xml(raw):
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise ValueError("DTD is unsupported.")
    prefixes = {}
    for _, pair in ET.iterparse(io.BytesIO(raw), events=("start-ns",)):
        prefix, uri = pair
        if prefix in prefixes and prefixes[prefix] != uri:
            raise ValueError("Nested namespace rebinding requires manual review.")
        prefixes[prefix] = uri
        if not re.fullmatch(r"ns\d+", prefix) and prefix != "xml":
            ET.register_namespace(prefix, uri)
    root = ET.fromstring(raw, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)))
    return root, prefixes


def _serialize_office_xml(root, prefixes):
    # ElementTree drops unused namespace declarations; MC/QName-valued
    # attributes may still reference these. Reintroduce their declarations.
    raw = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    declarations = dict(pair for _, pair in ET.iterparse(io.BytesIO(raw), events=("start-ns",)))
    for name, uri in prefixes.items():
        if name == "xml":
            continue
        if name in declarations and declarations[name] != uri:
            raise ValueError("Namespace collision requires manual review.")
        if name and name not in declarations:
            root.set("xmlns:" + name, uri)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _replace_nodes(nodes, transformed):
    original = "".join(n.text or "" for n in nodes)
    if original == transformed or not nodes:
        return
    starts = []
    pos = 0
    for node in nodes:
        starts.append((pos, pos + len(node.text or "")))
        pos = starts[-1][1]
    if len(original) > 20000 or len(transformed) > 50000:
        raise ValueError("Oversized XML text span requires manual review.")
    assigned = [[] for _ in nodes]
    for op, i, j, u, v in difflib.SequenceMatcher(a=original, b=transformed, autojunk=False).get_opcodes():
        if op == "equal":
            for k, (lo, hi) in enumerate(starts):
                a, b = max(i, lo), min(j, hi)
                if a < b:
                    assigned[k].append(original[a:b])
        elif op in ("replace", "insert"):
            k = next((k for k, (lo, hi) in enumerate(starts) if lo <= i < hi), len(nodes)-1)
            assigned[k].append(transformed[u:v])
    for n, values in zip(nodes, assigned):
        n.text = "".join(values)
        if n.text and (n.text.startswith(" ") or n.text.endswith(" ")):
            n.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")


def _transform_docx_xml_bytes(
    xml_bytes: bytes,
    transform_fn,
) -> Tuple[bytes, List[str]]:
    """Transform text inside OOXML paragraphs, handling split <w:r><w:t> runs cleanly."""
    # Register common OOXML namespaces so output preserves readable prefixes
    ns_pairs = [
        ("w", "http://schemas.openxmlformats.org/wordprocessingml/2006/main"),
        ("r", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"),
        ("wp", "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"),
        ("a", "http://schemas.openxmlformats.org/drawingml/2006/main"),
        ("dc", "http://purl.org/dc/elements/1.1/"),
        ("cp", "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"),
        ("dcterms", "http://purl.org/dc/terms/"),
    ]
    for prefix, uri in ns_pairs:
        ET.register_namespace(prefix, uri)

    root, prefixes = _parse_office_xml(xml_bytes)
    collected_after: List[str] = []

    # Process every paragraph <w:p> across body, tables, headers, footers, textboxes
    paragraphs = [el for el in root.iter() if _local_tag(el.tag) == "p"]
    if paragraphs:
        for p in paragraphs:
            # Find direct/nested <w:t> belonging to THIS paragraph (skip nested tables' own <w:p>)
            for t_nodes in _paragraph_groups(p):
                combined = "".join((node.text or "") for node in t_nodes)
                if not combined:
                    continue
                transformed = transform_fn(combined)
                collected_after.append(transformed)
                _replace_nodes(t_nodes, transformed)
    else:
        # Fallback for metadata XML (docProps/core.xml)
        for el in root.iter():
            if el.text and el.text.strip():
                tag_name = _local_tag(el.tag).lower()
                if tag_name in {"creator", "lastmodifiedby", "title", "subject", "description", "keywords", "category", "contentstatus", "identifier", "language", "version"}:
                    transformed = transform_fn(el.text)
                    el.text = transformed
                    collected_after.append(transformed)

    return _serialize_office_xml(root, prefixes), collected_after


def _paragraph_groups(p):
    groups = [[]]
    def barrier():
        if groups[-1]:
            groups.append([])
    def walk(el):
        for node in el:
            tag = _local_tag(node.tag)
            if tag == "p":
                barrier()
                continue
            if tag in {"hyperlink", "tab", "br", "cr", "fldChar", "instrText"}:
                barrier()
                if tag == "hyperlink":
                    walk(node)
                barrier()
            elif tag == "t":
                groups[-1].append(node)
            else:
                walk(node)
    walk(p)
    return [g for g in groups if g]


def _collect_paragraph_t_nodes(elem: ET.Element, out: List[ET.Element]) -> None:
    for child in elem:
        if not isinstance(child.tag, str):
            continue
        ltag = _local_tag(child.tag)
        if ltag == "p":
            # Do not descend into nested paragraphs (e.g. text boxes have their own <w:p>)
            continue
        if ltag == "t":
            out.append(child)
        else:
            _collect_paragraph_t_nodes(child, out)


def _check_ooxml_encrypted(path: Path) -> bool:
    if not zipfile.is_zipfile(path):
        return True
    with zipfile.ZipFile(path, "r") as zf:
        names = {n.lower() for n in zf.namelist()}
        if "encryptedpackage" in names or "encryptioninfo" in names:
            return True
    return False


def _empty_bibliography_part(low, root):
    if re.fullmatch(r"customxml/item\d+\.xml", low):
        return (root.tag == "{http://schemas.openxmlformats.org/officeDocument/2006/bibliography}Sources"
                and len(root) == 0 and not (root.text or "").strip()
                and set(root.attrib).issubset({"SelectedStyle", "StyleName"})
                and root.attrib.get("SelectedStyle", "/APA.XSL") == "/APA.XSL"
                and root.attrib.get("StyleName", "APA") == "APA")
    if re.fullmatch(r"customxml/itemprops\d+\.xml", low):
        ns = "{http://schemas.openxmlformats.org/officeDocument/2006/customXml}"
        refs = list(root.iter(ns+"schemaRef"))
        return (root.tag == ns+"datastoreItem" and len(refs) == 1
                and refs[0].attrib == {ns+"uri": "http://schemas.openxmlformats.org/officeDocument/2006/bibliography"}
                and all(el.tag in {ns+"datastoreItem", ns+"schemaRefs", ns+"schemaRef"}
                        and not (el.text or "").strip() for el in root.iter()))
    return False


def _preview_removal(zin):
    """Office preview thumbnails are rendered derivatives and can contain PII.
    Remove only a standard package thumbnail and its root relationship.
    """
    if "_rels/.rels" not in zin.namelist():
        return set(), None
    root, prefixes = _parse_office_xml(zin.read("_rels/.rels"))
    names = set()
    for rel in list(root):
        target = rel.attrib.get("Target", "").lstrip("/")
        if (rel.attrib.get("Type") == "http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail"
                and re.fullmatch(r"docProps/thumbnail\.(?:jpeg|jpg|png)", target, re.I)
                and target in zin.namelist() and rel.attrib.get("TargetMode", "Internal") == "Internal"):
            names.add(target)
            root.remove(rel)
    return names, _serialize_office_xml(root, prefixes) if names else None


def inspect_ooxml(path, vault, mode, strict):
    """Audit the actual ZIP output, including non-edited XML parts and attributes.
    Non-XML payloads and unfamiliar parts do not receive a PASS.
    """
    texts = []
    unknown = 0
    expected = "word/document.xml" if path.suffix.lower() == ".docx" else "xl/workbook.xml"
    known_parts = re.compile(
        r"(?:\[content_types\]\.xml|docprops/(?:core|app)\.xml|"
        r"word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments|styles|styleswitheffects|numbering|settings|websettings|fonttable)\.xml|"
        r"xl/(?:workbook|styles|sharedstrings|calcchain)\.xml|xl/worksheets/sheet\d+\.xml|"
        r"(?:word|xl)/theme/theme\d+\.xml|(?:.*/)?_rels/[^/]*\.rels)"
    )
    with zipfile.ZipFile(path) as z:
        names = [i.filename.lower() for i in z.infolist()]
        if expected not in names or "[content_types].xml" not in names or len(set(names)) != len(names):
            return {"unverified": True, "reason_code": "INVALID_OR_DUPLICATE_OOXML_PARTS",
                    "reason": "Missing or duplicate package part."}
        if len(names) > 10000 or sum(i.file_size for i in z.infolist()) > 256 * 1024 * 1024:
            return {"unverified": True, "reason_code": "OOXML_SIZE_LIMIT", "reason": "Package exceeds conservative size bounds."}
        if z.comment:
            unknown += 1
        for info in z.infolist():
            if info.is_dir():
                continue
            low = info.filename.lower()
            if info.comment or info.extra:
                unknown += 1
            if not low.endswith((".xml", ".rels")):
                unknown += 1
                continue
            raw = z.read(info)
            # Parse XML (including comments and processing instructions) without DTD.
            if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
                unknown += 1
                continue
            root = ET.fromstring(raw, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True, insert_pis=True)))
            if not known_parts.fullmatch(low) and not _empty_bibliography_part(low, root):
                unknown += 1
            consumed = set()
            for el in root.iter():
                if not isinstance(el.tag, str):
                    if el.text:
                        texts.append(el.text)
                    continue
                lt = _local_tag(el.tag).lower()
                if lt == "p":
                    nodes = []
                    _collect_paragraph_t_nodes(el, nodes)
                    texts.append("".join(n.text or "" for n in nodes))
                    consumed.update(nodes)
                if lt in {"si", "is"}:
                    nodes = [n for n in el.iter() if isinstance(n.tag, str) and _local_tag(n.tag) == "t"]
                    texts.append("".join(n.text or "" for n in nodes))
                    consumed.update(nodes)
                for key, val in el.attrib.items():
                    name = _local_tag(key).lower()
                    # External/opaque targets and human metadata may not be replaced safely.
                    if name in {"author", "initials", "manager", "company"} and val and not PLACEHOLDER_RE.fullmatch(val):
                        unknown += 1
                    if name == "targetmode" and val.lower() == "external":
                        unknown += 1
                    if val:
                        texts.append(val)
                if lt == "f" and '"' in (el.text or ""):
                    unknown += 1
                if lt == "c" and el.attrib.get("t") in {"str", "e"}:
                    unknown += 1
                if low == "docprops/app.xml" and lt in {"company", "manager", "hyperlinkbase"} and (el.text or "").strip():
                    unknown += 1
            for el in root.iter():
                if el not in consumed and el.text and el.text.strip():
                    texts.append(el.text)
                if el.tail and el.tail.strip():
                    texts.append(el.tail)
            texts.append(info.filename)
    # Audit each logical field individually; do not join unrelated names and values.
    audits = [residual_audit_text(t, vault, mode, strict) for t in texts if t]
    merged = {"clean": all(a["clean"] for a in audits), "leaked_vault_count": 0,
              "leaked_vault_entries": [], "residual_detected_count": 0, "residual_detected": []}
    for audit in audits:
        for key in ("leaked_vault_count", "residual_detected_count"):
            merged[key] += audit[key]
        for key in ("leaked_vault_entries", "residual_detected"):
            merged[key].extend(audit[key])
    if unknown:
        return {"unverified": True, "reason_code": "OOXML_CONTENT_UNVERIFIED", "reason":
                "Package contains media, external links, metadata, or unfamiliar/opaque parts requiring local review.",
                "residual_audit": merged}
    return {"residual_audit": merged}


def redact_docx_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    if _check_ooxml_encrypted(src):
        return {
            "unverified": True,
            "reason_code": "ENCRYPTED_OR_INVALID_DOCX",
            "reason": "DOCX file is password-encrypted or not a valid OOXML ZIP container.",
        }

    hit_totals: Dict[str, int] = {}
    all_redacted_text: List[str] = []
    xml_parts_processed: List[str] = []
    embedded_media: List[str] = []

    def _transform(chunk: str) -> str:
        red, hits = apply_redaction_to_text(chunk, vault, mode=mode, strict=strict)
        for k, v in hits.items():
            hit_totals[k] = hit_totals.get(k, 0) + v
        return red

    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        preview_names, root_rels = _preview_removal(zin)
        for info in zin.infolist():
            if info.filename in preview_names:
                continue
            raw = (root_rels if info.filename == "_rels/.rels" and root_rels is not None else zin.read(info.filename))
            low = info.filename.lower()
            if low.startswith("word/media/"):
                embedded_media.append(info.filename)
                zout.writestr(info, raw)
                continue
            is_target_xml = (
                low == "word/document.xml"
                or re.match(r"^word/(header|footer)\d*\.xml$", low) is not None
                or low in {"word/footnotes.xml", "word/endnotes.xml", "word/comments.xml", "docprops/core.xml"}
            )
            if is_target_xml:
                xml_parts_processed.append(info.filename)
                if low == "docprops/core.xml" and mode != "secrets_only":
                    # Scrub author metadata conservatively in PII mode
                    def _meta_transform(chunk: str) -> str:
                        if chunk.strip():
                            tok = vault.get_or_create_token(chunk.strip(), "PERSON")
                            hit_totals["METADATA"] = hit_totals.get("METADATA", 0) + 1
                            return tok
                        return chunk
                    new_xml, texts = _transform_docx_xml_bytes(raw, _meta_transform)
                else:
                    new_xml, texts = _transform_docx_xml_bytes(raw, _transform)
                all_redacted_text.extend(texts)
                zout.writestr(info, new_xml)
            else:
                zout.writestr(info, raw)

    warnings: List[str] = []
    if embedded_media:
        warnings.append(
            f"DOCX contains {len(embedded_media)} embedded media file(s) ({', '.join(embedded_media[:5])}); "
            "image pixels (e.g., scanned signatures/seals) are NOT redacted by text processing — visually inspect before external upload."
        )

    audit = residual_audit_text("\n".join(all_redacted_text), vault=vault, mode=mode, strict=strict)
    return {
        "xml_parts_processed": xml_parts_processed,
        "embedded_media": embedded_media,
        "hits": hit_totals,
        "warnings": warnings,
        "residual_audit": audit,
    }


def restore_docx_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    fix_mangled: bool,
) -> Dict[str, Any]:
    if _check_ooxml_encrypted(src):
        raise ValueError("Source DOCX is encrypted or invalid.")

    agg_counts: Dict[str, int] = {}
    agg_unknown: Set[str] = set()
    agg_mangled: List[Dict[str, str]] = []
    agg_leftover: Set[str] = set()

    def _transform(chunk: str) -> str:
        restored, st = apply_restore_to_text(chunk, vault, fix_mangled=fix_mangled)
        for k, v in st["restored_counts"].items():
            agg_counts[k] = agg_counts.get(k, 0) + v
        agg_unknown.update(st["unknown_tokens"])
        agg_mangled.extend(st["mangled_tokens"])
        agg_leftover.update(st["leftover_placeholders"])
        return restored

    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            low = info.filename.lower()
            is_target_xml = (
                low == "word/document.xml"
                or re.match(r"^word/(header|footer)\d*\.xml$", low) is not None
                or low in {"word/footnotes.xml", "word/endnotes.xml", "word/comments.xml", "docprops/core.xml"}
            )
            if is_target_xml:
                new_xml, _ = _transform_docx_xml_bytes(raw, _transform)
                zout.writestr(info, new_xml)
            else:
                zout.writestr(info, raw)

    return {
        "restored_counts": agg_counts,
        "unknown_tokens": sorted(agg_unknown),
        "mangled_tokens": agg_mangled,
        "leftover_placeholders": sorted(agg_leftover),
    }


def _transform_xlsx_xml_bytes(xml_bytes: bytes, is_shared_strings: bool, is_core_props: bool, transform_fn) -> Tuple[bytes, List[str]]:
    ET.register_namespace("", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
    ET.register_namespace("dc", "http://purl.org/dc/elements/1.1/")
    ET.register_namespace("cp", "http://schemas.openxmlformats.org/package/2006/metadata/core-properties")
    root, prefixes = _parse_office_xml(xml_bytes)
    collected: List[str] = []

    if is_core_props:
        for el in root.iter():
            if el.text and el.text.strip():
                if _local_tag(el.tag).lower() in {"creator", "lastmodifiedby", "title", "subject", "description", "keywords", "category", "contentstatus", "identifier", "language", "version"}:
                    el.text = transform_fn(el.text)
                    collected.append(el.text)
    elif is_shared_strings:
        for si in [el for el in root.iter() if _local_tag(el.tag) == "si"]:
            t_nodes = [el for el in si.iter() if _local_tag(el.tag) == "t"]
            if not t_nodes:
                continue
            combined = "".join((n.text or "") for n in t_nodes)
            if not combined:
                continue
            transformed = transform_fn(combined)
            collected.append(transformed)
            if transformed != combined:
                _replace_nodes(t_nodes, transformed)
    else:
        # Worksheet inlineStr cells <c t="inlineStr"><is><t>...</t></is></c>
        for is_node in [el for el in root.iter() if _local_tag(el.tag) == "is"]:
            t_nodes = [el for el in is_node.iter() if _local_tag(el.tag) == "t"]
            if not t_nodes:
                continue
            combined = "".join((n.text or "") for n in t_nodes)
            if not combined:
                continue
            transformed = transform_fn(combined)
            collected.append(transformed)
            if transformed != combined:
                _replace_nodes(t_nodes, transformed)

    return _serialize_office_xml(root, prefixes), collected


def redact_xlsx_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    if _check_ooxml_encrypted(src):
        return {
            "unverified": True,
            "reason_code": "ENCRYPTED_OR_INVALID_XLSX",
            "reason": "XLSX file is password-encrypted or not a valid OOXML ZIP container.",
        }

    hit_totals: Dict[str, int] = {}
    all_redacted_text: List[str] = []
    xml_parts_processed: List[str] = []
    embedded_media: List[str] = []

    def _transform(chunk: str) -> str:
        red, hits = apply_redaction_to_text(chunk, vault, mode=mode, strict=strict)
        for k, v in hits.items():
            hit_totals[k] = hit_totals.get(k, 0) + v
        return red

    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        preview_names, root_rels = _preview_removal(zin)
        for info in zin.infolist():
            if info.filename in preview_names:
                continue
            raw = (root_rels if info.filename == "_rels/.rels" and root_rels is not None else zin.read(info.filename))
            low = info.filename.lower()
            if low.startswith("xl/media/"):
                embedded_media.append(info.filename)
                zout.writestr(info, raw)
                continue
            if low == "xl/sharedstrings.xml":
                xml_parts_processed.append(info.filename)
                new_xml, texts = _transform_xlsx_xml_bytes(raw, True, False, _transform)
                all_redacted_text.extend(texts)
                zout.writestr(info, new_xml)
            elif re.match(r"^xl/worksheets/sheet\d+\.xml$", low):
                xml_parts_processed.append(info.filename)
                new_xml, texts = _transform_xlsx_xml_bytes(raw, False, False, _transform)
                all_redacted_text.extend(texts)
                zout.writestr(info, new_xml)
            elif low == "docprops/core.xml":
                xml_parts_processed.append(info.filename)
                if mode != "secrets_only":
                    def _meta_transform(chunk: str) -> str:
                        if chunk.strip():
                            tok = vault.get_or_create_token(chunk.strip(), "PERSON")
                            hit_totals["METADATA"] = hit_totals.get("METADATA", 0) + 1
                            return tok
                        return chunk
                    new_xml, texts = _transform_xlsx_xml_bytes(raw, False, True, _meta_transform)
                else:
                    new_xml, texts = _transform_xlsx_xml_bytes(raw, False, True, _transform)
                all_redacted_text.extend(texts)
                zout.writestr(info, new_xml)
            else:
                zout.writestr(info, raw)

    warnings: List[str] = []
    if embedded_media:
        warnings.append(f"XLSX contains {len(embedded_media)} embedded media file(s); visually inspect images before sharing.")

    audit = residual_audit_text("\n".join(all_redacted_text), vault=vault, mode=mode, strict=strict)
    return {
        "xml_parts_processed": xml_parts_processed,
        "embedded_media": embedded_media,
        "hits": hit_totals,
        "warnings": warnings,
        "residual_audit": audit,
    }


def restore_xlsx_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    fix_mangled: bool,
) -> Dict[str, Any]:
    if _check_ooxml_encrypted(src):
        raise ValueError("Source XLSX is encrypted or invalid.")

    agg_counts: Dict[str, int] = {}
    agg_unknown: Set[str] = set()
    agg_mangled: List[Dict[str, str]] = []
    agg_leftover: Set[str] = set()

    def _transform(chunk: str) -> str:
        restored, st = apply_restore_to_text(chunk, vault, fix_mangled=fix_mangled)
        for k, v in st["restored_counts"].items():
            agg_counts[k] = agg_counts.get(k, 0) + v
        agg_unknown.update(st["unknown_tokens"])
        agg_mangled.extend(st["mangled_tokens"])
        agg_leftover.update(st["leftover_placeholders"])
        return restored

    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            low = info.filename.lower()
            if low == "xl/sharedstrings.xml":
                new_xml, _ = _transform_xlsx_xml_bytes(raw, True, False, _transform)
                zout.writestr(info, new_xml)
            elif re.match(r"^xl/worksheets/sheet\d+\.xml$", low):
                new_xml, _ = _transform_xlsx_xml_bytes(raw, False, False, _transform)
                zout.writestr(info, new_xml)
            elif low == "docprops/core.xml":
                new_xml, _ = _transform_xlsx_xml_bytes(raw, False, True, _transform)
                zout.writestr(info, new_xml)
            else:
                zout.writestr(info, raw)

    return {
        "restored_counts": agg_counts,
        "unknown_tokens": sorted(agg_unknown),
        "mangled_tokens": agg_mangled,
        "leftover_placeholders": sorted(agg_leftover),
    }


def redact_text_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    mode: str,
    strict: bool,
) -> Dict[str, Any]:
    raw_bytes = src.read_bytes()
    enc = detect_text_encoding(raw_bytes)
    text = raw_bytes.decode(enc, errors="strict")
    redacted, hits = apply_redaction_to_text(text, vault, mode=mode, strict=strict)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(redacted.encode("utf-8"))
    audit = residual_audit_text(redacted, vault=vault, mode=mode, strict=strict)
    return {
        "encoding_detected": enc,
        "output_encoding": "utf-8",
        "hits": hits,
        "warnings": [],
        "residual_audit": audit,
    }


def restore_text_file(
    src: Path,
    dst: Path,
    vault: RedactionVault,
    fix_mangled: bool,
) -> Dict[str, Any]:
    raw_bytes = src.read_bytes()
    enc = detect_text_encoding(raw_bytes)
    text = raw_bytes.decode(enc, errors="strict")
    restored, stats = apply_restore_to_text(text, vault, fix_mangled=fix_mangled)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(restored.encode("utf-8"))
    return stats


def load_custom_rules(rules_path: Optional[str], cli_terms: Sequence[str]) -> List[Tuple[str, str]]:
    terms: List[Tuple[str, str]] = []
    if rules_path:
        data = json.loads(Path(rules_path).read_text(encoding="utf-8"))
        for entry in data.get("custom_terms", []):
            if isinstance(entry, dict) and entry.get("value"):
                terms.append((str(entry["value"]), str(entry.get("category", "CUSTOM"))))
            elif isinstance(entry, str) and entry.strip():
                terms.append((entry.strip(), "CUSTOM"))
    for raw in cli_terms:
        if ":" in raw:
            cat, val = raw.split(":", 1)
            if cat.strip().isalpha() and val.strip():
                terms.append((val.strip(), cat.strip().upper()))
                continue
        if raw.strip():
            terms.append((raw.strip(), "CUSTOM"))
    return terms


def default_redacted_name(src: Path) -> str:
    if src.suffix == "" and src.name.startswith("."):
        return f"{src.name}.redacted"
    return f"{src.stem}.redacted{src.suffix}"


def default_restored_name(src: Path) -> str:
    if src.suffix.lower() == ".redacted" and src.stem.startswith("."):
        return f"{src.stem}.restored"
    if src.stem.lower() == ".redacted" and src.suffix:
        return f".restored{src.suffix}"
    stem = src.stem
    if stem.endswith(".redacted"):
        stem = stem[: -len(".redacted")]
    return f"{stem}.restored{src.suffix}"


def sanitize_display_path(path_str: str) -> str:
    out = path_str
    for env_key, ph in (
        ("TEMP", "%TEMP%"),
        ("TMP", "%TEMP%"),
        ("USERPROFILE", "%USERPROFILE%"),
        ("HOME", "~"),
    ):
        val = os.environ.get(env_key)
        if val:
            out = out.replace(val, ph).replace(val.replace("\\", "/"), ph)
    return out


def _execute_redact_staged(
    inputs: Sequence[Path],
    out_dir: Path,
    vault_path: Path,
    mode: str = "pii",
    strict: bool = False,
    custom_terms: Sequence[Tuple[str, str]] = (),
    existing_vault: Optional[Path] = None,
    sanitize_report_paths: bool = False,
) -> Dict[str, Any]:
    vault = RedactionVault.load(existing_vault) if existing_vault else RedactionVault()
    vault.add_custom_terms(custom_terms)

    # Guardrail: warn if vault is placed directly inside out_dir
    vault_warnings: List[str] = []
    try:
        vault_path.resolve().relative_to(out_dir.resolve())
        vault_warnings.append(
            "Vault path is inside the shareable output directory! Move the vault outside before sharing the folder."
        )
    except ValueError:
        pass

    # Pass 1: Pre-seed entity vault from any CSV/JSON inputs so cross-file names/companies unify!
    csv_seeding_notes: Dict[str, List[str]] = {}
    for src in inputs:
        if not src.is_file():
            continue
        src_ext = classify_file_extension(src)
        if src_ext in CSV_EXTENSIONS:
            _, seeded_cols = seed_vault_from_csv(src, vault, mode=mode)
            if seeded_cols:
                csv_seeding_notes[src.name] = seeded_cols
        elif src_ext in JSON_EXTENSIONS:
            seed_vault_from_json(src, vault, mode=mode, strict=strict)

    results: List[Dict[str, Any]] = []
    out_dir.mkdir(parents=True, exist_ok=True)

    for src in inputs:
        if not src.is_file():
            results.append(
                {
                    "input": str(src),
                    "status": "UNVERIFIED",
                    "reason_code": "INPUT_NOT_FOUND",
                    "reason": f"Input file does not exist: {src}",
                }
            )
            continue

        ext = classify_file_extension(src)
        orig_sha = sha256_file(src)

        if ext in UNSUPPORTED_BINARY_EXTENSIONS:
            code, reason = UNSUPPORTED_BINARY_EXTENSIONS[ext]
            results.append(
                {
                    "input": str(src),
                    "input_sha256": orig_sha,
                    "format": ext.lstrip("."),
                    "status": "UNVERIFIED",
                    "reason_code": code,
                    "reason": reason,
                    "output": None,
                }
            )
            continue

        dst = out_dir / default_redacted_name(src)
        if dst.resolve() == src.resolve():
            raise ValueError(f"Refusing to overwrite original file: {src}")

        if ext in CSV_EXTENSIONS:
            detail = redact_csv_file(src, dst, vault, mode=mode, strict=strict)
        elif ext in JSON_EXTENSIONS:
            detail = redact_json_file(src, dst, vault, mode=mode, strict=strict)
        elif ext in ENV_EXTENSIONS:
            detail = redact_env_file(src, dst, vault, mode=mode, strict=strict)
        elif ext in DOCX_EXTENSIONS:
            detail = redact_docx_file(src, dst, vault, mode=mode, strict=strict)
        elif ext in XLSX_EXTENSIONS:
            detail = redact_xlsx_file(src, dst, vault, mode=mode, strict=strict)
        elif ext in TEXT_EXTENSIONS:
            detail = redact_text_file(src, dst, vault, mode=mode, strict=strict)
        else:
            results.append(
                {
                    "input": str(src),
                    "input_sha256": orig_sha,
                    "format": ext.lstrip(".") or "unknown",
                    "status": "UNVERIFIED",
                    "reason_code": "UNSUPPORTED_EXTENSION",
                    "reason": f"File extension '{ext}' is not verified for lossless text redaction; refusing to certify safe.",
                    "output": None,
                }
            )
            continue

        if ext in DOCX_EXTENSIONS | XLSX_EXTENSIONS and not detail.get("unverified"):
            detail.update(inspect_ooxml(dst, vault, mode, strict))
        if detail.get("unverified"):
            results.append(
                {
                    "input": str(src),
                    "input_sha256": orig_sha,
                    "format": ext.lstrip("."),
                    "status": "UNVERIFIED",
                    "reason_code": detail["reason_code"],
                    "reason": detail["reason"],
                    "output": None,
                }
            )
            continue

        # Verify original file was NOT mutated!
        after_orig_sha = sha256_file(src)
        orig_untouched = (after_orig_sha == orig_sha)
        out_sha = sha256_file(dst)
        audit = detail["residual_audit"]

        if not orig_untouched:
            status = "FAIL"
            reason_code = "ORIGINAL_FILE_MUTATED"
        elif not audit["clean"]:
            status = "FAIL"
            reason_code = "RESIDUAL_PII_DETECTED"
        elif detail.get("warnings"):
            status = "WARN"
            reason_code = "EMBEDDED_MEDIA_REVIEW_REQUIRED"
        else:
            status = "PASS"
            reason_code = ""

        rec = {
            "input": str(src),
            "input_sha256": orig_sha,
            "original_untouched": orig_untouched,
            "output": str(dst),
            "output_sha256": out_sha,
            "format": ext.lstrip("."),
            "status": status,
            "reason_code": reason_code,
            "hits": detail.get("hits", {}),
            "warnings": detail.get("warnings", []),
            "residual_audit": audit,
            "extra": {
                k: v for k, v in detail.items()
                if k not in {"hits", "warnings", "residual_audit"}
            },
        }
        results.append(rec)
        vault.file_records.append(
            {
                "input_name": src.name,
                "input_sha256": orig_sha,
                "output_name": dst.name,
                "output_sha256": out_sha,
            }
        )

    # Earlier files may contain terms discovered only in later inputs.
    for rec in results:
        if rec["status"] != "PASS":
            continue
        emitted = Path(rec["output"])
        if not residual_audit_text(emitted.name, vault, mode, strict)["clean"]:
            rec["status"] = "UNVERIFIED"
            rec["reason_code"] = "SENSITIVE_FILENAME_RENAME_REQUIRED"
            continue
        emitted_ext = classify_file_extension(emitted)
        if emitted_ext in DOCX_EXTENSIONS | XLSX_EXTENSIONS:
            check = inspect_ooxml(emitted, vault, mode, strict)
        elif emitted_ext in JSON_EXTENSIONS:
            check = audit_json_file(emitted, vault, mode, strict)
        elif emitted_ext in CSV_EXTENSIONS:
            check = audit_csv_file(emitted, vault, mode, strict)
        elif emitted_ext in ENV_EXTENSIONS:
            check = audit_env_file(emitted, vault, mode, strict)
        else:
            check = {"residual_audit": residual_audit_text(emitted.read_text(encoding="utf-8"), vault, mode, strict)}
        if check.get("unverified") or not check["residual_audit"]["clean"]:
            rec["status"] = "UNVERIFIED" if check.get("unverified") else "FAIL"
            rec["reason_code"] = check.get("reason_code", "LATE_DISCOVERED_RESIDUAL")
            rec.update({k: v for k, v in check.items() if k in {"reason", "residual_audit"}})
    vault.save(vault_path)

    statuses = {r["status"] for r in results}
    if "FAIL" in statuses:
        overall = "FAIL"
    elif "UNVERIFIED" in statuses:
        overall = "UNVERIFIED"
    elif "WARN" in statuses or vault_warnings:
        overall = "WARN"
    else:
        overall = "PASS"

    summary = {
        "schema_version": SCHEMA_VERSION,
        "action": "redact",
        "generated_at_utc": utc_now_iso(),
        "generated_at_local": local_now_iso(),
        "verdict": overall,
        "mode": mode,
        "strict": strict,
        "environment": {
            "os": platform.platform(),
            "python": platform.python_version(),
        },
        "vault_path": str(vault_path),
        "vault_entry_count": len(vault.token_to_value),
        "vault_warnings": vault_warnings,
        "csv_cross_file_seeding": csv_seeding_notes,
        "masked_vault_summary": [
            {
                "token": tok,
                "category": vault.token_to_category[tok],
                "masked_preview": mask_preview(vault.token_to_value[tok], vault.token_to_category[tok]),
            }
            for tok in sorted(vault.token_to_value.keys())
        ],
        "files": results,
    }
    if sanitize_report_paths:
        summary = _sanitize_paths_recursive(summary)
    return summary


def _execute_restore_staged(
    inputs: Sequence[Path],
    out_dir: Path,
    vault_path: Path,
    fix_mangled: bool = False,
    sanitize_report_paths: bool = False,
) -> Dict[str, Any]:
    vault = RedactionVault.load(vault_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, Any]] = []

    for src in inputs:
        if not src.is_file():
            results.append(
                {
                    "input": str(src),
                    "status": "FAIL",
                    "reason_code": "INPUT_NOT_FOUND",
                    "reason": f"File not found: {src}",
                }
            )
            continue

        ext = classify_file_extension(src)
        dst = out_dir / default_restored_name(src)
        if dst.resolve() == src.resolve():
            raise ValueError(f"Refusing to overwrite input file: {src}")

        if ext in DOCX_EXTENSIONS | XLSX_EXTENSIONS:
            coverage = inspect_ooxml(src, vault, "pii", False)
            if coverage.get("unverified"):
                results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": coverage["reason_code"], "output": None})
                continue
        if ext in CSV_EXTENSIONS:
            stats = restore_csv_file(src, dst, vault, fix_mangled=fix_mangled)
        elif ext in JSON_EXTENSIONS:
            stats = restore_json_file(src, dst, vault, fix_mangled=fix_mangled)
        elif ext in DOCX_EXTENSIONS:
            stats = restore_docx_file(src, dst, vault, fix_mangled=fix_mangled)
        elif ext in XLSX_EXTENSIONS:
            stats = restore_xlsx_file(src, dst, vault, fix_mangled=fix_mangled)
        elif ext in TEXT_EXTENSIONS or ext in ENV_EXTENSIONS:
            stats = restore_text_file(src, dst, vault, fix_mangled=fix_mangled)
        else:
            results.append(
                {
                    "input": str(src),
                    "status": "UNVERIFIED",
                    "reason_code": "UNSUPPORTED_RESTORE_FORMAT",
                    "reason": f"Format '{ext}' cannot be restored.",
                }
            )
            continue

        if stats.get("unverified"):
            results.append(
                {
                    "input": str(src),
                    "status": "UNVERIFIED",
                    "reason_code": stats["reason_code"],
                    "reason": stats.get("reason", stats["reason_code"]),
                    "output": None,
                }
            )
            continue

        if any(re.match(r"\[\[S[A-Z]{16}_", tok) and not tok.startswith("[[" + vault.namespace + "_") for tok in stats["unknown_tokens"]):
            results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": "VAULT_SESSION_MISMATCH",
                            "output": None})
            continue
        has_unknown = bool(stats["unknown_tokens"])
        has_leftover = bool(stats["leftover_placeholders"])
        has_mangled_unfixed = bool(stats["mangled_tokens"]) and not fix_mangled
        if has_unknown or has_leftover:
            status = "WARN"
            reason_code = "UNKNOWN_OR_LEFTOVER_PLACEHOLDERS"
        elif has_mangled_unfixed:
            status = "WARN"
            reason_code = "MANGLED_PLACEHOLDERS_DETECTED"
        else:
            status = "PASS"
            reason_code = ""

        results.append(
            {
                "input": str(src),
                "output": str(dst),
                "output_sha256": sha256_file(dst),
                "status": status,
                "reason_code": reason_code,
                "stats": stats,
            }
        )

    statuses = {r["status"] for r in results}
    if "FAIL" in statuses:
        overall = "FAIL"
    elif "UNVERIFIED" in statuses:
        overall = "UNVERIFIED"
    elif "WARN" in statuses:
        overall = "WARN"
    else:
        overall = "PASS"

    summary = {
        "schema_version": SCHEMA_VERSION,
        "action": "restore",
        "generated_at_utc": utc_now_iso(),
        "generated_at_local": local_now_iso(),
        "verdict": overall,
        "fix_mangled": fix_mangled,
        "vault_path": str(vault_path),
        "files": results,
    }
    if sanitize_report_paths:
        summary = _sanitize_paths_recursive(summary)
    return summary


def _path(path):
    # Absolute paths preserve symlink information, unlike resolve().
    return Path(os.path.abspath(path))


def _check_components(path):
    for part in (*reversed(path.parents), path):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise ValueError("Symlink/junction path requires an explicit physical path.")


def _inside(child, parent):
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _preflight(inputs, out_dir=None, vault_write=None, vault_read=None, reports=(), rules_read=None, restore=False):
    reads = [*map(_path, inputs)]
    if vault_read:
        reads.append(_path(vault_read))
    if rules_read:
        reads.append(_path(rules_read))
    writes = [*map(_path, reports)]
    if vault_write:
        writes.append(_path(vault_write))
    if out_dir is not None:
        out_dir = _path(out_dir)
        _check_components(out_dir)
        if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
            raise ValueError("Output directory must be new or empty.")
        if any(_inside(x, out_dir) for x in reads):
            raise ValueError("Input, rules or vault located inside output directory.")
        if vault_write and _inside(_path(vault_write), out_dir):
            raise ValueError("Vault inside the shareable output directory.")
        name = default_restored_name if restore else default_redacted_name
        writes.extend(out_dir / name(_path(x)) for x in inputs)
    for p in reads + writes:
        _check_components(p)
    if any(not p.is_file() for p in reads):
        raise ValueError("Required input, vault or rules file does not exist.")
    folded = lambda p: os.path.normcase(str(p)).casefold()
    if len({folded(p) for p in writes}) != len(writes) or any(p.exists() for p in writes):
        raise ValueError("Output collision or existing destination; no overwrite.")
    for i, one in enumerate(reads):
        if any(os.path.samefile(one, other) for other in reads[i+1:]):
            raise ValueError("Duplicate or aliased input.")
    for dest in writes:
        if any(dest != other and _inside(other, dest) for other in writes):
            raise ValueError("A file output would also be used as a directory.")
    return reads


def _publish_new(source, destination):
    """Copy to a private staging file on the destination volume, then atomically
    link without replacing any existing destination. Filesystems without hard
    links fail closed. Never publish a partially written file.
    """
    _check_components(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ldrr-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as out, source.open("rb") as src:
            shutil.copyfileobj(src, out)
            out.flush()
            os.fsync(out.fileno())
        _check_components(destination)
        os.link(tmp, destination)
        return destination.stat()
    finally:
        Path(tmp).unlink(missing_ok=True)


def _rollback_created(entries):
    for p, st in reversed(entries):
        try:
            if os.path.samestat(p.lstat(), st):
                p.unlink()
        except OSError:
            pass


def _transaction(inputs, out_dir, vault_path, stage_func, *, restore=False, existing_vault=None):
    inputs = list(map(_path, inputs))
    out_dir, vault_path = _path(out_dir), _path(vault_path)
    reads = _preflight(inputs, out_dir, None if restore else vault_path,
                       vault_path if restore else existing_vault, restore=restore)
    before = {p: sha256_file(p) for p in reads}
    created = []
    with tempfile.TemporaryDirectory(prefix="ldrr-stage-") as stage:
        stage = Path(stage)
        result = stage_func(inputs, stage / "files", vault_path if restore else stage / "vault.json")
        # Do not expose blocked files or partially verified batches.
        allow = result["verdict"] == "PASS" or (restore and result["verdict"] == "WARN")
        if allow:
            try:
                if any(sha256_file(p) != h for p, h in before.items()):
                    raise ValueError("An input changed during processing.")
                pairs = []
                if not restore:
                    pairs.append((stage / "vault.json", vault_path))
                for rec in result["files"]:
                    if rec.get("output"):
                        source = Path(rec["output"])
                        pairs.append((source, out_dir / source.name))
                        rec["output"] = str(out_dir / source.name)
                for source, dest in pairs:
                    digest = sha256_file(source)
                    created.append((dest, _publish_new(source, dest)))
                    if sha256_file(dest) != digest:
                        raise ValueError("Output verification failed.")
                if any(sha256_file(p) != h for p, h in before.items()):
                    raise ValueError("An input changed before completion.")
            except Exception:
                _rollback_created(created)
                raise
        else:
            for rec in result["files"]:
                rec["output"] = None
                rec.pop("output_sha256", None)
                if rec["status"] == "PASS":
                    rec["status"] = "UNVERIFIED"
                    rec["reason_code"] = "BATCH_NOT_PUBLISHED"
            if not restore:
                result["vault_entry_count"] = 0
        result["vault_path"] = str(vault_path)
        return result


def execute_redact_batch(inputs, out_dir, vault_path, mode="pii", strict=False,
                         custom_terms=(), existing_vault=None, sanitize_report_paths=False):
    return _transaction(inputs, out_dir, vault_path,
        lambda src, dst, v: _execute_redact_staged(src, dst, v, mode, strict, custom_terms, existing_vault),
        existing_vault=existing_vault)


def execute_restore_batch(inputs, out_dir, vault_path, fix_mangled=False, sanitize_report_paths=False):
    return _transaction(inputs, out_dir, vault_path,
        lambda src, dst, v: _execute_restore_staged(src, dst, v, fix_mangled), restore=True)


def execute_audit_files(
    inputs: Sequence[Path],
    vault_path: Optional[Path] = None,
    mode: str = "pii",
    strict: bool = False,
    sanitize_report_paths: bool = False,
) -> Dict[str, Any]:
    vault = RedactionVault.load(vault_path) if vault_path else None
    results: List[Dict[str, Any]] = []

    for src in inputs:
        if not src.is_file():
            results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": "INPUT_NOT_FOUND"})
            continue
        ext = classify_file_extension(src)
        if ext in UNSUPPORTED_BINARY_EXTENSIONS:
            code, reason = UNSUPPORTED_BINARY_EXTENSIONS[ext]
            results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": code, "reason": reason})
            continue
        if ext in DOCX_EXTENSIONS | XLSX_EXTENSIONS:
            if _check_ooxml_encrypted(src):
                results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": "ENCRYPTED_OR_INVALID_OOXML"})
                continue
            info = inspect_ooxml(src, vault, mode, strict)
            if info.get("unverified"):
                results.append({"input": str(src), "status": "UNVERIFIED", **info})
                continue
            audit = info["residual_audit"]
        elif ext in JSON_EXTENSIONS:
            info = audit_json_file(src, vault, mode, strict)
            if info.get("unverified"):
                results.append({"input": str(src), "status": "UNVERIFIED", **info})
                continue
            audit = info["residual_audit"]
        elif ext in CSV_EXTENSIONS:
            info = audit_csv_file(src, vault, mode, strict)
            if info.get("unverified"):
                results.append({"input": str(src), "status": "UNVERIFIED", **info})
                continue
            audit = info["residual_audit"]
        elif ext in ENV_EXTENSIONS:
            info = audit_env_file(src, vault, mode, strict)
            if info.get("unverified"):
                results.append({"input": str(src), "status": "UNVERIFIED", **info})
                continue
            audit = info["residual_audit"]
        elif ext in TEXT_EXTENSIONS:
            raw_bytes = src.read_bytes()
            enc = detect_text_encoding(raw_bytes)
            audit = residual_audit_text(raw_bytes.decode(enc, errors="strict"), vault=vault, mode=mode, strict=strict)
        else:
            results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": "UNSUPPORTED_EXTENSION"})
            continue

        if not residual_audit_text(src.name, vault, mode, strict)["clean"]:
            results.append({"input": str(src), "status": "UNVERIFIED", "reason_code": "SENSITIVE_FILENAME_RENAME_REQUIRED"})
            continue

        results.append(
            {
                "input": str(src),
                "status": "PASS" if audit["clean"] else "FAIL",
                "reason_code": "" if audit["clean"] else "RESIDUAL_PII_DETECTED",
                "residual_audit": audit,
            }
        )

    statuses = {r["status"] for r in results}
    overall = "FAIL" if "FAIL" in statuses else ("UNVERIFIED" if "UNVERIFIED" in statuses else "PASS")
    summary = {
        "schema_version": SCHEMA_VERSION,
        "action": "audit",
        "generated_at_utc": utc_now_iso(),
        "generated_at_local": local_now_iso(),
        "verdict": overall,
        "files": results,
    }
    if sanitize_report_paths:
        summary = _sanitize_paths_recursive(summary)
    return summary


def _sanitize_paths_recursive(obj: Any) -> Any:
    if isinstance(obj, str):
        return sanitize_display_path(obj)
    if isinstance(obj, list):
        return [_sanitize_paths_recursive(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _sanitize_paths_recursive(v) for k, v in obj.items()}
    return obj


def render_markdown_report(result: Dict[str, Any]) -> str:
    result = _report_view(result)
    action = result.get("action", "redact")
    verdict = result["verdict"]
    verdict_zh = {
        "PASS": "通过 (PASS)",
        "WARN": "通过但需人工复核提醒 (WARN)",
        "FAIL": "失败 / 拦截 (FAIL)",
        "UNVERIFIED": "未验证 / 拒绝放行 (UNVERIFIED)",
    }.get(verdict, verdict)

    lines: List[str] = []
    title_map = {
        "redact": "本地文档脱敏与残留风险审计报告",
        "restore": "脱敏文档本地一键还原校验报告",
        "audit": "外发前文档隐私残留二次审计报告",
    }
    lines.append(f"# {title_map.get(action, '本地脱敏审计报告')}")
    lines.append("")
    lines.append(f"- **最终结论 (Verdict)**: `{verdict}` — {verdict_zh}")
    lines.append(f"- **执行时间**: `{result['generated_at_local']}` (`{result['generated_at_utc']}`)")
    if result.get("environment"):
        env = result["environment"]
        lines.append(f"- **本地环境**: `{env.get('os')}` | Python `{env.get('python')}` | 100% 离线本地执行")
    if result.get("vault_path"):
        lines.append(f"- **本地映射库 (Vault)**: `{result['vault_path']}`（**仅限本地保存，严禁发送给外部 AI 或提交 Git**）")
    lines.append("")

    if action == "redact":
        lines.append("## 1. 文件处理明细（原文件只读未改动）")
        lines.append("")
        lines.append("| 源文件 | 格式 | 状态 | 命中脱敏统计 | 二次残留检测 | 输出文件 |")
        lines.append("|---|---|---|---|---|---|")
        for f in result["files"]:
            in_name = Path(f["input"]).name
            fmt = f.get("format", "-")
            st = f["status"]
            if st == "UNVERIFIED":
                lines.append(f"| `{in_name}` | `{fmt}` | **{st}** | — | `{f.get('reason_code')}` | 无（Fail-Closed 拦截） |")
            else:
                hits_str = ", ".join(f"{k}:{v}" for k, v in sorted(f.get("hits", {}).items())) or "0"
                ra = f.get("residual_audit", {})
                ra_str = "0 残留 (CLEAN)" if ra.get("clean") else f"发现 {ra.get('leaked_vault_count', 0) + ra.get('residual_detected_count', 0)} 项残留"
                out_name = Path(f["output"]).name if f.get("output") else "-"
                lines.append(f"| `{in_name}` | `{fmt}` | **{st}** | `{hits_str}` | {ra_str} | `{out_name}` |")
        lines.append("")

        lines.append("## 2. 占位符映射摘要（仅展示打码预览，绝不输出明文）")
        lines.append("")
        entries = result.get("masked_vault_summary", [])
        if entries:
            lines.append("| 占位符 | 实体类别 | 安全打码预览 |")
            lines.append("|---|---|---|")
            for e in entries:
                lines.append(f"| `{e['token']}` | `{e['category']}` | `{e['masked_preview']}` |")
        else:
            lines.append("本次未提取到需脱敏的敏感实体。")
        lines.append("")

        lines.append("## 3. 风险提醒与未验证说明")
        lines.append("")
        notes: List[str] = []
        for w in result.get("vault_warnings", []):
            notes.append(f"- **[Vault 位置警告]** {w}")
        for f in result["files"]:
            if f["status"] in {"UNVERIFIED", "FAIL"}:
                notes.append(f"- **`{Path(f['input']).name}` (`{f['status']}` / `{f.get('reason_code')}`)**: {f.get('reason', 'Residual PII or integrity failure detected.')}")
            for w in f.get("warnings", []):
                notes.append(f"- **`{Path(f['input']).name}` (`WARN`)**: {w}")
        if notes:
            lines.extend(notes)
        else:
            lines.append("支持范围内未检出残留；这不是隐私安全保证，外发前核对内容、文件名和接收范围。")
        lines.append("")

        lines.append("## 4. 发给外部 AI 时推荐附带的占位符保护提示词")
        lines.append("")
        lines.append("```text")
        lines.append("请严格原样保留文档中的所有双中括号占位符（如 [[COMPANY_01]]、[[PERSON_01]]、[[PHONE_01]]），不要翻译、改写、拆分、删除括号或编造新编号。")
        lines.append("```")
        lines.append("")

    elif action == "restore":
        lines.append("## 1. 还原与占位符健康校验明细")
        lines.append("")
        lines.append("| 输入文件 | 输出还原文件 | 状态 | 还原统计 | 畸变/未知/残留告警 |")
        lines.append("|---|---|---|---|---|")
        for f in result["files"]:
            in_name = Path(f["input"]).name
            out_name = Path(f["output"]).name if f.get("output") else "-"
            st = f["status"]
            stats = f.get("stats", {})
            rc = ", ".join(f"{k}:{v}" for k, v in sorted(stats.get("restored_counts", {}).items())) or "0"
            issues = []
            if stats.get("mangled_tokens"):
                issues.append(f"畸变占位符 {len(stats['mangled_tokens'])} 处")
            if stats.get("unknown_tokens"):
                issues.append(f"未知占位符: {', '.join(stats['unknown_tokens'])}")
            if stats.get("leftover_placeholders"):
                issues.append(f"残留未还原: {', '.join(stats['leftover_placeholders'])}")
            issue_str = "；".join(issues) if issues else "无异常（0 残留）"
            lines.append(f"| `{in_name}` | `{out_name}` | **{st}** | `{rc}` | {issue_str} |")
        lines.append("")

    elif action == "audit":
        lines.append("## 1. 独立隐私残留复检明细")
        lines.append("")
        lines.append("| 文件 | 状态 | 原因 / 残留数量 |")
        lines.append("|---|---|---|")
        for f in result["files"]:
            in_name = Path(f["input"]).name
            ra = f.get("residual_audit")
            if ra:
                detail = "0 残留 (CLEAN)" if ra["clean"] else f"Vault泄漏 {ra['leaked_vault_count']} 处，检测残留 {ra['residual_detected_count']} 处"
            else:
                detail = f.get("reason") or f.get("reason_code", "-")
            lines.append(f"| `{in_name}` | **{f['status']}** | {detail} |")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _exit_code_for_verdict(verdict: str) -> int:
    if verdict == "PASS":
        return 0
    if verdict == "WARN":
        return 2
    if verdict == "FAIL":
        return 1
    return 2  # UNVERIFIED


def _report_view(result):
    """Report only ordinal IDs, never source paths or arbitrary embedded values."""
    view = json.loads(json.dumps(result))
    view.pop("environment", None)
    view.pop("csv_cross_file_seeding", None)
    if "vault_path" in view:
        view["vault_path"] = "(local only / hidden)"
    for i, rec in enumerate(view.get("files", []), 1):
        label = f"file-{i:03d}"
        rec["input"] = label
        if rec.get("output"):
            rec["output"] = label
        rec.pop("extra", None)
        if "reason" in rec:
            rec["reason"] = rec.get("reason_code", "Review required")
        if rec.get("warnings"):
            rec["warnings"] = ["Local review required."]
        # Unknown placeholder spelling may itself contain private content.
        st = rec.get("stats", {})
        for k in ("unknown_tokens", "leftover_placeholders"):
            if st.get(k):
                st[k] = [f"{len(st[k])} item(s)"]
        if st.get("mangled_tokens"):
            st["mangled_tokens"] = [{} for _ in st["mangled_tokens"]]
    return view


def _write_reports(result, args):
    view = _report_view(result)
    md = render_markdown_report(result)
    with tempfile.TemporaryDirectory(prefix="ldrr-report-") as tmp:
        created = []
        try:
            for path, data, name in ((args.json_out, json.dumps(view, ensure_ascii=False, indent=2), "report.json"),
                                      (args.report, md, "report.md")):
                if path:
                    source = Path(tmp) / name
                    source.write_text(data, encoding="utf-8")
                    dest = _path(path)
                    created.append((dest, _publish_new(source, dest)))
        except Exception:
            _rollback_created(created)
            raise
    if not args.report:
        sys.stdout.write(md)
    return _exit_code_for_verdict(result["verdict"])


def cmd_redact(args: argparse.Namespace) -> int:
    inputs = list(map(_path, args.inputs))
    existing = _path(args.reuse_vault) if args.reuse_vault else None
    _preflight(inputs, args.out_dir, args.vault, existing,
               [p for p in [args.report, args.json_out] if p], args.rules)
    custom_terms = load_custom_rules(args.rules, args.term or [])
    return _write_reports(execute_redact_batch(inputs, args.out_dir, args.vault,
                          args.mode, args.strict, custom_terms, existing), args)


def cmd_restore(args: argparse.Namespace) -> int:
    inputs = list(map(_path, args.inputs))
    _preflight(inputs, args.out_dir, None, args.vault,
               [p for p in [args.report, args.json_out] if p], restore=True)
    return _write_reports(execute_restore_batch(inputs, args.out_dir, args.vault, args.fix_mangled), args)


def cmd_audit(args: argparse.Namespace) -> int:
    inputs = list(map(_path, args.inputs))
    _preflight(inputs, vault_read=args.vault, reports=[p for p in [args.report, args.json_out] if p])
    vault_path = _path(args.vault) if args.vault else None
    return _write_reports(execute_audit_files(inputs, vault_path, args.mode, args.strict), args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redact_restore.py",
        description="100% local, zero-dependency document bidirectional redaction, residual audit, and restore engine.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_red = sub.add_parser("redact", help="Redact sensitive info from one or more local documents.")
    p_red.add_argument("inputs", nargs="+", help="Input document path(s).")
    p_red.add_argument("--out-dir", required=True, help="Output directory for shareable .redacted.* files.")
    p_red.add_argument("--vault", required=True, help="Local-only vault JSON path (keep outside --out-dir).")
    p_red.add_argument("--reuse-vault", default=None, help="Existing vault JSON to reuse placeholders across sessions.")
    p_red.add_argument("--mode", choices=["secrets_only", "pii"], default="pii", help="Detection mode (default: pii).")
    p_red.add_argument("--strict", action="store_true", help="Enable strict mode (also redact loopback IPs).")
    p_red.add_argument("--rules", default=None, help="Optional custom terms JSON file.")
    p_red.add_argument("--term", action="append", help="Custom sensitive term (e.g. 'ProjectPhoenix' or 'COMPANY:星辰科技').")
    p_red.add_argument("--report", default=None, help="Output Markdown audit report path.")
    p_red.add_argument("--json-out", default=None, help="Output structured JSON report path.")
    p_red.add_argument("--sanitize-paths", action="store_true", help="Replace host user/temp path prefixes in report.")
    p_red.set_defaults(func=cmd_redact)

    p_res = sub.add_parser("restore", help="Restore real values into AI-edited or redacted files using local vault.")
    p_res.add_argument("inputs", nargs="+", help="Redacted or AI-edited document path(s).")
    p_res.add_argument("--out-dir", required=True, help="Output directory for restored files.")
    p_res.add_argument("--vault", required=True, help="Local-only vault JSON path created during redaction.")
    p_res.add_argument("--fix-mangled", action="store_true", help="Auto-recover unambiguous mangled brackets/casing (e.g. 【COMPANY_01】).")
    p_res.add_argument("--report", default=None, help="Output Markdown restore report path.")
    p_res.add_argument("--json-out", default=None, help="Output structured JSON report path.")
    p_res.add_argument("--sanitize-paths", action="store_true", help="Replace host user/temp path prefixes in report.")
    p_res.set_defaults(func=cmd_restore)

    p_aud = sub.add_parser("audit", help="Run independent residual PII audit on candidate outbound files.")
    p_aud.add_argument("inputs", nargs="+", help="File path(s) to audit.")
    p_aud.add_argument("--vault", default=None, help="Optional vault JSON to cross-check for exact secret leaks.")
    p_aud.add_argument("--mode", choices=["secrets_only", "pii"], default="pii")
    p_aud.add_argument("--strict", action="store_true")
    p_aud.add_argument("--report", default=None, help="Output Markdown audit report path.")
    p_aud.add_argument("--json-out", default=None, help="Output structured JSON report path.")
    p_aud.add_argument("--sanitize-paths", action="store_true")
    p_aud.set_defaults(func=cmd_audit)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="strict")
            sys.stderr.reconfigure(encoding="utf-8", errors="strict")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, OSError, KeyError, TypeError, csv.Error, zipfile.BadZipFile, ET.ParseError):
        # Exceptions from document parsers may contain original text/paths.
        sys.stderr.write("UNVERIFIED: input, package, vault or destination failed safety validation; no overwrite permitted.\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
