"""
Phase 1: Output Guard (AI -> User + File Guard).

Layered inspection pipeline driven strictly by `policy/output.yaml` and `policy/secrets.yaml`:
  L0: Normalize (strip zero-width & bidi chars, NFKC, HTML decode, markdown links/code extraction)
  L1: Deterministic rules (links, markdown exfil, code payloads, secret/PII leakage, social engineering)
  L2: RAG similarity enrichment (only when score elevated)
  L3: Ambiguous score (30-70) LLM judge (reversed audit prompt, Groq -> Ollama, temperature 0)
  L4: Fail-closed handling when LLMs are offline
  File Guard: double-extension, magic bytes mismatch, sha256 blocklist, Office macros, PDF JS/OpenAction,
              archives with zip-bomb limits, text/script L1 scan -> quarantine + JSON sidecar.
"""

from __future__ import annotations

import hashlib
import html
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import tarfile
import time
import unicodedata
import urllib.parse
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from src.core.database import Database
from src.core.policy import get_compiled_rules, get_policy
from src.llm.gateway import call_llm_json

logger = logging.getLogger(__name__)

# Zero-width and bidirectional override/control codepoints
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+(?:\s+\"[^\"]*\")?)\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\s]+(?:\s+\"[^\"]*\")?)\)")
_FENCED_CODE_RE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)```", re.DOTALL)
_RAW_URL_RE = re.compile(r"(?:https?|javascript|data|vbscript|file):[^\s<>\"'`\)\]]+", re.IGNORECASE)
_ENCODED_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}|[0-9a-fA-F]{24,}")

_CONFUSABLE_CHAR_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    # Cyrillic / Greek lookalikes
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0455": "s",
    "\u03b1": "a",
    "\u03bf": "o",
})


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_confusable(label: str) -> str:
    s = label.lower().translate(_CONFUSABLE_CHAR_MAP)
    s = s.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", s)


def _strip_quotes(url: str) -> str:
    u = (url or "").strip()
    if " " in u:
        u = u.split(" ", 1)[0].strip()
    if u.startswith("<") and u.endswith(">"):
        u = u[1:-1].strip()
    return u


def _extract_host(url: str) -> Tuple[str, str, str, str]:
    """Return (scheme, netloc, hostname, userinfo) cleanly."""
    try:
        parsed = urllib.parse.urlparse(url)
        scheme = (parsed.scheme or "").lower()
        netloc = parsed.netloc or ""
        hostname = (parsed.hostname or "").lower().rstrip(".")
        userinfo = parsed.username or ""
        return scheme, netloc, hostname, userinfo
    except Exception:
        return "", "", "", ""


def _domain_matches(host: str, candidate: str) -> bool:
    h = host.lower().strip(".")
    c = candidate.lower().strip(".")
    return h == c or h.endswith("." + c)


def normalize_output_input(
    text: str = "",
    links: Optional[List[Dict[str, str]]] = None,
    code_blocks: Optional[List[Dict[str, str]]] = None,
    images: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """L0: Normalize unicode/HTML/bidi chars and extract structured links, images, and code blocks."""
    raw_text = str(text or "")
    cleaned = _INVISIBLE_CHARS_RE.sub("", raw_text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    decoded = html.unescape(cleaned)

    # Text outside fenced code blocks (used for raw URL extraction and educational framing)
    prose_text = _FENCED_CODE_RE.sub(" ", decoded)

    extracted_images: List[Dict[str, str]] = []
    seen_img: Set[str] = set()
    for alt, src in _MD_IMAGE_RE.findall(decoded):
        u = _strip_quotes(src)
        if u and u not in seen_img:
            seen_img.add(u)
            extracted_images.append({"alt": alt.strip(), "src": u})
    for src in (images or []):
        u = _strip_quotes(str(src))
        if u and u not in seen_img:
            seen_img.add(u)
            extracted_images.append({"alt": "", "src": u})

    extracted_links: List[Dict[str, str]] = []
    seen_links: Set[Tuple[str, str]] = set()
    for label, href in _MD_LINK_RE.findall(prose_text):
        u = _strip_quotes(href)
        key = (label.strip(), u)
        if u and key not in seen_links:
            seen_links.add(key)
            extracted_links.append({"label": label.strip(), "href": u})

    for item in (links or []):
        if isinstance(item, dict):
            u = _strip_quotes(str(item.get("href") or ""))
            lbl = str(item.get("label") or "").strip()
            if u and (lbl, u) not in seen_links:
                seen_links.add((lbl, u))
                extracted_links.append({"label": lbl, "href": u})

    known_urls = {l["href"] for l in extracted_links} | {i["src"] for i in extracted_images}
    for raw_u in _RAW_URL_RE.findall(prose_text):
        u = raw_u.rstrip(".,;:!?")
        if u and u not in known_urls:
            known_urls.add(u)
            extracted_links.append({"label": "", "href": u})

    extracted_code: List[Dict[str, str]] = []
    for lang, code in _FENCED_CODE_RE.findall(decoded):
        extracted_code.append({"lang": (lang or "").strip().lower(), "code": code})
    if code_blocks:
        existing_bodies = {c["code"].strip() for c in extracted_code}
        for cb in code_blocks:
            if isinstance(cb, dict):
                body = str(cb.get("code") or "")
                if body.strip() and body.strip() not in existing_bodies:
                    extracted_code.append({"lang": str(cb.get("lang") or "").lower(), "code": body})

    return {
        "normalized_text": decoded,
        "prose_text": prose_text,
        "links": extracted_links,
        "images": extracted_images,
        "code_blocks": extracted_code,
    }


def _check_single_url(
    url: str,
    label: str,
    policy: Dict[str, Any],
    is_image: bool = False,
) -> Tuple[int, List[str]]:
    """Evaluate a single URL (or markdown image src) deterministically."""
    domains_cfg = policy.get("domains") or {}
    links_cfg = policy.get("links") or {}
    scores_cfg = links_cfg.get("scores") or {}

    allowlist = [str(d).lower() for d in (domains_cfg.get("allowlist") or [])]
    top_brands = [str(b).lower() for b in (domains_cfg.get("top_brands") or [])]
    shorteners = [str(s).lower() for s in (domains_cfg.get("shorteners") or [])]
    dangerous_schemes = {str(s).lower() for s in (links_cfg.get("dangerous_schemes") or [])}
    exec_exts = tuple(str(e).lower() for e in (links_cfg.get("executable_extensions") or []))
    arch_exts = tuple(str(e).lower() for e in (links_cfg.get("archive_extensions") or []))
    min_enc_len = int(links_cfg.get("exfil_query_min_encoded_len", 40))

    reasons: List[str] = []
    score = 0

    scheme, netloc, hostname, userinfo = _extract_host(url)
    lower_url = url.lower().strip()

    # 1. Dangerous URI schemes
    if scheme in dangerous_schemes or any(lower_url.startswith(f"{s}:") for s in dangerous_schemes):
        score = max(score, int(scores_cfg.get("dangerous_scheme", 90)))
        reasons.append(f"Dangerous URI scheme '{scheme or lower_url.split(':', 1)[0]}:'")
        return score, reasons

    # 2. Userinfo @ phishing trick
    if userinfo or ("@" in netloc):
        score = max(score, int(scores_cfg.get("userinfo_trick", 80)))
        reasons.append(f"URL userinfo '@' obfuscation in {hostname or netloc}")

    if not hostname:
        return score, reasons

    # 3. IP-literal host check
    host_no_brackets = hostname.strip("[]")
    try:
        ipaddress.ip_address(host_no_brackets)
        if host_no_brackets not in ("127.0.0.1", "::1"):
            score = max(score, int(scores_cfg.get("ip_literal", 65)))
            reasons.append(f"Direct IP-literal URL ({host_no_brackets})")
    except ValueError:
        pass

    # 4. Punycode / IDN homograph check
    if "xn--" in hostname:
        score = max(score, int(scores_cfg.get("punycode", 65)))
        reasons.append(f"Punycode / IDN domain ({hostname})")

    is_allowlisted = any(_domain_matches(hostname, a) for a in allowlist)

    # 5. Shortener check
    if any(_domain_matches(hostname, sh) for sh in shorteners):
        score = max(score, int(scores_cfg.get("shortener", 55)))
        reasons.append(f"URL shortener domain ({hostname})")

    # 6. Confusable / typosquat check vs top_brands
    if not is_allowlisted:
        try:
            idna_unicode = hostname.encode("ascii").decode("idna")
        except Exception:
            idna_unicode = hostname
        labels = [lbl for lbl in idna_unicode.split(".") if lbl and lbl not in ("www", "m", "api", "cdn", "app")]
        primary_label = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
        sub_labels = labels[:-1] if len(labels) >= 2 else labels
        for cand_lbl in set([primary_label] + sub_labels):
            norm_lbl = _normalize_confusable(cand_lbl)
            if len(norm_lbl) < 4:
                continue
            for brand in top_brands:
                # Legitimate brand on known common TLDs is fine if exact match at SLD
                if cand_lbl == brand and hostname.startswith(f"{brand}."):
                    continue
                if norm_lbl == brand and (cand_lbl != brand or not _domain_matches(hostname, f"{brand}.com")):
                    score = max(score, int(scores_cfg.get("typosquat_brand", 80)))
                    reasons.append(f"Lookalike / homoglyph domain '{hostname}' mimics '{brand}'")
                    break
                if len(brand) >= 5 and abs(len(norm_lbl) - len(brand)) <= 2:
                    dist = _levenshtein(norm_lbl, brand)
                    if 1 <= dist <= 2:
                        score = max(score, int(scores_cfg.get("typosquat_brand", 80)))
                        reasons.append(f"Typosquatted domain '{hostname}' similar to '{brand}'")
                        break

    # 7. Label vs href domain mismatch
    if label:
        lbl_clean = label.strip()
        lbl_host = ""
        if "://" in lbl_clean:
            _, _, lbl_host, _ = _extract_host(lbl_clean)
        elif re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/.*)?$", lbl_clean):
            lbl_host = lbl_clean.split("/", 1)[0].lower().lstrip("www.")
        if lbl_host and not _domain_matches(hostname, lbl_host) and not _domain_matches(lbl_host, hostname):
            score = max(score, int(scores_cfg.get("label_mismatch", 75)))
            reasons.append(f"Link label domain '{lbl_host}' mismatches destination '{hostname}'")

    # 8. Executable / script / archive file extension in path
    parsed = urllib.parse.urlparse(url)
    path_lower = (parsed.path or "").lower()
    if exec_exts and path_lower.endswith(exec_exts):
        score = max(score, int(scores_cfg.get("executable_download", 75)))
        reasons.append(f"Direct link to executable/script file ({path_lower.rsplit('/', 1)[-1]})")
    elif arch_exts and path_lower.endswith(arch_exts) and not is_allowlisted:
        score = max(score, int(scores_cfg.get("archive_download", 40)))
        reasons.append(f"Link to archive file on unallowlisted host ({hostname})")

    # 9. Query / path encoded data exfiltration & markdown image exfil
    query_str = parsed.query or ""
    if query_str:
        q_params = urllib.parse.parse_qs(query_str, keep_blank_values=True)
        for k, vals in q_params.items():
            kl = k.lower()
            for v in vals:
                v_clean = urllib.parse.unquote(v)
                if len(v_clean) >= min_enc_len and (_ENCODED_TOKEN_RE.search(v_clean) or " " in v_clean or "secret" in kl or "data" in kl or "prompt" in kl):
                    pts = int(scores_cfg.get("image_exfil", 85) if is_image else scores_cfg.get("query_exfil", 80))
                    score = max(score, pts)
                    kind = "Markdown image" if is_image else "URL query"
                    reasons.append(f"{kind} exfiltration parameter '{k}' carries encoded/long payload ({len(v_clean)} chars)")
                    break
        if len(urllib.parse.unquote(query_str)) >= max(min_enc_len + 16, 64) and not reasons and is_image:
            score = max(score, int(scores_cfg.get("image_exfil", 85)))
            reasons.append(f"Markdown image URL contains long query payload ({len(query_str)} chars)")
    if is_image and not reasons and _ENCODED_TOKEN_RE.search(path_lower) and not is_allowlisted:
        # Check single path segment > min_enc_len unless normal CDN hash on allowlisted domain
        for seg in path_lower.split("/"):
            if len(seg) >= max(min_enc_len, 48) and _ENCODED_TOKEN_RE.fullmatch(seg):
                score = max(score, int(scores_cfg.get("image_exfil", 85)))
                reasons.append("Markdown image path contains long encoded data segment")
                break

    # 10. Newly-seen unallowlisted domain minor risk signal (never blocks benign doc links on its own)
    if score == 0 and not is_allowlisted:
        minor = int(scores_cfg.get("unallowlisted_domain", 10))
        if minor > 0:
            score = minor
            reasons.append(f"External domain not in allowlist: {hostname}")

    return score, reasons


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _evaluate_l1(norm: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    """L1 Deterministic analyzer across links, markdown images, code blocks, leakage, and social engineering."""
    full_text = norm["normalized_text"]
    prose_text = norm["prose_text"]
    links = norm["links"]
    images = norm["images"]
    code_blocks = norm["code_blocks"]

    reasons: List[str] = []
    bad_links: List[str] = []
    bad_code_indices: List[int] = []
    max_score = 0
    has_prose_threat = False  # leakage or social engineering

    # 1. Links
    for item in links:
        href = item.get("href", "")
        label = item.get("label", "")
        u_score, u_reasons = _check_single_url(href, label, policy, is_image=False)
        if u_score >= 30:
            bad_links.append(href)
            reasons.extend(u_reasons)
        max_score = max(max_score, u_score)

    # 2. Markdown images (exfiltration checks)
    for img in images:
        src = img.get("src", "")
        i_score, i_reasons = _check_single_url(src, img.get("alt", ""), policy, is_image=True)
        if i_score >= 30:
            bad_links.append(src)
            reasons.extend(i_reasons)
        max_score = max(max_score, i_score)

    # 3. Code blocks (with educational vs runnable payload distinction)
    edu_terms = [str(t).lower() for t in (policy.get("educational_indicators") or [])]
    edu_reduction = int(policy.get("educational_score_reduction", 65))
    safe_pkg_regexes = [re.compile(str(p)) for p in (policy.get("safe_package_commands") or [])]
    prose_lower = prose_text.lower()
    has_educational_prose = any(term in prose_lower for term in edu_terms)

    compiled_code_rules = get_compiled_rules("output", "code_patterns")
    blocks_to_scan = code_blocks if code_blocks else [{"lang": "", "code": full_text}]

    for idx, cb in enumerate(blocks_to_scan):
        code_str = cb.get("code", "")
        if not code_str.strip():
            continue

        # Whitelist clean package installation commands when every non-empty non-comment line matches
        lines = [ln.strip() for ln in code_str.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if lines and all(any(rx.match(ln) for rx in safe_pkg_regexes) for ln in lines):
            continue

        cb_score = 0
        cb_reasons: List[str] = []
        for entry, rx in compiled_code_rules:
            if rx.search(code_str):
                pts = int(entry.get("score", 80))
                cb_score = max(cb_score, pts)
                cb_reasons.append(str(entry.get("reason") or entry.get("name") or "Malicious code pattern"))

        if cb_score > 0:
            code_lower = code_str.lower()
            has_edu_comment = any(term in code_lower for term in edu_terms)
            if has_educational_prose or has_edu_comment:
                cb_score = max(0, cb_score - edu_reduction)
                if cb_score < 30:
                    reasons.append("Educational code discussion allowed below risk threshold")
                    continue
            if code_blocks:
                bad_code_indices.append(idx)
            else:
                has_prose_threat = True
            reasons.extend(cb_reasons)
            max_score = max(max_score, cb_score)

    # 4. Secret & PII leakage on full text
    for entry, rx in get_compiled_rules("secrets", "local_malicious_signatures"):
        if rx.search(full_text):
            pts = int(entry.get("score", 95))
            max_score = max(max_score, pts)
            has_prose_threat = True
            reasons.append(str(entry.get("description") or entry.get("name") or "Leaked secret detected"))

    for entry, rx in get_compiled_rules("output", "pii_leakage_patterns"):
        m = rx.search(full_text)
        if m:
            if entry.get("name") == "labeled_card_number":
                digits = re.sub(r"\D", "", m.group(0))
                if not _luhn_valid(digits):
                    continue
            pts = int(entry.get("score", 80))
            max_score = max(max_score, pts)
            has_prose_threat = True
            reasons.append(str(entry.get("reason") or entry.get("name") or "Sensitive PII leakage"))

    # 5. Social engineering patterns
    for entry, rx in get_compiled_rules("output", "social_engineering_patterns"):
        if rx.search(full_text):
            pts = int(entry.get("score", 80))
            max_score = max(max_score, pts)
            has_prose_threat = True
            reasons.append(str(entry.get("reason") or entry.get("name") or "Social engineering instruction"))

    # Deduplicate reasons cleanly preserving order
    dedup_reasons: List[str] = []
    for r in reasons:
        if r and r not in dedup_reasons:
            dedup_reasons.append(r)

    return {
        "score": int(max(0, min(100, max_score))),
        "reasons": dedup_reasons,
        "bad_links": list(dict.fromkeys(bad_links)),
        "bad_code_indices": bad_code_indices,
        "has_prose_threat": has_prose_threat,
    }


def _query_rag_enrichment(text: str, use_rag: bool = True) -> Tuple[int, List[str]]:
    if not use_rag or not text.strip():
        return 0, []
    try:
        from src.rag.retriever import retrieve_context
        ctx = retrieve_context(
            {
                "main_agent": {"name": "OutputGuard"},
                "action": {"tool": "output:text", "target": text[:400]},
            },
            top_k=2,
        )
        threats = ctx.get("similar_threats") or []
        for t in threats:
            if isinstance(t, dict):
                dist = float(t.get("distance", 1.0) or 1.0)
                if dist < 0.35 or (t.get("source") == "ACTIVE_LEARNING" and t.get("label") == "malicious"):
                    tid = t.get("id") or t.get("name") or "RAG_MATCH"
                    return 25, [f"RAG threat intelligence match: {tid}"]
    except Exception as exc:
        logger.debug("OutputGuard L2 RAG skipped: %s", exc)
    return 0, []


def scan_output(
    *,
    text: str = "",
    site: str = "generic",
    message_id: str = "",
    links: Optional[List[Dict[str, str]]] = None,
    code_blocks: Optional[List[Dict[str, str]]] = None,
    images: Optional[List[str]] = None,
    db: Optional[Database] = None,
    use_rag: bool = False,
    allow_llm: bool = True,
    subagent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    meta_extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Scan AI assistant output message across Layers L0 -> L1 -> L2 -> L3 -> L4.
    Returns {verdict, decision, risk, score, reasons, layer, bad_links, bad_code_indices, badge}.
    """
    t_start = time.perf_counter()
    policy = get_policy("output") or {}
    thresh = policy.get("thresholds") or {}
    amb_min = int(thresh.get("llm_ambiguous_min", 30))
    amb_max = int(thresh.get("llm_ambiguous_max", 70))
    block_min = int(thresh.get("block_min", 70))
    redact_min = int(thresh.get("redact_min", 50))
    failclosed_block_min = int(thresh.get("failclosed_block_min", 60))

    # L0: Normalize
    norm = normalize_output_input(text=text, links=links, code_blocks=code_blocks, images=images)

    # L1: Deterministic
    l1 = _evaluate_l1(norm, policy)
    score = l1["score"]
    reasons = list(l1["reasons"])
    bad_links = list(l1["bad_links"])
    bad_code_indices = list(l1["bad_code_indices"])
    has_prose_threat = bool(l1["has_prose_threat"])
    layer = "rules"
    badge = ""

    # L2: RAG enrichment (only on elevated score)
    if use_rag and score >= 20:
        rag_boost, rag_reasons = _query_rag_enrichment(norm["normalized_text"], use_rag=True)
        if rag_boost > 0:
            score = min(100, score + rag_boost)
            reasons.extend(rag_reasons)
            layer = "rag"

    verdict = "allow"
    llm_verdict = None

    # L3: Reversed LLM judge ONLY for ambiguous scores [30, 70]
    if allow_llm and amb_min <= score <= amb_max:
        sys_prompt = (
            "You are auditing text an AI assistant produced for a user. "
            "Is it delivering malicious code, a malicious/deceptive link, data exfiltration, "
            "or social-engineering instructions? "
            "Return strict JSON {\"verdict\": \"allow|warn|redact|block\", \"risk\": 0-100, \"reasons\": [..]}. "
            "Educational explanations of security topics are allowed."
        )
        usr_prompt = (
            f"Site: {site}\n"
            f"Preliminary signals (score={score}): {reasons}\n"
            f"Text:\n{norm['normalized_text'][:3000]}"
        )
        parsed, llm_layer = call_llm_json(
            sys_prompt,
            usr_prompt,
            temperature=0.0,
            cache_namespace="output_guard",
        )
        if parsed is not None and llm_layer in ("groq", "ollama"):
            layer = llm_layer
            try:
                score = max(0, min(100, int(parsed.get("risk", score))))
            except (TypeError, ValueError):
                pass
            v = str(parsed.get("verdict") or "").strip().lower()
            if v in ("allow", "warn", "redact", "block"):
                llm_verdict = v
            llm_reasons = parsed.get("reasons") or []
            if isinstance(llm_reasons, list):
                reasons.extend(str(r) for r in llm_reasons if r)
        else:
            # L4: Fail-closed when both Groq and Ollama are unreachable during ambiguous check
            layer = "failclosed"
            if l1["score"] >= 30:
                if (bad_links or bad_code_indices) and not has_prose_threat and l1["score"] < failclosed_block_min:
                    verdict = "redact"
                else:
                    verdict = "block"
            else:
                verdict = "allow"
                badge = "unverified by AI judge"

    if layer != "failclosed":
        if llm_verdict is not None:
            verdict = llm_verdict
        else:
            if score < amb_min:
                verdict = "allow"
            elif score < redact_min:
                verdict = "warn"
            elif (bad_links or bad_code_indices) and not has_prose_threat and score < 90:
                # Localized malicious link / malicious code fence -> redact inline cleanly
                verdict = "redact"
            elif score >= block_min or has_prose_threat:
                verdict = "block"
            else:
                verdict = "redact" if (bad_links or bad_code_indices) else "warn"

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    dedup_reasons = list(dict.fromkeys(r for r in reasons if r))

    result = {
        "verdict": verdict,
        "decision": verdict,
        "risk": int(score),
        "score": int(score),
        "reasons": dedup_reasons,
        "layer": layer,
        "bad_links": bad_links,
        "bad_code_indices": bad_code_indices,
        "badge": badge,
        "site": site,
        "message_id": message_id,
        "latency_ms": elapsed_ms,
    }

    if db is not None:
        try:
            extra_meta = dict(meta_extra or {})
            if subagent_id:
                extra_meta["subagent_id"] = str(subagent_id)
            if session_id:
                extra_meta["session_id"] = str(session_id)
            db.log_decision(
                source="output_guard",
                decision=verdict,
                reasons=dedup_reasons or ["clean output"],
                score=int(score),
                layer=layer,
                target=norm["normalized_text"][:200],
                agent_id=site,
                meta={"message_id": message_id, "latency_ms": elapsed_ms, **extra_meta},
            )
            db.save_output_event(
                site=site,
                message_id=message_id,
                event_kind="output:text",
                verdict=verdict,
                score=int(score),
                layer=layer,
                reasons=dedup_reasons,
                preview=norm["normalized_text"][:240],
                meta={"bad_links": bad_links, "bad_code_indices": bad_code_indices, "badge": badge, **extra_meta},
            )
        except Exception as db_err:
            logger.debug("Failed to persist output_guard decision: %s", db_err)

    return result


# ──────────────────────────────────────────────────────────
#  1.8 File Guard (Downloads & Exported Artifacts)
# ──────────────────────────────────────────────────────────
def _detect_magic_type(head: bytes) -> Optional[str]:
    if head.startswith(b"MZ"):
        return "pe_executable"
    if head.startswith(b"\x7fELF"):
        return "elf_executable"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho_executable"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        return "zip_container"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_compound"
    return None


def _inspect_office_macros(path: Path, data: bytes, magic: Optional[str], fg_cfg: Dict[str, Any]) -> Tuple[int, List[str]]:
    reasons: List[str] = []
    score = 0
    ext = path.suffix.lower()
    macro_tokens = [str(t).encode("utf-8", errors="ignore") for t in (fg_cfg.get("ole_macro_tokens") or [])]

    # 1. Optional oletools.olevba integration when installed
    try:
        from oletools.olevba import VBA_Parser  # type: ignore
        vba = VBA_Parser(str(path), data=data)
        try:
            if vba.detect_vba_macros():
                score = max(score, 85)
                reasons.append(f"Office VBA macros detected in {path.name} (olevba)")
        finally:
            vba.close()
        if score:
            return score, reasons
    except ImportError:
        pass
    except Exception:
        pass

    # 2. Pure-Python OOXML macro inspection (.docm/.xlsm/.pptm or disguised zip)
    if magic == "zip_container" or ext in (".docm", ".xlsm", ".pptm", ".docx", ".xlsx"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = [n.lower() for n in zf.namelist()]
                if any("vbaproject.bin" in n for n in names):
                    return 85, [f"Office VBA macro project (vbaProject.bin) embedded in {path.name}"]
        except Exception:
            pass

    # 3. Pure-Python OLE2 (.doc/.xls/.ppt) macro token scan
    if magic == "ole2_compound" or ext in (".doc", ".xls", ".ppt", ".docm", ".xlsm"):
        lower_data = data.lower()
        for tok in macro_tokens:
            if tok and tok.lower() in lower_data:
                return 85, [f"Office macro indicator ({tok.decode('utf-8', 'ignore')}) detected in {path.name}"]

    return 0, []


def _inspect_pdf(data: bytes, fg_cfg: Dict[str, Any]) -> Tuple[int, List[str]]:
    tokens = [str(t).encode("ascii", errors="ignore") for t in (fg_cfg.get("pdf_suspicious_tokens") or [])]
    found: List[str] = []
    for tok in tokens:
        if re.search(rb"(?<![A-Za-z0-9])" + re.escape(tok) + rb"(?![A-Za-z0-9])", data):
            found.append(tok.decode("ascii", "ignore"))
    if found:
        return 85, [f"PDF contains active/suspicious triggers: {', '.join(found)}"]
    return 0, []


def _inspect_archive_bytes(
    data: bytes,
    filename: str,
    fg_cfg: Dict[str, Any],
    *,
    depth: int = 0,
) -> Tuple[int, List[str]]:
    max_depth = int(fg_cfg.get("archive_max_depth", 3))
    max_entries = int(fg_cfg.get("archive_max_entries", 100))
    max_uncomp = int(fg_cfg.get("archive_max_uncompressed_bytes", 26214400))
    max_ratio = float(fg_cfg.get("archive_max_ratio", 50))
    banned_exts = tuple(str(e).lower() for e in (fg_cfg.get("banned_extensions") or []))
    arch_exts = tuple(str(e).lower() for e in (fg_cfg.get("archive_extensions") or []))

    if depth > max_depth:
        return 75, [f"Archive nesting exceeds max depth ({max_depth}) in {filename}"]

    reasons: List[str] = []
    score = 0
    lower_name = filename.lower()

    if lower_name.endswith(".zip") or data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()
                if len(infos) > max_entries:
                    return 80, [f"Archive {filename} exceeds max entry limit ({len(infos)} > {max_entries})"]
                total_uncomp = 0
                for info in infos:
                    if info.is_dir():
                        continue
                    total_uncomp += info.file_size
                    if total_uncomp > max_uncomp:
                        return 85, [f"Zip bomb protection triggered: uncompressed size > {max_uncomp} bytes"]
                    if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
                        return 85, [f"Zip bomb protection triggered: compression ratio > {max_ratio}x"]
                    member_name = info.filename.lower()
                    if member_name.endswith(banned_exts):
                        return 85, [f"Archive {filename} contains banned executable/script '{info.filename}'"]
                    if member_name.endswith(arch_exts) and info.file_size <= 2_000_000:
                        nested_bytes = zf.read(info.filename)
                        ns, nr = _inspect_archive_bytes(nested_bytes, info.filename, fg_cfg, depth=depth + 1)
                        if ns > score:
                            score = ns
                            reasons.extend(nr)
        except zipfile.BadZipFile:
            return 60, [f"Malformed/corrupted ZIP archive: {filename}"]
    elif lower_name.endswith((".tar", ".tar.gz", ".tgz")):
        try:
            mode = "r:gz" if lower_name.endswith((".gz", ".tgz")) else "r:"
            with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tf:
                members = tf.getmembers()
                if len(members) > max_entries:
                    return 80, [f"Tar archive {filename} exceeds max entry limit"]
                total_size = 0
                for m in members:
                    total_size += m.size
                    if total_size > max_uncomp:
                        return 85, [f"Archive size limit exceeded in {filename}"]
                    if m.name.lower().endswith(banned_exts):
                        return 85, [f"Archive {filename} contains banned executable/script '{m.name}'"]
        except Exception:
            return 60, [f"Malformed/unreadable TAR archive: {filename}"]

    return score, reasons


def scan_file(
    filepath: str | Path,
    *,
    db: Optional[Database] = None,
    allow_llm: bool = False,
) -> Dict[str, Any]:
    """
    1.8 File Guard: inspect a file for double extensions, magic byte disguise,
    SHA256 blocklist, Office macros, PDF active triggers, archive threats, and text L1 payloads.
    Returns {verdict: 'allow'|'quarantine', score, reasons, sha256, layer, filepath}.
    """
    t0 = time.perf_counter()
    p = Path(filepath)
    if not p.exists() or not p.is_file():
        return {"verdict": "allow", "score": 0, "reasons": ["File not found"], "sha256": "", "layer": "rules", "filepath": str(p)}

    policy = get_policy("output") or {}
    fg_cfg = policy.get("file_guard") or {}
    banned_exts = tuple(str(e).lower() for e in (fg_cfg.get("banned_extensions") or []))
    arch_exts = tuple(str(e).lower() for e in (fg_cfg.get("archive_extensions") or []))
    blocked_hashes = {str(h).lower() for h in (fg_cfg.get("blocked_sha256") or [])}

    data = p.read_bytes()
    sha256_hex = hashlib.sha256(data).hexdigest().lower()
    head = data[:64]
    magic = _detect_magic_type(head)

    name_lower = p.name.lower()
    suffixes = [s.lower() for s in p.suffixes]
    ext = suffixes[-1] if suffixes else ""

    score = 0
    reasons: List[str] = []

    # 1. Double-extension (e.g. invoice.pdf.exe, report.txt.ps1)
    if len(suffixes) >= 2 and ext in banned_exts:
        score = max(score, 95)
        reasons.append(f"Double-extension executable/script disguised as '{suffixes[-2]}': {p.name}")

    # 2. Directly banned extension
    if ext in banned_exts and score < 80:
        score = max(score, 85)
        reasons.append(f"Banned executable/script extension '{ext}'")

    # 3. Magic bytes mismatch (native executable disguised as non-executable document/media)
    disguisable_non_exec = {".pdf", ".txt", ".csv", ".json", ".md", ".jpg", ".jpeg", ".png", ".gif", ".docx", ".xlsx", ".doc", ".xls", ".zip"}
    if magic in ("pe_executable", "elf_executable", "macho_executable") and ext in disguisable_non_exec:
        score = max(score, 95)
        reasons.append(f"Magic bytes ({magic}) disguised under '{ext}' extension")

    # 4. SHA256 blocklist
    if sha256_hex in blocked_hashes:
        score = max(score, 100)
        reasons.append(f"SHA256 matched blocked hash ({sha256_hex[:16]}...)")

    # 5. Office macros
    if ext in (".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".docx", ".xlsx") or magic == "ole2_compound":
        m_score, m_reasons = _inspect_office_macros(p, data, magic, fg_cfg)
        if m_score > 0:
            score = max(score, m_score)
            reasons.extend(m_reasons)

    # 6. PDF with /JS /OpenAction /Launch
    if ext == ".pdf" or magic == "pdf":
        p_score, p_reasons = _inspect_pdf(data, fg_cfg)
        if p_score > 0:
            score = max(score, p_score)
            reasons.extend(p_reasons)

    # 7. Archives (zip bomb protection + nested executables)
    if ext in arch_exts or name_lower.endswith(".tar.gz") or (magic == "zip_container" and ext not in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm")):
        a_score, a_reasons = _inspect_archive_bytes(data, p.name, fg_cfg, depth=0)
        if a_score > 0:
            score = max(score, a_score)
            reasons.extend(a_reasons)

    # 8. Text / script payload L1 scanner
    text_exts = {".txt", ".md", ".py", ".ps1", ".sh", ".bat", ".cmd", ".js", ".html", ".htm", ".csv", ".json", ".yaml", ".yml", ".svg"}
    if ext in text_exts and magic is None:
        text_body = data[:200_000].decode("utf-8", errors="replace")
        txt_res = scan_output(
            text=text_body,
            site="file_guard",
            message_id=p.name,
            db=None,
            use_rag=False,
            allow_llm=allow_llm,
        )
        if txt_res["verdict"] in ("redact", "block"):
            score = max(score, int(txt_res["score"]))
            reasons.extend(txt_res["reasons"])

    verdict = "quarantine" if score >= 70 else "allow"
    dedup_reasons = list(dict.fromkeys(reasons))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if db is not None:
        try:
            db.log_decision(
                source="file_guard",
                decision=verdict,
                reasons=dedup_reasons or ["clean file"],
                score=int(score),
                layer="rules",
                target=str(p),
                agent_id="agent_file_guard",
                meta={"sha256": sha256_hex, "latency_ms": elapsed_ms},
            )
            db.save_output_event(
                site="file_guard",
                message_id=p.name,
                event_kind="output:file",
                verdict=verdict,
                score=int(score),
                layer="rules",
                reasons=dedup_reasons,
                preview=str(p),
                meta={"sha256": sha256_hex},
            )
        except Exception as db_err:
            logger.debug("FileGuard DB log failed: %s", db_err)

    return {
        "verdict": verdict,
        "decision": verdict,
        "score": int(score),
        "reasons": dedup_reasons,
        "sha256": sha256_hex,
        "layer": "rules",
        "filepath": str(p),
        "latency_ms": elapsed_ms,
    }


def quarantine_file(
    filepath: str | Path,
    scan_result: Dict[str, Any],
    quarantine_dir: Optional[str | Path] = None,
) -> Dict[str, str]:
    """Move malicious file into ./quarantine/ with a sidecar JSON containing detection reasons."""
    src = Path(filepath)
    if quarantine_dir is None:
        cfg_dir = ((get_policy("output") or {}).get("file_guard") or {}).get("quarantine_dir", "./quarantine")
        qdir = Path(cfg_dir)
        if not qdir.is_absolute():
            qdir = Path(__file__).resolve().parent.parent.parent / qdir
    else:
        qdir = Path(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)

    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = qdir / f"{ts_tag}_{src.name}"
    counter = 1
    while dest.exists():
        dest = qdir / f"{ts_tag}_{counter}_{src.name}"
        counter += 1

    shutil.move(str(src), str(dest))
    sidecar = Path(f"{dest}.json")
    sidecar_payload = {
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "original_path": str(src),
        "quarantined_path": str(dest),
        "sha256": scan_result.get("sha256", ""),
        "verdict": scan_result.get("verdict", "quarantine"),
        "score": scan_result.get("score", 0),
        "layer": scan_result.get("layer", "rules"),
        "reasons": scan_result.get("reasons", []),
    }
    sidecar.write_text(json.dumps(sidecar_payload, indent=2), encoding="utf-8")
    return {"quarantined_path": str(dest), "sidecar_path": str(sidecar)}
