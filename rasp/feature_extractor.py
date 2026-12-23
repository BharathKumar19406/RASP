import base64
import json
import re
import time
from dataclasses import dataclass, field
from typing import List
from urllib.parse import unquote_plus
from fastapi import Request
from utils.crypto import hash_ip

@dataclass
class RequestFeatures:
    endpoint: str
    method: str
    ip: str
    ip_hash: str
    user_agent: str
    body_size: int
    param_count: int
    has_sql: bool
    has_xss: bool
    has_path_traversal: bool
    has_ssr: bool
    has_jwt: bool
    has_cmd_injection: bool = False
    has_xxe: bool = False
    has_jwt_abuse: bool = False
    jwt_abuse_reasons: List[str] = field(default_factory=list)

def _decode_jwt_segment(segment: str):
    padded = segment + "=" * (-len(segment) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(decoded.decode("utf-8"))

def _analyze_jwt_auth(auth_header: str, full_request_text: str) -> tuple[bool, bool, List[str]]:
    reasons: List[str] = []
    has_jwt = False

    if auth_header and auth_header.lower().startswith("bearer "):
        has_jwt = True
        token = auth_header[7:].strip()
        if not token:
            reasons.append("empty_bearer_token")
        else:
            parts = token.split(".")
            if len(parts) != 3 or not parts[0] or not parts[1]:
                reasons.append("malformed_jwt")
            else:
                try:
                    header = _decode_jwt_segment(parts[0])
                    if not isinstance(header, dict):
                        reasons.append("invalid_jwt_header")
                    else:
                        alg = str(header.get("alg", "")).strip().lower()
                        if alg in ("", "none"):
                            reasons.append("jwt_alg_none")
                        elif not parts[2]:
                            reasons.append("jwt_missing_signature")
                except Exception:
                    reasons.append("invalid_jwt_header")

                try:
                    payload = _decode_jwt_segment(parts[1])
                    if not isinstance(payload, dict):
                        reasons.append("invalid_jwt_payload")
                    elif "exp" in payload:
                        exp = float(payload["exp"])
                        if exp < time.time():
                            reasons.append("jwt_expired_token")
                except Exception:
                    reasons.append("invalid_jwt_payload")

    if re.search(r'(?i)"alg"\s*:\s*"none"|eyJhbGciOiJub25l', full_request_text):
        if "jwt_alg_none" not in reasons:
            reasons.append("jwt_alg_none")

    return has_jwt, bool(reasons), reasons

def _fully_unquote(value: str, max_rounds: int = 3) -> str:
    current = value
    for _ in range(max_rounds):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current

def extract_features(request: Request, body: str) -> RequestFeatures:
    endpoint = request.url.path
    method = request.method
    ip = request.client.host if request.client else "127.0.0.1"
    ip_hash = hash_ip(ip)
    ua = request.headers.get("user-agent", "")
    auth_header = request.headers.get("authorization", "")

    body_size = len(body)
    param_count = len(request.query_params)

    decoded_path = _fully_unquote(endpoint)
    decoded_query = _fully_unquote(request.url.query)
    decoded_body = _fully_unquote(body)
    full_request_text = f"{endpoint} {decoded_path} ?{request.url.query} ?{decoded_query} {body} {decoded_body}"

    has_sql = bool(re.search(r"(?i)(union\s+select|or\s+1\s*=\s*1|' OR '|drop\s+table|delete\s+from|insert\s+into|sleep\(|benchmark\(|(?:'|\"|\)|\d|\s|;)--(?:\s|$)|'--)", full_request_text))
    has_xss = bool(re.search(r"<script|<iframe|javascript:|alert\(|<[^>]*\bon\w+\s*=", full_request_text, re.IGNORECASE))
    has_path_traversal = bool(re.search(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|windows/system32|boot\.ini", full_request_text, re.IGNORECASE))
    has_ssr = bool(re.search(r"127\.0\.0\.1|localhost|169\.254\.169\.254|metadata\.google\.internal|\[::1\]|0\.0\.0\.0|\b2130706433\b|0x7f000001", full_request_text, re.IGNORECASE))
    has_cmd_injection = bool(
        re.search(
            r"(;\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|netcat|ncat|python|perl|php|rm|chmod|powershell|cmd)\b"
            r"|&&\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|netcat|ncat|python|perl|php|rm|chmod|powershell|cmd)\b"
            r"|\|\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|netcat|ncat|python|perl|php|rm|chmod|powershell|cmd)\b"
            r"|\$\([^)]+\)|`[^`]+`)",
            full_request_text,
            re.IGNORECASE,
        )
    )
    has_xxe = bool(
        re.search(r"(?i)<!DOCTYPE[^>]*>|<!ENTITY\s+", full_request_text)
        and re.search(r"(?i)(<!ENTITY|SYSTEM\s|PUBLIC\s)", full_request_text)
    )
    has_jwt, has_jwt_abuse, jwt_abuse_reasons = _analyze_jwt_auth(auth_header, full_request_text)

    return RequestFeatures(
        endpoint=endpoint,
        method=method,
        ip=ip,
        ip_hash=ip_hash,
        user_agent=ua,
        body_size=body_size,
        param_count=param_count,
        has_sql=has_sql,
        has_xss=has_xss,
        has_path_traversal=has_path_traversal,
        has_ssr=has_ssr,
        has_jwt=has_jwt,
        has_cmd_injection=has_cmd_injection,
        has_xxe=has_xxe,
        has_jwt_abuse=has_jwt_abuse,
        jwt_abuse_reasons=jwt_abuse_reasons,
    )
