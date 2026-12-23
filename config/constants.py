RISK_THRESHOLDS = {
    "HIGH": 30,
    "MEDIUM": 15,
    "LOW": 0,
}

def get_risk_level(drift_score: float) -> str:
    if drift_score >= RISK_THRESHOLDS["HIGH"]:
        return "HIGH"
    elif drift_score >= RISK_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    else:
        return "LOW"

RATE_LIMIT_DEFAULTS = {
    "enabled": True,
    "strategy": "token_bucket",
    "default_requests": 10,
    "window_seconds": 1,
    "block_on_limit": True,
    "block_duration": 300,
    "track_violations": True,
}

ENDPOINT_RATE_LIMITS = {
    "default": {"max_requests": 10, "window_seconds": 1},
    "/login": {"max_requests": 5, "window_seconds": 60},
    "/api/auth": {"max_requests": 5, "window_seconds": 60},
    "/api/users": {"max_requests": 10, "window_seconds": 1},
    "/upload": {"max_requests": 2, "window_seconds": 1},
    "/export": {"max_requests": 1, "window_seconds": 10},
}

WHITELIST_IPS = [
    "127.0.0.1",
    "::1",
]

BASELINE_CONFIG = {
    "min_samples": 50,
    "update_frequency": 100,
    "anomaly_threshold": 2.0,
    "ttl_seconds": 86400,
}

DRIFT_CONFIG = {
    "window_size": 100,
    "drift_threshold": 0.15,
    "min_change_significance": 5,
}

FEATURE_BOUNDARIES = {
    "max_params": 50,
    "max_body_size": 10 * 1024,
    "max_url_length": 2048,
    "max_header_count": 100,
}

CONFIDENCE_LEVELS = {
    "HIGH": 0.8,
    "MEDIUM": 0.5,
    "LOW": 0.3,
}

ADAPTATION_CONFIG = {
    "enabled": True,
    "baseline_shift_threshold": 0.2,
    "cooldown_seconds": 300,
    "max_adaptation_level": 5,
}

MITIGATION_CONFIG = {
    "safe_mode": True,
    "log_mitigations": True,
    "block_dangerous": True,
}

LOGGING_CONFIG = {
    "level": "INFO",
    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    "file": "rasp.log",
    "max_file_size": 10 * 1024 * 1024,
    "backup_count": 5,
}

VIOLATION_LOG_CONFIG = {
    "enabled": True,
    "file": "rate_limit_violations.log",
    "attack_log_file": "attack_logs.log",
}

REDIS_CONFIG = {
    "host": "localhost",
    "port": 6379,
    "db": 0,
    "default_ttl": 3600,
    "connection_timeout": 5,
}

DATABASE_CONFIG = {
    "url": "sqlite:///./rasp.db",
    "echo": False,
}

HTTP_CODES = {
    "OK": 200,
    "BAD_REQUEST": 400,
    "FORBIDDEN": 403,
    "RATE_LIMIT": 429,
    "SERVER_ERROR": 500,
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}

DETECTION_PATTERNS = {

    "SQL_KEYWORDS": r"(?i)(union\s+select|or\s+1\s*=\s*1|drop\s+table|delete\s+from|insert\s+into)",

    "XSS_TAGS": r"(?i)(<script|javascript:|on\w+\s*=|<iframe)",

    "COMMAND_INJECTION": r"(;\s*cat\s|&&\s*id|[`$]\s*\(|\|\s*ls)",

    "PATH_TRAVERSAL": r"(\.\./|\.\.\\|%2e%2e)",

    "XXE": r"(?i)(<!DOCTYPE|<!ENTITY|SYSTEM)",
}
