from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request, Response
import traceback
from .feature_extractor import extract_features
from .baseline_profiler import update_baseline
from .drift_analyzer import detect_drift
from .classifier import classify_attack
from .mitigator import is_blocked, apply_mitigation
from .rate_limiter import RateLimiter
from .tool_aware_rate_limiter import ToolAwareRateLimiter
from config.settings import settings
from config.constants import WHITELIST_IPS, get_risk_level
from monitoring.logger import log_event, log_rate_limit_violation

class RASPMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.rate_limiter = RateLimiter(settings.RATE_LIMIT_STRATEGY)
        self.tool_aware_limiter = ToolAwareRateLimiter()
    
    async def dispatch(self, request: Request, call_next):
        if "/health" in request.url.path:
            return await call_next(request)

        ip = request.client.host if request.client else "127.0.0.1"
        endpoint = request.url.path
        user_agent = request.headers.get("user-agent", "")
        
        # Read body for analysis (Starlette caches request.body() for downstream handlers)
        body_bytes = await request.body()
        body_sample = body_bytes.decode("utf-8", errors="ignore")[:2000]
        features = extract_features(request, body_sample)

        # ==================== BLOCKED IP CHECK ====================
        if is_blocked(ip):
            block_reason = "IP temporarily blocked"
            log_event(
                features,
                drift_score=0.0,
                risk_level="HIGH",
                attack={
                    "type": "Blocked IP Access",
                    "category": "BLOCKED_IP",
                    "confidence": 1.0,
                    "risk_level": "HIGH",
                    "evidence": ["active_ip_block"],
                    "description": f"Request denied from temporarily blocked IP on endpoint: {endpoint}",
                },
                body_sample=body_sample,
                is_blocked=True,
                block_reason=block_reason,
            )
            return Response(block_reason, status_code=403)
        
        # ==================== INTERCHANGEABLE + TOOL-AWARE RATE LIMITING ====================
        if settings.RATE_LIMITING_ENABLED and ip not in WHITELIST_IPS:
            # Determine endpoint or attack-tool limit, then enforce via configured strategy
            limit_config = self.tool_aware_limiter.get_adaptive_limit(
                ip, endpoint, user_agent, body_sample
            )
            max_requests = limit_config["max_requests"]
            window_seconds = limit_config["window_seconds"]
            is_strict = limit_config.get("risk_level", "LOW") != "LOW"
            limiter_endpoint = f"strict:{endpoint}" if is_strict else (endpoint.rstrip("/") or "/")

            allowed, rate_info = self.rate_limiter.check_rate_limit(
                ip, limiter_endpoint, max_requests, window_seconds
            )
            rate_info.update({
                "max": max_requests,
                "reason": limit_config.get("reason", "Rate limit exceeded"),
                "risk_level": limit_config.get("risk_level", "MEDIUM"),
                "tool": limit_config.get("tool"),
                "pattern": limit_config.get("pattern"),
            })
            
            if not allowed:
                if settings.TRACK_RATE_LIMIT_VIOLATIONS:
                    log_rate_limit_violation(ip, endpoint, rate_info)
                
                tool_info = rate_info.get("tool", "")
                pattern_info = rate_info.get("pattern", "")
                if tool_info:
                    message = (
                        f"Rate limit exceeded: Attack tool detected ({tool_info.upper()}). "
                        f"Max {rate_info['max']} requests per {rate_info['reset_in']} seconds."
                    )
                elif pattern_info:
                    message = (
                        f"Rate limit exceeded: {pattern_info.upper()} attack detected. "
                        f"Max {rate_info['max']} requests per {rate_info['reset_in']} seconds."
                    )
                else:
                    message = (
                        f"Rate limit exceeded: {rate_info['max']} requests per {rate_info['reset_in']} seconds. "
                        f"Strategy: {rate_info.get('strategy', settings.RATE_LIMIT_STRATEGY)}. "
                        f"Reason: {rate_info['reason']}"
                    )

                log_event(
                    features,
                    drift_score=0.0,
                    risk_level="HIGH" if is_strict else "MEDIUM",
                    attack={
                        "type": f"Rate Limit Violation ({rate_info.get('strategy', settings.RATE_LIMIT_STRATEGY)})",
                        "category": "RATE_LIMIT",
                        "confidence": 0.95 if is_strict else 0.90,
                        "risk_level": "HIGH" if is_strict else "MEDIUM",
                        "evidence": [rate_info.get("strategy", settings.RATE_LIMIT_STRATEGY), pattern_info or tool_info or "rate_threshold"],
                        "description": message,
                    },
                    body_sample=body_sample,
                    is_blocked=True,
                    block_reason=message,
                )

                if settings.BLOCK_ON_RATE_LIMIT:
                    apply_mitigation("block", ip)

                return Response(message, status_code=429)
        
        # ==================== RASP SECURITY ANALYSIS ====================
        try:
            method = request.method
            
            # Update baseline and track adaptation
            adaptation_info = update_baseline(endpoint, method, features)
            drift_score = detect_drift(endpoint, method, features.body_size)
            
            # Classify attacks (behavioral + static pattern detectors)
            attack = classify_attack(
                endpoint=endpoint,
                method=method,
                body=body_sample,
                headers=dict(request.headers),
                features=features,
                drift_score=drift_score,
                ip=ip,
                response_status=200
            )
            risk_level = get_risk_level(drift_score)
            
            # Block on multiple conditions:
            # 1. HIGH drift score (behavioral anomaly)
            # 2. CRITICAL/HIGH risk attack detected (SQLi, XSS, CmdI, Path Traversal, XXE, SSRF, JWT/Auth Abuse, tool, brute force)
            block_request = False
            block_reason = ""
            
            if risk_level == "HIGH":
                block_request = True
                block_reason = "High-risk behavioral anomaly"
            elif attack.get("risk_level") in ["CRITICAL", "HIGH"]:
                block_request = True
                block_reason = f"Attack detected: {attack.get('type', 'Unknown')}"
            
            # Log event with adaptation info and blocked status
            log_event(
                features,
                drift_score,
                risk_level,
                attack,
                adaptation_info,
                body_sample,
                is_blocked=block_request,
                block_reason=block_reason,
            )
            
            if block_request:
                apply_mitigation("block", ip)
                return Response(f"Request blocked: {block_reason}", status_code=403)

        except Exception as e:
            print(f"⚠️ RASP ERROR: {e}")
            traceback.print_exc()

        return await call_next(request)
