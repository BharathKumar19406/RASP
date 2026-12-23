import hashlib
from typing import Tuple

def hash_ip(ip: str, length: int = 16) -> str:
    if not ip:
        return "unknown"
    try:
        return hashlib.sha256(ip.encode()).hexdigest()[:length]
    except Exception as e:
        print(f"⚠️ Error hashing IP: {e}")
        return "error"

def hash_endpoint(endpoint: str, method: str = "GET", length: int = 16) -> str:
    if not endpoint:
        return "unknown"
    try:
        combined = f"{method}:{endpoint}"
        return hashlib.sha256(combined.encode()).hexdigest()[:length]
    except Exception as e:
        print(f"⚠️ Error hashing endpoint: {e}")
        return "error"

def hash_body(body: str, length: int = 16) -> str:
    if not body:
        return hashlib.sha256(b"").hexdigest()[:length]
    try:
        return hashlib.sha256(body.encode()).hexdigest()[:length]
    except Exception as e:
        print(f"⚠️ Error hashing body: {e}")
        return "error"

def hash_user(user_id: str, salt: str = "", length: int = 16) -> str:
    if not user_id:
        return "unknown"
    try:
        data = f"{user_id}{salt}".encode()
        return hashlib.sha256(data).hexdigest()[:length]
    except Exception as e:
        print(f"⚠️ Error hashing user: {e}")
        return "error"

def hash_request_signature(ip: str, endpoint: str, method: str, body_hash: str) -> str:
    try:
        signature = f"{ip}:{endpoint}:{method}:{body_hash}"
        return hashlib.sha256(signature.encode()).hexdigest()[:16]
    except Exception as e:
        print(f"⚠️ Error creating request signature: {e}")
        return "error"

def verify_data_integrity(data: str, known_hash: str) -> bool:
    try:
        computed_hash = hashlib.sha256(data.encode()).hexdigest()
        return computed_hash == known_hash
    except Exception as e:
        print(f"⚠️ Error verifying data integrity: {e}")
        return False
