import json
from typing import Any, Optional, Dict
from storage.redis_client import get_redis

def get_json(key: str, default: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    try:
        r = get_redis()
        data = r.get(key)
        if data:
            return json.loads(data)
        return default or {}
    except Exception as e:
        print(f"⚠️ Error retrieving JSON from Redis: {e}")
        return default or {}

def set_json(key: str, value: Dict[str, Any], expire: Optional[int] = None) -> bool:
    try:
        r = get_redis()
        serialized = json.dumps(value)
        r.set(key, serialized)
        if expire:
            r.expire(key, expire)
        return True
    except Exception as e:
        print(f"⚠️ Error storing JSON in Redis: {e}")
        return False

def update_json(key: str, updates: Dict[str, Any], expire: Optional[int] = None) -> Dict[str, Any]:
    try:
        r = get_redis()
        existing = get_json(key, {})
        existing.update(updates)
        set_json(key, existing, expire)
        return existing
    except Exception as e:
        print(f"⚠️ Error updating JSON in Redis: {e}")
        return updates

def delete_json(key: str) -> bool:
    try:
        r = get_redis()
        r.delete(key)
        return True
    except Exception as e:
        print(f"⚠️ Error deleting JSON from Redis: {e}")
        return False

def exists_json(key: str) -> bool:
    try:
        r = get_redis()
        return r.exists(key) > 0
    except Exception as e:
        print(f"⚠️ Error checking Redis key: {e}")
        return False

def batch_get_json(keys: list) -> Dict[str, Dict[str, Any]]:
    try:
        r = get_redis()
        pipe = r.pipeline()
        for key in keys:
            pipe.get(key)
        results = pipe.execute()

        return {
            key: json.loads(result) if result else {}
            for key, result in zip(keys, results)
        }
    except Exception as e:
        print(f"⚠️ Error batch retrieving JSON from Redis: {e}")
        return {key: {} for key in keys}
