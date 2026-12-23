from config.settings import settings
import redis

_r = None
def get_redis():
    global _r
    if _r is None:
        try:
            _r = redis.from_url(settings.REDIS_URL, decode_responses=True)
            # Test connection
            _r.ping()
        except Exception as e:
            print(f"⚠️ Redis connection failed ({e}), using fake Redis for testing")
            import fakeredis
            _r = fakeredis.FakeStrictRedis(decode_responses=True)
    return _r
