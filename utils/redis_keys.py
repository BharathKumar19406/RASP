class RedisKeyBuilder:

    @staticmethod
    def rate_limit_token_bucket(ip: str, endpoint: str) -> str:
        return f"ratelimit:token_bucket:{ip}:{endpoint}"

    @staticmethod
    def rate_limit_sliding_window(ip: str, endpoint: str) -> str:
        return f"ratelimit:sliding_window:{ip}:{endpoint}"

    @staticmethod
    def rate_limit_fixed_window(ip: str, endpoint: str) -> str:
        return f"ratelimit:fixed_window:{ip}:{endpoint}"

    @staticmethod
    def rate_limit_adaptive(ip: str, endpoint: str) -> str:
        return f"ratelimit:adaptive:{ip}:{endpoint}"

    @staticmethod
    def rate_limit_counter(ip: str, endpoint: str) -> str:
        return f"ratelimit:counter:{ip}:{endpoint}"

    @staticmethod
    def brute_force_attempts(ip: str, endpoint: str) -> str:
        return f"tool_aware:brute_force:{ip}:{endpoint}"

    @staticmethod
    def fuzzing_attempts(ip: str, endpoint: str) -> str:
        return f"tool_aware:fuzzing:{ip}:{endpoint}"

    @staticmethod
    def endpoint_tracking(ip: str) -> str:
        return f"tool_aware:endpoints:{ip}"

    @staticmethod
    def blocked_ip(ip: str) -> str:
        return f"blocked:{ip}"

    @staticmethod
    def baseline_profile(endpoint: str, method: str) -> str:
        return f"baseline:{endpoint}:{method}"

    @staticmethod
    def baseline_stats(endpoint: str, method: str) -> str:
        return f"baseline_stats:{endpoint}:{method}"

    @staticmethod
    def anomaly_scores(ip: str) -> str:
        return f"anomaly:{ip}"

    @staticmethod
    def feature_distribution(endpoint: str) -> str:
        return f"features:{endpoint}"

    @staticmethod
    def drift_state(endpoint: str) -> str:
        return f"drift:{endpoint}"

    @staticmethod
    def drift_history(endpoint: str) -> str:
        return f"drift_history:{endpoint}"

    @staticmethod
    def session(session_id: str) -> str:
        return f"session:{session_id}"

    @staticmethod
    def user_profile(user_id: str) -> str:
        return f"user:{user_id}"

    @staticmethod
    def cache_key(namespace: str, identifier: str) -> str:
        return f"cache:{namespace}:{identifier}"

    @staticmethod
    def attack_stats(endpoint: str) -> str:
        return f"stats:attacks:{endpoint}"

    @staticmethod
    def request_rate(endpoint: str) -> str:
        return f"metrics:requests:{endpoint}"
