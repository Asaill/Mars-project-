"""Redis result cache (optional: off when REDIS_URL is not set)."""

import json
import logging

from app import config

log = logging.getLogger("uvicorn.error")
_clients = {}


def _client():
    url = config.get("REDIS_URL")
    if not url:
        return None
    if url not in _clients:
        import redis

        _clients[url] = redis.Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2)
    return _clients[url]


def get(key):
    try:
        client = _client()
        value = client and client.get("mars:" + key)
        return json.loads(value) if value else None
    except Exception:
        log.warning("Redis unavailable. Running without cache.")
        return None


def put(key, data):
    try:
        client = _client()
        if client:
            client.setex("mars:" + key, config.get("CACHE_TTL"), json.dumps(data))
    except Exception:
        log.warning("Redis unavailable. Result saved only to the database.")
