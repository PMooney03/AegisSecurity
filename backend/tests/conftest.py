import os

os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///./pytest-bootstrap.db")
os.environ.setdefault("SENTINEL_ADMIN_USERNAME", "admin")
os.environ.setdefault("SENTINEL_ADMIN_PASSWORD", "correct-horse-battery")
