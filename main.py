
import ctypes
import os
import time

import psycopg
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="ShieldCore API",
    version="1.1.0",
    description="C++ powered AI security guardrail API"
)

# Frontend erişim izni
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://akinfurkan12.github.io"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# API istek modeli
class GuardRequest(BaseModel):
    api_key: str = Field(..., min_length=1, max_length=128)
    prompt: str = Field(default="", max_length=20000)
    sql: str = Field(default="", max_length=10000)
    endpoint: str = Field(default="", max_length=2048)


# PostgreSQL bağlantısı
DATABASE_URL = os.getenv("DATABASE_URL")
database_ready = False


def init_database():
    global database_ready

    if not DATABASE_URL:
        print("DATABASE_URL is not configured.")
        database_ready = False
        return

    try:
        with psycopg.connect(
            DATABASE_URL,
            connect_timeout=10
        ) as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS customers (
                    id BIGSERIAL PRIMARY KEY,
                    name VARCHAR(150),
                    email VARCHAR(255) UNIQUE,
                    plan VARCHAR(30) NOT NULL DEFAULT 'free',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS api_keys (
                    id BIGSERIAL PRIMARY KEY,
                    customer_id BIGINT NOT NULL
                        REFERENCES customers(id) ON DELETE CASCADE,
                    key_hash CHAR(64) NOT NULL UNIQUE,
                    key_prefix VARCHAR(20) NOT NULL,
                    plan VARCHAR(30) NOT NULL DEFAULT 'free',
                    monthly_limit BIGINT NOT NULL DEFAULT 10000,
                    requests_used BIGINT NOT NULL DEFAULT 0,
                    period_start DATE NOT NULL DEFAULT CURRENT_DATE,
                    revoked_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS usage_logs (
                    id BIGSERIAL PRIMARY KEY,
                    api_key_id BIGINT
                        REFERENCES api_keys(id) ON DELETE SET NULL,
                    safe BOOLEAN NOT NULL,
                    reason VARCHAR(50) NOT NULL,
                    latency_us DOUBLE PRECISION NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_api_keys_customer
                ON api_keys(customer_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_usage_logs_api_key
                ON usage_logs(api_key_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_usage_logs_created
                ON usage_logs(created_at)
            """)

        database_ready = True
        print("ShieldCore PostgreSQL database initialized.")

    except Exception as error:
        database_ready = False
        print("PostgreSQL initialization failed:", str(error))


@app.on_event("startup")
def startup_event():
    init_database()


# C++ motorunu yükle
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

lib_name = "guardrail.so" if os.name != "nt" else "guardrail.dll"
lib_path = os.path.join(BASE_DIR, lib_name)
rules_path = os.path.join(BASE_DIR, "rules.json")

guard = None
rules_loaded = False

if os.path.exists(lib_path):
    guard = ctypes.CDLL(lib_path)

    guard.LoadRules.argtypes = [ctypes.c_char_p]
    guard.LoadRules.restype = ctypes.c_bool

    guard.CheckPromptSafe.argtypes = [ctypes.c_char_p]
    guard.CheckPromptSafe.restype = ctypes.c_bool

    guard.CheckSQLSafe.argtypes = [ctypes.c_char_p]
    guard.CheckSQLSafe.restype = ctypes.c_bool

    guard.CheckEndpointSafe.argtypes = [ctypes.c_char_p]
    guard.CheckEndpointSafe.restype = ctypes.c_bool

    rules_loaded = bool(
        guard.LoadRules(rules_path.encode("utf-8"))
    )

    if not rules_loaded:
        raise RuntimeError("Could not load rules.json")


@app.get("/")
def root():
    return {
        "status": "online",
        "cpp_engine_loaded": guard is not None,
        "rules_loaded": rules_loaded,
        "database_connected": database_ready
    }


@app.get("/health")
def health():
    return {
        "status": "healthy" if guard is not None and rules_loaded else "unhealthy",
        "cpp_engine_loaded": guard is not None,
        "rules_loaded": rules_loaded,
        "database_connected": database_ready
    }


@app.post("/v1/guard")
async def check_guardrail(data: GuardRequest):

    # Mevcut demo API anahtarı korunuyor.
    if data.api_key != "sk-demo-free-tier":
        raise HTTPException(
            status_code=401,
            detail="Invalid API Key"
        )

    if guard is None or not rules_loaded:
        raise HTTPException(
            status_code=503,
            detail="C++ engine or security rules unavailable"
        )

    t0 = time.perf_counter_ns()

    p_safe = guard.CheckPromptSafe(
        data.prompt.encode("utf-8")
    )

    s_safe = guard.CheckSQLSafe(
        data.sql.encode("utf-8")
    )

    e_safe = guard.CheckEndpointSafe(
        data.endpoint.encode("utf-8")
    )

    elapsed_us = round(
        (time.perf_counter_ns() - t0) / 1000.0,
        2
    )

    if not p_safe:
        reason = "PROMPT_INJECTION"
    elif not s_safe:
        reason = "DANGEROUS_SQL"
    elif not e_safe:
        reason = "SENSITIVE_ENDPOINT"
    else:
        reason = "CLEAN"

    return {
        "safe": reason == "CLEAN",
        "reason": reason,
        "latency_us": elapsed_us
    }
