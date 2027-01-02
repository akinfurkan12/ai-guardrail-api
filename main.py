
import ctypes
import hashlib
import hmac
import os
import secrets
import time
from datetime import date

import psycopg
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


# =====================================================
# 1. APPLICATION
# =====================================================

app = FastAPI(
    title="ShieldCore API",
    version="1.2.0",
    description="C++ powered AI security guardrail API"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://akinfurkan12.github.io"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"]
)


# =====================================================
# 2. CONFIGURATION
# =====================================================

DATABASE_URL = os.getenv("DATABASE_URL")
ADMIN_API_TOKEN = os.getenv("ADMIN_API_TOKEN")

DEMO_API_KEY = "sk-demo-free-tier"

PLAN_LIMITS = {
    "free": 10000,
    "pro": 1000000,
    "enterprise": 10000000
}

database_ready = False


# =====================================================
# 3. REQUEST MODELS
# =====================================================

class GuardRequest(BaseModel):
    api_key: str = Field(
        ...,
        min_length=1,
        max_length=128
    )

    prompt: str = Field(
        default="",
        max_length=20000
    )

    sql: str = Field(
        default="",
        max_length=10000
    )

    endpoint: str = Field(
        default="",
        max_length=2048
    )


class CustomerRequest(BaseModel):
    name: str = Field(
        ...,
        min_length=2,
        max_length=150
    )

    email: str = Field(
        ...,
        min_length=5,
        max_length=255
    )

    plan: str = Field(
        default="free",
        pattern="^(free|pro|enterprise)$"
    )


# =====================================================
# 4. DATABASE INITIALIZATION
# =====================================================

def init_database():
    global database_ready

    if not DATABASE_URL:
        print("DATABASE_URL is missing.")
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
                        REFERENCES customers(id)
                        ON DELETE CASCADE,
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
                        REFERENCES api_keys(id)
                        ON DELETE SET NULL,
                    safe BOOLEAN NOT NULL,
                    reason VARCHAR(50) NOT NULL,
                    latency_us DOUBLE PRECISION NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            # Existing database compatibility
            conn.execute("""
                ALTER TABLE api_keys
                ADD COLUMN IF NOT EXISTS requests_used
                BIGINT NOT NULL DEFAULT 0
            """)

            conn.execute("""
                ALTER TABLE api_keys
                ADD COLUMN IF NOT EXISTS period_start
                DATE NOT NULL DEFAULT CURRENT_DATE
            """)

            conn.execute("""
                ALTER TABLE api_keys
                ADD COLUMN IF NOT EXISTS revoked_at
                TIMESTAMPTZ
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
        print("ShieldCore PostgreSQL initialized.")

    except Exception as error:
        database_ready = False
        print("Database initialization failed:", str(error))


@app.on_event("startup")
def startup_event():
    init_database()


# =====================================================
# 5. C++ ENGINE
# =====================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

lib_name = (
    "guardrail.so"
    if os.name != "nt"
    else "guardrail.dll"
)

lib_path = os.path.join(BASE_DIR, lib_name)
rules_path = os.path.join(BASE_DIR, "rules.json")

guard = None
rules_loaded = False

if os.path.exists(lib_path):

    guard = ctypes.CDLL(lib_path)

    guard.LoadRules.argtypes = [
        ctypes.c_char_p
    ]
    guard.LoadRules.restype = ctypes.c_bool

    guard.CheckPromptSafe.argtypes = [
        ctypes.c_char_p
    ]
    guard.CheckPromptSafe.restype = ctypes.c_bool

    guard.CheckSQLSafe.argtypes = [
        ctypes.c_char_p
    ]
    guard.CheckSQLSafe.restype = ctypes.c_bool

    guard.CheckEndpointSafe.argtypes = [
        ctypes.c_char_p
    ]
    guard.CheckEndpointSafe.restype = ctypes.c_bool

    rules_loaded = bool(
        guard.LoadRules(
            rules_path.encode("utf-8")
        )
    )

    if not rules_loaded:
        raise RuntimeError(
            "Could not load rules.json"
        )


# =====================================================
# 6. ADMIN AUTHENTICATION
# =====================================================

def verify_admin(token: str):

    if not ADMIN_API_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Admin authentication is not configured"
        )

    if not hmac.compare_digest(
        token,
        ADMIN_API_TOKEN
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized"
        )


# =====================================================
# 7. HEALTH CHECK
# =====================================================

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
        "status": (
            "healthy"
            if guard is not None and rules_loaded
            else "unhealthy"
        ),
        "cpp_engine_loaded": guard is not None,
        "rules_loaded": rules_loaded,
        "database_connected": database_ready
    }


# =====================================================
# 8. CREATE CUSTOMER AND API KEY
# =====================================================

@app.post("/admin/customers")
def create_customer(
    data: CustomerRequest,
    x_admin_token: str = Header(
        default="",
        alias="X-Admin-Token"
    )
):

    verify_admin(x_admin_token)

    if not database_ready:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        )

    email = data.email.strip().lower()
    name = data.name.strip()

    if not name or "@" not in email:
        raise HTTPException(
            status_code=400,
            detail="Invalid name or email"
        )

    api_key = (
        "sk_live_"
        + secrets.token_urlsafe(32)
    )

    key_hash = hashlib.sha256(
        api_key.encode("utf-8")
    ).hexdigest()

    try:

        with psycopg.connect(
            DATABASE_URL
        ) as conn:

            customer = conn.execute(
                """
                INSERT INTO customers (
                    name,
                    email,
                    plan
                )
                VALUES (%s, %s, %s)
                RETURNING id
                """,
                (
                    name,
                    email,
                    data.plan
                )
            ).fetchone()

            customer_id = customer[0]

            conn.execute(
                """
                INSERT INTO api_keys (
                    customer_id,
                    key_hash,
                    key_prefix,
                    plan,
                    monthly_limit
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    customer_id,
                    key_hash,
                    api_key[:16],
                    data.plan,
                    PLAN_LIMITS[data.plan]
                )
            )

        return {
            "status": "created",
            "customer_id": customer_id,
            "name": name,
            "email": email,
            "plan": data.plan,
            "monthly_limit": PLAN_LIMITS[data.plan],
            "api_key": api_key,
            "message": "Save this API key. It will not be shown again."
        }

    except psycopg.errors.UniqueViolation:

        raise HTTPException(
            status_code=409,
            detail="Customer email already exists"
        )
@app.post("/admin/customers/{customer_id}/rotate-key")
def rotate_customer_key(
    customer_id: int,
    x_admin_token: str = Header(
        default="",
        alias="X-Admin-Token"
    )
):
    verify_admin(x_admin_token)

    if not database_ready:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        )

    new_api_key = (
        "sk_live_" + secrets.token_urlsafe(32)
    )

    key_hash = hashlib.sha256(
        new_api_key.encode("utf-8")
    ).hexdigest()

    try:
        with psycopg.connect(DATABASE_URL) as conn:

            customer = conn.execute(
                """
                SELECT plan FROM customers
                WHERE id = %s
                """,
                (customer_id,)
            ).fetchone()

            if not customer:
                raise HTTPException(
                    status_code=404,
                    detail="Customer not found"
                )

            plan = customer[0]

            conn.execute(
                """
                UPDATE api_keys
                SET revoked_at = NOW()
                WHERE customer_id = %s
                  AND revoked_at IS NULL
                """,
                (customer_id,)
            )

            conn.execute(
                """
                INSERT INTO api_keys (
                    customer_id,
                    key_hash,
                    key_prefix,
                    plan,
                    monthly_limit
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    customer_id,
                    key_hash,
                    new_api_key[:16],
                    plan,
                    PLAN_LIMITS[plan]
                )
            )

        return {
            "status": "rotated",
            "customer_id": customer_id,
            "api_key": new_api_key,
            "message": "Save this API key. It will not be shown again."
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="API key rotation failed"
        )

# =====================================================
# 9. API KEY AUTHENTICATION
# =====================================================

def get_api_key_record(api_key: str):

    key_hash = hashlib.sha256(
        api_key.encode("utf-8")
    ).hexdigest()

    with psycopg.connect(
        DATABASE_URL
    ) as conn:

        record = conn.execute(
            """
            SELECT
                id,
                monthly_limit,
                requests_used,
                period_start,
                revoked_at
            FROM api_keys
            WHERE key_hash = %s
            """,
            (key_hash,)
        ).fetchone()

    return record


# =====================================================
# 10. GUARDRAIL ENGINE
# =====================================================

@app.post("/v1/guard")
def check_guardrail(data: GuardRequest):

    if guard is None or not rules_loaded:
        raise HTTPException(
            status_code=503,
            detail="C++ engine unavailable"
        )

    is_demo = (
        data.api_key == DEMO_API_KEY
    )

    key_record = None

    if not is_demo:

        if not database_ready:
            raise HTTPException(
                status_code=503,
                detail="Database unavailable"
            )

        try:
            key_record = get_api_key_record(
                data.api_key
            )

        except Exception:
            raise HTTPException(
                status_code=503,
                detail="Database query failed"
            )

        if not key_record:
            raise HTTPException(
                status_code=401,
                detail="Invalid API Key"
            )

        if key_record[4] is not None:
            raise HTTPException(
                status_code=401,
                detail="API Key revoked"
            )

    # Run C++ checks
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

    safe = reason == "CLEAN"

    # Record customer usage
    if not is_demo:

        try:

            with psycopg.connect(
                DATABASE_URL
            ) as conn:

                # Lock this API key during quota update
                current = conn.execute(
                    """
                    SELECT
                        monthly_limit,
                        requests_used,
                        period_start,
                        revoked_at
                    FROM api_keys
                    WHERE id = %s
                    FOR UPDATE
                    """,
                    (key_record[0],)
                ).fetchone()

                if not current or current[3] is not None:
                    raise HTTPException(
                        status_code=401,
                        detail="API Key revoked"
                    )

                monthly_limit = current[0]
                requests_used = current[1]
                period_start = current[2]

                current_month = date.today().replace(
                    day=1
                )

                if period_start < current_month:

                    requests_used = 0

                    conn.execute(
                        """
                        UPDATE api_keys
                        SET requests_used = 0,
                            period_start = %s
                        WHERE id = %s
                        """,
                        (
                            current_month,
                            key_record[0]
                        )
                    )

                if requests_used >= monthly_limit:
                    raise HTTPException(
                        status_code=429,
                        detail="Monthly API quota exceeded"
                    )

                conn.execute(
                    """
                    UPDATE api_keys
                    SET requests_used = requests_used + 1
                    WHERE id = %s
                    """,
                    (key_record[0],)
                )

                conn.execute(
                    """
                    INSERT INTO usage_logs (
                        api_key_id,
                        safe,
                        reason,
                        latency_us
                    )
                    VALUES (%s, %s, %s, %s)
                    """,
                    (
                        key_record[0],
                        safe,
                        reason,
                        elapsed_us
                    )
                )

        except HTTPException:
            raise

        except Exception:
            raise HTTPException(
                status_code=503,
                detail="Usage recording failed"
            )

    return {
        "safe": safe,
        "reason": reason,
        "latency_us": elapsed_us
    }
