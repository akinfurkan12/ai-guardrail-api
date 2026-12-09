import ctypes
import json
import os
import time
from fastapi import FastAPI, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="Sub-Microsecond AI Guardrail API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

lib_name = "guardrail.so" if os.name != "nt" else "guardrail.dll"
lib_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), lib_name)

guard = None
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

    rules_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json").encode("utf-8")
    guard.LoadRules(rules_path)

@app.get("/")
def root():
    return {"status": "online", "cpp_engine_loaded": guard is not None}

@app.post("/v1/guard")
def check_guardrail(payload: str = Form(...)):
    try:
        data = json.loads(payload)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    if data.get("api_key") != "sk-demo-free-tier":
        raise HTTPException(status_code=401, detail="Invalid API Key")

    if guard is None:
        raise HTTPException(status_code=500, detail="C++ engine not loaded")

    prompt = str(data.get("prompt", ""))
    sql = str(data.get("sql", ""))
    endpoint = str(data.get("endpoint", ""))

    t0 = time.perf_counter_ns()
    p_safe = guard.CheckPromptSafe(prompt.encode("utf-8"))
    s_safe = guard.CheckSQLSafe(sql.encode("utf-8"))
    e_safe = guard.CheckEndpointSafe(endpoint.encode("utf-8"))
    elapsed_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)

    if not p_safe:
        return {"safe": False, "reason": "PROMPT_INJECTION", "latency_us": elapsed_us}
    if not s_safe:
        return {"safe": False, "reason": "DANGEROUS_SQL", "latency_us": elapsed_us}
    if not e_safe:
        return {"safe": False, "reason": "SENSITIVE_ENDPOINT", "latency_us": elapsed_us}

    return {"safe": True, "reason": "CLEAN", "latency_us": elapsed_us}
