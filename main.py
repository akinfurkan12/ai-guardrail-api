
    t0 = time.perf_counter_ns()

    p_safe = guard.CheckPromptSafe(
        str(data.get("prompt", "")).encode("utf-8")
    )
    s_safe = guard.CheckSQLSafe(
        str(data.get("sql", "")).encode("utf-8")
    )
    e_safe = guard.CheckEndpointSafe(
        str(data.get("endpoint", "")).encode("utf-8")
    )

    elapsed_us = round(
        (time.perf_counter_ns() - t0) / 1000.0, 2
    )

    if not p_safe:
        return {
            "safe": False,
            "reason": "PROMPT_INJECTION",
            "latency_us": elapsed_us
        }

    if not s_safe:
        return {
            "safe": False,
            "reason": "DANGEROUS_SQL",
            "latency_us": elapsed_us
        }

    if not e_safe:
        return {
            "safe": False,
            "reason": "SENSITIVE_ENDPOINT",
            "latency_us": elapsed_us
        }

    return {
        "safe": True,
        "reason": "CLEAN",
        "latency_us": elapsed_us
    }
