import argparse
import asyncio
import statistics
import time
import uuid

import httpx


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def _build_payload(index: int, run_tag: str) -> dict:
    is_violation = index % 3 == 0
    text = (
        "This call is recorded. Please provide your full credit card number."
        if is_violation
        else "This call is recorded. Your account balance is $250."
    )
    return {
        "external_call_id": f"bench-{run_tag}-{index}",
        "agent_id": f"agent-bench-{index % 5}",
        "customer_id": f"cust-bench-{index}",
        "started_at": "2026-12-05T10:00:00Z",
        "turns": [
            {
                "speaker": "AGENT",
                "text": text,
                "timestamp": "2026-12-05T10:00:01Z",
            }
        ],
        "metadata": {"benchmark": True},
    }


async def _run_one(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    index: int,
    run_tag: str,
    policy_version: str,
) -> tuple[bool, float]:
    async with sem:
        t0 = time.perf_counter()
        try:
            ing = await client.post("/api/v1/calls", json=_build_payload(index, run_tag))
            if ing.status_code not in (200, 201):
                return False, (time.perf_counter() - t0) * 1000.0
            call_id = ing.json()["call_id"]
            aud = await client.post(
                f"/api/v1/calls/{call_id}/audit",
                json={"policy_version": policy_version},
            )
            ok = aud.status_code in (200, 201)
            return ok, (time.perf_counter() - t0) * 1000.0
        except Exception:
            return False, (time.perf_counter() - t0) * 1000.0


async def main() -> None:
    parser = argparse.ArgumentParser(description="VoiceGuard AI deterministic benchmark")
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--count", type=int, default=60)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--policy-version", default="VG-PROTOTYPE-SAFETY@1.0.0")
    args = parser.parse_args()

    run_tag = uuid.uuid4().hex[:8]
    sem = asyncio.Semaphore(args.concurrency)

    async with httpx.AsyncClient(base_url=args.base_url, timeout=30.0) as client:
        # Warmup / readiness check outside timed window
        ready = await client.get("/ready")
        ready.raise_for_status()

        t_start = time.perf_counter()
        results = await asyncio.gather(
            *[
                _run_one(client, sem, i, run_tag, args.policy_version)
                for i in range(args.count)
            ]
        )
        total_s = time.perf_counter() - t_start

    successes = sum(1 for ok, _ in results if ok)
    errors = len(results) - successes
    latencies = sorted(lat for _, lat in results)
    throughput = len(results) / total_s if total_s > 0 else 0.0

    print("Benchmark Mode: deterministic-only (NoOpLLMProvider)")
    print(f"Dataset Size: {args.count} | Concurrency: {args.concurrency}")
    print(f"Total Duration: {total_s:.3f}s | Throughput: {throughput:.2f} calls/sec")
    print(f"Success: {successes} | Errors: {errors}")
    print(
        f"Latency (ms) -> p50: {statistics.median(latencies):.2f} | "
        f"p95: {_percentile(latencies, 95):.2f} | p99: {_percentile(latencies, 99):.2f}"
    )


if __name__ == "__main__":
    asyncio.run(main())
