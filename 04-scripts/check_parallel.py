import time
from concurrent.futures import ThreadPoolExecutor
from threading import current_thread

def test_task(task_id):
    start = time.perf_counter()
    time.sleep(0.2)

    return {
        "task_id": task_id,
        "worker": current_thread().name,
        "elapsed_ms": round(
            (time.perf_counter() - start) * 1000, 2
        )
    }

def run_test(workers):
    start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(test_task, range(1, 11)))

    elapsed = (time.perf_counter() - start) * 1000

    print(f"\nWorkers: {workers}")
    print(f"Completed tasks: {len(results)}")
    print(f"Total elapsed: {elapsed:.2f} ms")

    for result in results:
        print(result)

if __name__ == "__main__":
    run_test(1)
    run_test(5)
