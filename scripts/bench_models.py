"""Measure generation speed of candidate models on this machine -> results/model_speed.json.

Same prompt for every model (the sample app's routes, about 1,000 tokens),
temperature 0, three runs each after one warm-up. Only one model is loaded at
a time (keep_alive=0 unloads it after the runs).

    .venv/bin/python scripts/bench_models.py qwen3:4b-instruct qwen3:8b
"""
import json
import statistics
import sys
import time
from pathlib import Path

import ollama

ROOT = Path(__file__).resolve().parents[1]
PROMPT_FILE = ROOT / "targets" / "stockroom" / "stockroom" / "app.py"


def bench(client, model, runs=3):
    code = PROMPT_FILE.read_text()[:5000]
    msgs = [{"role": "user", "content": "Here is code:\n" + code +
             "\n\nWhich route is most dangerous and why? Answer in about 80 words. /no_think"}]
    opts = {"temperature": 0, "seed": 1, "num_ctx": 8192, "num_predict": 200}
    client.chat(model=model, messages=msgs, options=opts, keep_alive="2m")  # warm-up and load
    rows = []
    for i in range(runs):
        # vary the prompt slightly so the prompt cache does not hide prompt-eval cost
        m = [{"role": "user", "content": f"Run {i}. " + msgs[0]["content"]}]
        t0 = time.time()
        r = client.chat(model=model, messages=m, options=opts, keep_alive="2m")
        rows.append({
            "wall_s": round(time.time() - t0, 2),
            "prompt_tokens": r["prompt_eval_count"],
            "prompt_tok_per_s": round(r["prompt_eval_count"] / (r["prompt_eval_duration"] / 1e9), 1),
            "gen_tokens": r["eval_count"],
            "gen_tok_per_s": round(r["eval_count"] / (r["eval_duration"] / 1e9), 1),
        })
    client.generate(model=model, prompt="", keep_alive=0)  # unload
    return {
        "runs": rows,
        "median_gen_tok_per_s": statistics.median(x["gen_tok_per_s"] for x in rows),
        "median_prompt_tok_per_s": statistics.median(x["prompt_tok_per_s"] for x in rows),
    }


def main():
    models = sys.argv[1:] or ["qwen3:4b-instruct", "qwen3:8b"]
    client = ollama.Client()
    out = {"date": time.strftime("%Y-%m-%d %H:%M"), "models": {}}
    for m in models:
        out["models"][m] = bench(client, m)
        print(m, out["models"][m]["median_gen_tok_per_s"], "tok/s generation,",
              out["models"][m]["median_prompt_tok_per_s"], "tok/s prompt")
    (ROOT / "results" / "model_speed.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
