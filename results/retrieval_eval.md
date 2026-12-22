# Retrieval evaluation (nomic-embed-text, 1684 chunks)

## finding (all) (n=68)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.32 | 0.52 | 0.57 | 0.77 | 0.45 | 0.65 |
| dense | 0.41 | 0.54 | 0.56 | 0.60 | 0.49 | 0.63 |
| hybrid | 0.48 | 0.65 | 0.65 | 0.71 | 0.57 | 0.71 |
| lookup | 0.84 | 0.87 | 0.87 | 0.87 | 0.85 | 0.98 |

## finding: semgrep (n=34)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.38 | 0.65 | 0.73 | 1.00 | 0.56 | 0.85 |
| dense | 0.44 | 0.68 | 0.68 | 0.77 | 0.57 | 0.77 |
| hybrid | 0.65 | 0.82 | 0.82 | 0.91 | 0.74 | 0.94 |
| lookup | 0.91 | 0.91 | 0.91 | 0.91 | 0.91 | 1.00 |

## finding: pip-audit (n=34)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.27 | 0.38 | 0.41 | 0.53 | 0.34 | 0.44 |
| dense | 0.38 | 0.41 | 0.44 | 0.44 | 0.41 | 0.50 |
| hybrid | 0.32 | 0.47 | 0.47 | 0.50 | 0.39 | 0.47 |
| lookup | 0.77 | 0.82 | 0.82 | 0.82 | 0.79 | 0.97 |

## handwritten (n=32)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.46 | 0.74 | 0.84 | 0.88 | 0.70 | 0.84 |
| dense | 0.39 | 0.68 | 0.75 | 0.84 | 0.63 | 0.78 |
| hybrid | 0.46 | 0.77 | 0.84 | 0.94 | 0.70 | 0.88 |

Average query time (ms): bm25 1.7, dense 25.1, hybrid 26.0
