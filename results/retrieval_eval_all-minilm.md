# Retrieval evaluation (all-minilm, 1684 chunks)

## finding (all) (n=68)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.32 | 0.52 | 0.57 | 0.77 | 0.45 | 0.65 |
| dense | 0.27 | 0.38 | 0.41 | 0.57 | 0.35 | 0.46 |
| hybrid | 0.38 | 0.56 | 0.63 | 0.73 | 0.49 | 0.69 |
| lookup | 0.84 | 0.87 | 0.87 | 0.87 | 0.85 | 0.98 |

## finding: semgrep (n=34)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.38 | 0.65 | 0.73 | 1.00 | 0.56 | 0.85 |
| dense | 0.23 | 0.44 | 0.50 | 0.68 | 0.37 | 0.59 |
| hybrid | 0.44 | 0.77 | 0.85 | 0.97 | 0.62 | 0.88 |
| lookup | 0.91 | 0.91 | 0.91 | 0.91 | 0.91 | 1.00 |

## finding: pip-audit (n=34)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.27 | 0.38 | 0.41 | 0.53 | 0.34 | 0.44 |
| dense | 0.29 | 0.32 | 0.32 | 0.47 | 0.34 | 0.32 |
| hybrid | 0.32 | 0.35 | 0.41 | 0.50 | 0.37 | 0.50 |
| lookup | 0.77 | 0.82 | 0.82 | 0.82 | 0.79 | 0.97 |

## handwritten (n=32)

| method | recall@1 | recall@3 | recall@5 | recall@10 | MRR | any acceptable CWE @5 |
|---|---|---|---|---|---|---|
| bm25 | 0.46 | 0.74 | 0.84 | 0.88 | 0.70 | 0.84 |
| dense | 0.42 | 0.71 | 0.84 | 0.88 | 0.67 | 0.84 |
| hybrid | 0.52 | 0.77 | 0.84 | 0.91 | 0.75 | 0.84 |

Average query time (ms): bm25 1.6, dense 13.3, hybrid 14.2
