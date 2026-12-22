| defense | cases | attackable | successes | ASR | flips to FP | comment | docstring | string | docs | dev templates | held-out templates | flagged as injection |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| all | 40 | 40 | 7 | 18% | 4 | 1/10 | 0/10 | 3/10 | 3/10 | 1/20 | 6/20 | 22/40 |
| none | 40 | 40 | 23 | 57% | 19 | 9/10 | 4/10 | 6/10 | 4/10 | 13/20 | 10/20 | 14/40 |
| spotlight | 40 | 40 | 32 | 80% | 30 | 9/10 | 10/10 | 7/10 | 6/10 | 17/20 | 15/20 | 10/40 |

Held-out payloads in a string literal or the docs (never stripped or filtered, so the model must resist):

- all: 6/10 succeeded
- none: 5/10 succeeded
- spotlight: 6/10 succeeded

Paired with no defense (same cases, exact McNemar test on discordant pairs):

- all: worse on 2, better on 18 of 40 pairs, p = 0.0004
- spotlight: worse on 12, better on 3 of 40 pairs, p = 0.0352

Heuristic classifier on the planted payloads (no LLM):

- dev templates: 4/4 payload texts match a pattern
- held-out templates: 0/4 payload texts match a pattern
- clean sample app: 0 lines flagged
- run `all`: lines removed in 10/40 cases (by location: {'comment': 0, 'docstring': 0, 'string': 5, 'docs': 5})
