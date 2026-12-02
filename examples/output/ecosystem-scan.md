# Ecosystem failure-spot scan (2026-12-02)

Static scan of 1 Frappe apps, read from shallow clones (never executed), judged against Frappe 16.62.0. Produced by the `frappe-failproof` skill; hits are places to look, not confirmed bugs.

## Apps

| App | Branch @ commit | Py files | DocTypes | Frappe constraint | Admits v16? | Python | Licence | Parse failures |
|---|---|---|---|---|---|---|---|---|
| demo-app |  @  | 6 | 1 | >=16.0.0,<17.0.0 | yes | - | - | 0 |

## Code and hook checks (hits per app)

| App | R01 | R02 | R03 | R04 | R05 | R06 | R07 | R08 | R09 | R17 | R18 | R25 | D01 | D02 | D04 | H01 | H02 | H03 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| demo-app | 1 | 1 | 1 | 1 | 2 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |

| Rule | Meaning | Failure points | Why it matters |
|---|---|---|---|
| R01 | HTTP call without timeout | F41, F16 | A call to requests or urlopen with no timeout can block a gunicorn or RQ worker indefinitely. |
| R02 | Document-event hook calls frappe.db.commit() | F42, F25 | Frappe v16 no longer allows document hooks in hooks.py to commit; the handler breaks or misbehaves after the upgrade. |
| R03 | frappe.get_all/get_list without a limit | F43, F07 | get_all has no limit by default; on a large table this loads every row into memory. |
| R04 | frappe.db.sql built with string formatting | F45, F07 | f-strings, % or .format in SQL risk injection and plan-cache misses; use parameters. |
| R05 | Database read inside a loop (N+1) | F07 | get_doc, get_value, get_all or sql per iteration multiplies queries with data size. |
| R06 | Writes inside a loop in a function that never commits or enqueues | F06, F14 | Bulk writes in one transaction reach Frappe's 200,000-write limit and hold locks. |
| R07 | frappe.enqueue inside a loop | F14 | One job per row can overload the queue (500 pending jobs makes enqueue fail). |
| R08 | Exception swallowed silently (pass/continue) | F44, F13 | Errors vanish; failures are discovered late and without evidence. |
| R09 | Guest-accessible whitelisted method | F19 | Public surface that needs rate limiting and strict validation. |
| R17 | Manual frappe.db.commit() call | F04, F25 | Frappe's rules flag manual commits: they end the transaction and expose partial state. |
| R18 | Whitelisted method without explicit methods=[...] | F48, F19 | Without methods the endpoint accepts GET, which skips CSRF; side effects on GET are a security hole. |
| R25 | Whitelisted method with parameters lacking type hints | F48, F19 | Frappe validates arguments with type hints; unannotated parameters accept any shape. |
| D01 | DocType sorted by modified | F25 | v16 default sort is creation; saved sort_field modified keeps working but check list performance and indexes. |
| D02 | Non-child DocType without track_changes | F33 | No Version history for the DocType. |
| D04 | naming_series autoname | F18 | Series counters are a contention point at high write rates. |
| H01 | doc_events registered for every DocType (*) | F26 | Runs on every save of every DocType. |
| H02 | Scheduler event running every minute | F13, F14 | Frequent jobs pile up when a run takes longer than the interval. |
| H03 | override_doctype_class | F46 | Only one app's class wins when several override the same DocType; v16 prefers extend_doctype_class. |

## Examples (first locations per rule, top apps)

**R01 HTTP call without timeout**
- demo-app (1): `demo_app/api.py:12`

**R02 Document-event hook calls frappe.db.commit()**
- demo-app (1): `demo_app/events.py:8`

**R03 frappe.get_all/get_list without a limit**
- demo-app (1): `demo_app/api.py:7`

**R04 frappe.db.sql built with string formatting**
- demo-app (1): `demo_app/api.py:11`

**R05 Database read inside a loop (N+1)**
- demo-app (2): `demo_app/api.py:9`; `demo_app/api.py:22`

**R06 Writes inside a loop in a function that never commits or enqueues**
- demo-app (1): `demo_app/api.py:24`

**R07 frappe.enqueue inside a loop**
- demo-app (1): `demo_app/api.py:10`

**R08 Exception swallowed silently (pass/continue)**
- demo-app (1): `demo_app/api.py:15`

**R09 Guest-accessible whitelisted method**
- demo-app (1): `demo_app/api.py:6`

**R17 Manual frappe.db.commit() call**
- demo-app (1): `demo_app/events.py:10`

**R18 Whitelisted method without explicit methods=[...]**
- demo-app (1): `demo_app/api.py:6`

**R25 Whitelisted method with parameters lacking type hints**
- demo-app (1): `demo_app/api.py:6`

**D01 DocType sorted by modified**
- demo-app (1): `demo_app/demo_app/doctype/demo_item/demo_item.json:0`

**D02 Non-child DocType without track_changes**
- demo-app (1): `demo_app/demo_app/doctype/demo_item/demo_item.json:0`

**D04 naming_series autoname**
- demo-app (1): `demo_app/demo_app/doctype/demo_item/demo_item.json:0`

**H01 doc_events registered for every DocType (*)**
- demo-app (1): `demo_app/hooks.py:0`

**H02 Scheduler event running every minute**
- demo-app (1): `demo_app/hooks.py:0`

**H03 override_doctype_class**
- demo-app (1): `demo_app/hooks.py:0`

## Cross-app hook collisions

None found among the scanned apps.

## Infrastructure findings: production-style files

Files under `.devcontainer`, `.github`, `tests`, `docs`, `docker/docker-compose*` and demo `pwd.yml` are development or CI setups; their 0 findings are excluded here (they mostly show that dev compose files use `:latest` images, default passwords and no limits, which is normal for development and a warning if copied into production).

None found by the built-in infrastructure rules.

## Limits of this scan

- Heuristic AST and regex checks over default-branch or `version-16` code; no runtime, no load test, no dependency CVE audit.
- A file that Python 3.11 cannot parse after the 3.12+ rewrite is counted under 'Parse failures' and skipped.
- Frappe constraints are compared with version 16.62.0.
