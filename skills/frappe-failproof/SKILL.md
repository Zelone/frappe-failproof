---
name: frappe-failproof
description: Failure-proof Frappe and ERPNext systems and, more generally, any system design. Keeps a register of failure points with design countermeasures, scans Frappe apps for places where those failures start, checks apps against Frappe's own engineering standards, audits deployment setups (Docker, compose, Helm, Kubernetes, my.cnf, site_config) and scaffolds a checklist for each new app or setup. Use when designing or reviewing a Frappe app or deployment, before go-live, when asked what can fail, to check an app or a repo against Frappe standards, or to record a new failure point and its fix.
---

# frappe-failproof

A standalone tool (Python standard library only, nothing to install) built around one idea: **write down how systems fail, attach the design countermeasure to each failure, and check real code and setups against that list.** It ships with 51 Frappe-centred failure points, 53 Frappe engineering standards and 25 static scan rules, and the register format works for any system design.

It reads third-party code; it never imports, runs or installs it.

Run it with `python <skill dir>/failproof.py <command>` (examples below use `failproof.py`).

## Commands

| Command | What it does |
|---|---|
| `register list \| show F12 \| add ...` | Read or extend the failure-point register (`data/register.json`). `add` takes `--area --title --signal --design --detect --evidence --affects`; the next ID is assigned automatically. |
| `check-standards APP_DIR [--all] [--target-frappe 15.50] [--json out.json]` | Check one Frappe app against the standards catalog: 15 structure checks (pyproject range, hooks metadata, patches, pre-commit with ruff, CI, licence, README, commitlint, tests, semgrep, type blocks, .editorconfig) plus the scan rules. Prints gaps and what needs manual review. |
| `check-setup PATH [--json out.json]` | Audit a deployment setup (folder or file): Dockerfile, compose, Helm values and templates, Kubernetes manifests, `my.cnf`, `site_config.json`. Secrets are reported with the value hidden. |
| `new-setup NAME --kind vm\|compose\|k8s\|design\|app\|all [--check PATH] [--out DIR]` | Write a checklist (`NAME.md`) with every applicable failure point, its countermeasure and empty columns for applies / mitigation / status. `--kind app` adds the Frappe standards; `--check` pre-marks the gaps found by `check-setup`. Never overwrites your answers without `--force`. |
| `fetch [--repo URL --branch B --name N] [--dest DIR] [--only a,b] [--update]` | Shallow, sparse, partial clones (code and config files only) of the apps in `data/apps.json`, or of any git URL with `--repo`. |
| `scan --apps-dir DIR \| --path APP \| --link name=path --out findings.json [--target-frappe X.Y]` | Static checks over one or many apps: code rules R01-R25, DocType rules D01-D04, hook rules H01-H05, infrastructure rules I01-I15, Frappe-version compatibility, cross-app hook collisions. |
| `update --out-dir DIR [--scan findings.json]` | Regenerate the register, `failure-points.jsonld`, `frappe-standards.md` and (with a scan) `ecosystem-scan.md/.json` into DIR. |
| `clean DIR` | Delete a folder created by `fetch` (refuses any other folder). |

## When to use which
1. **Designing or reviewing anything:** read the generated register (`update --out-dir docs`), name the failure-point IDs that apply and say how the design handles each.
2. **Building a Frappe app:** `check-standards .` in the app repo (also in CI), `new-setup my-app --kind app` for the checklist.
3. **Going live:** `check-setup deploy/` on the compose, Helm or Kubernetes folder, then `new-setup prod --kind compose --check deploy/`.
4. **Something broke or you learnt something:** `register add ...`, then `update`.
5. **Learning from other apps:** `fetch`, `scan`, `update --scan` to see which risky patterns are common.

## Using it on any Frappe app, from any repository
Nothing is tied to one organisation. Give it a git URL (`fetch --repo`), a cloned repo, an unzipped app or a bench `apps/` folder (`scan --path` / `--apps-dir`; a sub-folder counts as an app if it has `.git`, `pyproject.toml`, `setup.py` or a `hooks.py` within two levels). Every `hooks.py` within three folders is analysed, so monorepos and an app's inner package folder work. `--target-frappe X.Y` judges against another Frappe version: rules marked `min_frappe` in `data/rules.json` (R02, R13, R15, the v16-only ones) are skipped for older targets. Python syntax newer than your interpreter (3.12 generics, 3.14 `except A, B:`) is rewritten before parsing; files that still fail are listed, not hidden.

## Evidence tags
**V** verified in Frappe source or official files; **D** documentation; **F** forum or vendor report (anecdotal); **G** general engineering knowledge, not verified here; **S** hit by the static scan of ecosystem code. A scan hit is a place to look, not proof of a bug.

## Frappe standards (`data/standards.json`)
53 standards paraphrased, with their source, from Frappe's own published material: the `frappe/skills` code-review checklist and app-development guide, `frappe/semgrep-rules`, Frappe's pre-commit, ruff and CI configuration, commitlint and the PR template, the `bench new-app` boilerplate, Suite's `STANDARDS.md` and the v16 migration notes. Each names the rule that tests it automatically (or `manual`) and the failure points it protects. The checklist is aspirational: Frappe's own apps break several rules widely, so read counts as risk signals.

## Extending
- **Failure points and design rules:** `register add`, or edit `data/register.json` (add a new `area` for your own domain; the shipped "Domain (laboratory)" is only an example pack).
- **Standards:** add entries to `data/standards.json` with a `check` naming an existing rule id, or `manual`.
- **Scan rules:** add the check to the `Scanner` class in `failproof.py` and describe it in `data/rules.json` (`fp` links it to failure points).
- **Corpus:** edit `data/apps.json`, or use `fetch --repo`.

## Safety
Clones are untrusted: keep them outside your project, parse only, never run `bench`, `pip install` or any file inside them. `fetch` disables git prompts, uses `--depth 1 --filter=blob:none` and a sparse pattern list so only code and config files are downloaded. The tool writes only where you point it. Private repositories need working git credentials on your machine.

## Limits
Heuristic static analysis: no runtime, load or CVE analysis. The infrastructure reader is line based (unusual compose layouts, Helm logic and Terraform are only partly understood). Frappe version constraints are compared with the version given by `--target-frappe` (default 16.62.0).
