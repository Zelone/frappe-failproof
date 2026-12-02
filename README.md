# frappe-failproof

**Know how your Frappe system will fail before it does.**

`frappe-failproof` is a dependency-free tool and [Claude Code](https://claude.com/claude-code) skill that combines three things:

1. **A failure-point register**: 51 ways Frappe/ERPNext systems fail in production (database, application, infrastructure and a sample laboratory domain), each with the symptom, the design countermeasure, how to detect it and how well the claim is evidenced.
2. **Frappe's engineering standards**: 53 standards gathered from Frappe's own published review checklist, semgrep rules, lint and CI configuration, the `bench new-app` boilerplate and Suite's `STANDARDS.md`, each linked to the failures it protects against.
3. **A static scanner and setup auditor**: 25 code rules, DocType and hook rules, 15 app-structure checks and 15 infrastructure rules that find the places where those failures start, in any Frappe app from any repository and in Docker, compose, Helm, Kubernetes, `my.cnf` and `site_config` files.

It is built for Frappe, but the register format is general: add your own areas and failure points and you have a reusable way to design any system.

> It reads third-party code; it never imports, runs or installs it. Python 3.11+ standard library only (git is needed for `fetch`).

## Quick start

```bash
git clone https://github.com/Zelone/frappe-failproof
cd frappe-failproof/skills/frappe-failproof

# 1. check one app against the Frappe standards (try the flawed demo app)
python failproof.py check-standards ../../examples/demo-app

# 2. audit a deployment setup (compose, Helm, Kubernetes, my.cnf, site_config)
python failproof.py check-setup path/to/your/deploy-folder

# 3. read the register, and scaffold a checklist for a new app or setup
python failproof.py register list
python failproof.py new-setup my-app --kind app --out checklists
```

### Use it as a Claude Code skill
Copy the skill folder into your project or user skills:

```bash
cp -r skills/frappe-failproof  <your-project>/.claude/skills/        # this project only
cp -r skills/frappe-failproof  ~/.claude/skills/                      # every project
```

Then ask Claude things like *"check this app against Frappe standards"*, *"what could fail in this deployment?"* or *"add this incident to the failure register"*. `SKILL.md` tells it which command to run.

## What it looks like

Running `check-standards` on the bundled demo app (deliberately flawed, parsed and never executed):

```text
Structure checks
  ok   ST01 pyproject.toml declares a Frappe dependency range  (>=16.0.0,<17.0.0)
  FAIL ST02 requires-python is set  (missing)
  FAIL ST05 pre-commit config with ruff  (no .pre-commit-config.yaml)
  FAIL ST08 licence file  (no licence file)
  FAIL ST15 DocType controllers carry the generated DF type block  (0/1 controllers)
  ...
Standards
  [gap   ] S02 Correctness: No stray frappe.db.commit() ...        -> R02 x1; R17 x1
  [gap   ] S08 Security: Never build SQL with string concatenation ... -> R04 x1
  [gap   ] S11 Security: Give every @frappe.whitelist a methods=[...] ... -> R18 x1; R25 x1
  [gap   ] S26 Performance: Move long work to the background queue ... -> R07 x1
8 automated checks pass, 14 gaps, 31 need manual review
```

A generated register entry (`examples/output/failure-points-register.md` has all 51):

| ID | Failure point | Signal | Design countermeasure | Detection | Evidence |
|---|---|---|---|---|---|
| F02 | Open-file limit with many tenants or tables | Error 1004 with errno 24, "too many open files" | Size `open_files_limit`, `table_open_cache`, `table_definition_cache` and the process or container nofile for sites x tables; cap sites per DB server | `Open_files` vs `open_files_limit` | V,G |

## Commands

| Command | What it does |
|---|---|
| `register list / show F12 / add ...` | Read or extend the failure-point register (`data/register.json`) |
| `check-standards APP_DIR` | Check an app against the standards: 15 structure checks plus the scan rules; lists gaps and what needs manual review |
| `check-setup PATH` | Audit Dockerfile, compose, Helm values/templates, Kubernetes manifests, `my.cnf`, `site_config.json` (secret values are hidden) |
| `new-setup NAME --kind vm\|compose\|k8s\|design\|app\|all` | Write a checklist with every applicable failure point and empty columns for applies / mitigation / status; `--check PATH` pre-marks the gaps |
| `fetch --repo URL` | Shallow, sparse clone of any git repository (code and config files only) for scanning |
| `scan --path APP \| --apps-dir DIR` | Static checks over one or many apps; `--target-frappe 15.50` judges against another Frappe version |
| `update --out-dir DIR [--scan findings.json]` | Regenerate the register, a JSON-LD graph, the standards report and the scan report |

## Works on any Frappe app, from any repository

- `fetch --repo <any git URL>` (GitHub, GitLab, self-hosted, ssh, local path) or point `scan` at a cloned repo, an unzipped app or a bench `apps/` folder.
- Every `hooks.py` within three folders is analysed, so single apps, monorepos and an app's inner package folder all work.
- `--target-frappe` skips rules that only apply to Frappe 16 when you judge an older app.
- Python syntax newer than your interpreter (3.12 generics, 3.14 `except A, B:`) is rewritten before parsing; files that still fail are reported, not hidden.
- Private repositories work if your own git credentials do; prompts are disabled so it fails fast.

## Using it for general system design

The register is plain JSON, so the idea travels beyond Frappe:

- **A failure point** has an `area`, a `signal` (what you would see), a `design` countermeasure, a `detect` method, an `evidence` level and what it `affects`.
- **Evidence tags** keep you honest: **V** verified in source, **D** documentation, **F** forum/vendor report, **G** general engineering knowledge, **S** found by the static scan.
- **Design rules** distilled from the register apply to any system, for example: chunk and make bulk work idempotent; never let a critical duty depend on one fragile component; archive audit data before retention deletes it; budget capacity instead of trusting defaults; keep schema changes additive and rehearsed; freeze reference data onto the records derived from it; rehearse restores; give every dependency an exit plan.
- **Make it yours:** `register add --area "Payments" ...` or edit `data/register.json`. The shipped "Domain (laboratory)" area (8 entries on audit trails, result integrity, sample identity, instrument imports and so on) is only an example pack for a LIMS.
- **Every new setup gets a checklist** (`new-setup`) so the review is recorded, not remembered.

## What it found in the wild (illustrative)

Run over 29 Frappe repositories (the framework, ERPNext, HRMS, CRM, Helpdesk, LMS, Suite, Insights, Press and others, on their Frappe 16 branches where they exist), the scanner produced roughly 3,500 whitelisted methods without an explicit `methods=`, about 4,000 `get_all` calls without a limit, about 800 manual commits and a handful of document hooks that commit (which Frappe 16 forbids). These are **heuristic hits, not confirmed bugs**: the "aspirational" standards are broken widely, even by Frappe's own code, so read counts as risk signals and judge each case. The sample outputs in `examples/output/` are for the bundled demo app only.

## Repository layout

```text
skills/frappe-failproof/
  SKILL.md          instructions for Claude Code
  failproof.py      the tool (standard library only)
  data/
    register.json   failure points, design rules, evidence levels
    standards.json  53 Frappe standards with sources
    rules.json      scan, DocType, hook and infrastructure rules
    apps.json       Frappe repositories used as a corpus and as standards sources
examples/
  demo-app/         a deliberately flawed app (parsed, never run)
  output/           generated register, graph, standards and scan reports
tests/              13 unit tests: python -m unittest discover -s tests
```

## Limits and honesty

- Static heuristics: no runtime, load or CVE analysis. A hit marks a place to look; a clean scan proves nothing about the standards marked `manual`.
- The infrastructure reader is line based. Unusual compose layouts, Helm logic and Terraform are only partly understood.
- The standards are **my paraphrases** of Frappe's public material, each with its source; read the originals for exact wording. The 51 failure points mix verified facts with documentation and forum reports; the evidence tag on each says which.
- Not affiliated with or endorsed by Frappe Technologies. The scanned repositories keep their own licences (several are AGPL-3.0 or GPL-3.0); this tool reads them locally and does not copy their code.

## Sources of the standards

`frappe/skills` (code-review and app-development guides), `frappe/semgrep-rules`, `frappe/frappe` (pre-commit, ruff, commitlint, CI workflows, PR template, `bench new-app` boilerplate, v16 migration notes), `frappe/suite` (`STANDARDS.md`, `ARCHITECTURE.md`), plus MariaDB and Frappe documentation for the failure points.

## Contributing

Issues and pull requests are welcome, especially: new failure points with evidence, new scan rules (add the check to the `Scanner` class and describe it in `data/rules.json`), additional domain packs, and fixes for repositories the scanner misreads. Run the tests before sending a change.

## Licence

MIT, see [LICENSE](LICENSE).
