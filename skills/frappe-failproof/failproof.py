#!/usr/bin/env python3
"""frappe-failproof: find failure spots in Frappe apps and deployment setups, keep a failure-point register, scaffold checklists.

Standard library only (PyYAML is not needed). Cloned code is only READ: files are parsed with json/ast/tomllib/regex and are never
imported, executed or installed.

Commands
  fetch        shallow, sparse clone of the apps in data/apps.json into a temp folder
  scan         static checks over cloned apps -> findings JSON
  check-setup  audit a deployment setup folder (Docker, compose, Helm, k8s, my.cnf, site_config)
  new-setup    scaffold a failure-proofing checklist for a new setup or app
  register     list | show ID | add (failure points live in data/register.json)
  update       regenerate the register, graph, standards and scan reports into a folder
"""
import argparse
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date
from pathlib import Path

SKILL = Path(__file__).resolve().parent
DATA = SKILL / "data"
TARGET_FRAPPE = (16, 62, 0)  # Frappe version the app is judged against; set with --target-frappe (default 16.62.0)
SAMPLE_CAP = 12              # example locations kept per rule per app
SKIP_DIRS = {".git", ".github", "node_modules", "tests", "test", "__pycache__", "dist", "build", "locale", "public"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
DB_READ_CALLS = {"frappe.get_doc", "frappe.get_cached_doc", "frappe.db.get_value", "frappe.get_value", "frappe.db.get_all",
                 "frappe.get_all", "frappe.get_list", "frappe.db.sql", "frappe.db.exists", "frappe.db.count", "frappe.db.get_list"}
DB_WRITE_ATTRS = {"save", "insert", "submit", "cancel", "db_set", "delete"}
DB_WRITE_CALLS = {"frappe.db.set_value", "frappe.delete_doc", "frappe.db.delete", "frappe.db.sql_ddl"}


def ensure_parent(path):
    """Path object whose folder exists, so --out and --json can point into new folders."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def out(msg=""):
    print(msg, flush=True)


def load_json(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


# ======================================================================= parsing helpers
def safe_parse(text):
    """ast.parse that tolerates Python 3.12+ syntax on older interpreters (type aliases, PEP 695 generics)."""
    brackets = r"\[(?:[^\[\]]|\[[^\[\]]*\])*\]"   # [T] or [F: Callable[..., Any]]: one level of nesting
    step1 = re.sub(r"^(\s*)type\s+(\w+)(" + brackets + r")?\s*=", r"\1\2 =", text, flags=re.M)
    step2 = re.sub(r"^(\s*)(async\s+def|def|class)\s+(\w+)" + brackets, r"\1\2 \3", step1, flags=re.M)
    # Python 3.14 (PEP 758): `except A, B:` without parentheses
    step3 = re.sub(r"^(\s*)except\s+(?!\()([\w.]+(?:\s*,\s*[\w.]+)+)\s*:", r"\1except (\2):", step2, flags=re.M)
    variants = [text, step1, step2, step3]
    for v in variants:
        try:
            return ast.parse(v)
        except (SyntaxError, ValueError):
            continue
    return None


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def kw(call, name):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def const(node):
    return node.value if isinstance(node, ast.Constant) else None


def version_ok(spec, version=None):
    """True if `spec` like '>=16.0.0,<18.0.0' admits `version`; None if it cannot be read."""
    version = version or TARGET_FRAPPE
    if not spec:
        return None
    ok = True
    for part in spec.split(","):
        m = re.match(r"\s*(>=|<=|>|<|==|~=)\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", part)
        if not m:
            return None
        op, nums = m.group(1), tuple(int(x or 0) for x in m.groups()[1:4])
        ok &= {">=": version >= nums, "<=": version <= nums, ">": version > nums, "<": version < nums,
               "==": version == nums, "~=": version[:2] == nums[:2]}[op]
    return ok


# ======================================================================= code scanning
class Scanner(ast.NodeVisitor):
    def __init__(self, rel, findings):
        self.rel, self.f = rel, findings
        self.in_doctype = "/doctype/" in f"/{rel}"
        self.loop = 0
        self.funcs = []   # stack of dicts: {name, whitelisted, has_commit, has_enqueue, loop_writes:[line]}

    def add(self, rule, node, text=""):
        self.f[rule].append((self.rel, getattr(node, "lineno", 0), text[:90]))

    # ---- functions
    def visit_FunctionDef(self, node):
        wl = None
        for d in node.decorator_list:
            name = dotted(d.func if isinstance(d, ast.Call) else d)
            if name in ("frappe.whitelist", "whitelist"):
                wl = d
        ctx = {"name": node.name, "wl": wl, "commit": False, "enqueue": False, "loop_writes": []}
        if wl is not None:
            if isinstance(wl, ast.Call):
                g = kw(wl, "allow_guest")
                if const(g) is True or (wl.args and const(wl.args[0]) is True):
                    self.add("R09", node, node.name)
            if not (isinstance(wl, ast.Call) and kw(wl, "methods") is not None):
                self.add("R18", node, node.name)                       # no explicit HTTP methods
            params = [p for p in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs) if p.arg not in ("self", "cls")]
            if any(p.annotation is None for p in params):
                self.add("R25", node, node.name)                       # parameters without type hints
        self.funcs.append(ctx)
        saved, self.loop = self.loop, 0
        self.generic_visit(node)
        self.loop = saved
        self.funcs.pop()
        if ctx["loop_writes"] and not ctx["commit"] and not ctx["enqueue"]:
            for ln in ctx["loop_writes"][:3]:
                self.f["R06"].append((self.rel, ln, f"in {node.name}"))
        if ctx["wl"] is not None and ctx["commit"]:
            self.add("R14", node, node.name)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_For(self, node):
        self.loop += 1
        self.generic_visit(node)
        self.loop -= 1

    visit_While = visit_For

    def visit_ExceptHandler(self, node):
        body = node.body
        if body and all(isinstance(b, (ast.Pass, ast.Continue)) or (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant)) for b in body):
            broad = node.type is None or dotted(node.type) in ("Exception", "BaseException")
            if broad:
                self.add("R08", node, "except: pass")
        self.generic_visit(node)

    def visit_Expr(self, node):
        # R21: frappe.has_permission(...) used as a statement; without throw=True the result is ignored
        v = node.value
        if isinstance(v, ast.Call) and dotted(v.func) == "frappe.has_permission" and kw(v, "throw") is None and kw(v, "raise_exception") is None:
            self.add("R21", node, "has_permission result ignored")
        self.generic_visit(node)

    MONKEY_OK = ("frappe.flags", "frappe.local", "frappe.response", "frappe.session", "frappe.form_dict", "frappe.conf", "frappe.db", "frappe.request", "frappe.lang", "frappe.cache")

    def visit_Assign(self, node):
        for t in node.targets:
            name = dotted(t)
            if name.startswith("frappe.") and name.count(".") <= 2 and not name.startswith(self.MONKEY_OK) \
                    and isinstance(node.value, (ast.Name, ast.Attribute, ast.Lambda)):
                self.add("R23", node, name)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        name = dotted(node)
        if name == "frappe.flags.in_test":
            self.add("R13", node, name)
        self.generic_visit(node)

    def visit_Name(self, node):
        if node.id == "FrappeTestCase":
            self.add("R13", node, "FrappeTestCase")

    def visit_Call(self, node):
        name = dotted(node.func)
        ctx = self.funcs[-1] if self.funcs else None
        short = name.split(".")[-1] if name else ""
        # R01 http without timeout
        if (name.startswith("requests.") and short in HTTP_VERBS and name.count(".") == 1) or name in ("urlopen", "urllib.request.urlopen"):
            if kw(node, "timeout") is None:
                self.add("R01", node, name)
        if name.startswith("requests.") and const(kw(node, "verify")) is False:
            self.add("R11", node, "verify=False")
        # R03 unbounded get_all/get_list
        if name in ("frappe.get_all", "frappe.db.get_all", "frappe.get_list", "frappe.db.get_list"):
            lim = kw(node, "limit_page_length")
            splat = any(k.arg is None for k in node.keywords)
            lit_unbounded = isinstance(lim, ast.Constant) and lim.value in (0, None, "None")
            if not splat and kw(node, "limit") is None and ((lim is None and name.endswith("get_all")) or lit_unbounded):
                self.add("R03", node, name)
        # R04 dynamic SQL
        if name in ("frappe.db.sql", "frappe.db.multisql") and node.args:
            a = node.args[0]
            dyn = isinstance(a, ast.JoinedStr) or (isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Mod, ast.Add))) or \
                (isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "format")
            if dyn:
                self.add("R04", node, "dynamic SQL")
        # loops
        if self.loop:
            if name in DB_READ_CALLS:
                self.add("R05", node, name)
            if name in ("frappe.enqueue", "enqueue", "frappe.enqueue_doc"):
                self.add("R07", node, name)
            if (isinstance(node.func, ast.Attribute) and node.func.attr in DB_WRITE_ATTRS and not name.startswith(("os.", "shutil.", "self.session"))) \
                    or name in DB_WRITE_CALLS:
                if ctx is not None:
                    ctx["loop_writes"].append(node.lineno)
        if name == "frappe.db.commit":
            self.add("R17", node, "manual commit")
        if name in ("frappe.qb.get_query",) and const(kw(node, "ignore_permissions")) is not False:
            self.add("R19", node, "get_query without ignore_permissions=False")
        if name == "frappe.set_user":
            self.add("R20", node, "frappe.set_user")
        if short in ("flushall", "flushdb", "flush_all"):
            self.add("R22", node, name)
        if name == "print" and self.in_doctype:
            self.add("R24", node, "print in DocType code")
        if ctx is not None:
            if name == "frappe.db.commit":
                ctx["commit"] = True
            if name in ("frappe.enqueue", "enqueue", "frappe.enqueue_doc"):
                ctx["enqueue"] = True
        # R10 / R11 / R12 / R13
        if const(kw(node, "ignore_permissions")) is True:
            self.add("R10", node, name)
        if name in ("eval", "exec"):
            self.add("R11", node, name)
        if name in ("pickle.loads", "pickle.load", "cPickle.loads"):
            self.add("R11", node, name)
        if name in ("yaml.load",) and kw(node, "Loader") is None:
            self.add("R11", node, "yaml.load without Loader")
        if name.startswith("subprocess.") and const(kw(node, "shell")) is True:
            self.add("R11", node, "shell=True")
        if name == "time.sleep":
            self.add("R12", node, "time.sleep")
        if name in ("frappe.get_lang_dict", "frappe.translate.get_dict", "frappe.translate.get_lang_js", "frappe.translate.get_dict_from_hooks"):
            self.add("R13", node, name)
        self.generic_visit(node)


def py_files(root, include_patches=False):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not (d == "patches" and not include_patches)]
        for fn in filenames:
            if fn.endswith(".py") and not fn.startswith("test_") and not fn.endswith("_test.py"):
                yield Path(dirpath) / fn


def find_hooks_files(repo, max_depth=3):
    """Every hooks.py within max_depth folders of `repo` (an app repo has one; monorepos and a bench's apps/ folder have several)."""
    found, base = [], len(Path(repo).parts)
    for dirpath, dirnames, filenames in os.walk(repo):
        depth = len(Path(dirpath).parts) - base
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and d not in ("templates", "boilerplate", "env", "venv", "site-packages") and depth < max_depth]
        if "hooks.py" in filenames:
            found.append(Path(dirpath) / "hooks.py")
    return sorted(found)


def scan_hooks(repo):
    """[(hooks_file, {name: literal value})] for every hooks.py found."""
    out_ = []
    for p in find_hooks_files(repo):
        tree = safe_parse(p.read_text(encoding="utf-8", errors="replace"))
        if tree is None:
            continue
        values = {}
        for n in tree.body:
            if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name):
                try:
                    values.setdefault(n.targets[0].id, ast.literal_eval(n.value))
                except Exception:
                    pass
        out_.append((p, values))
    return out_


def resolve_function(repo, dotted_path, cache):
    """app.module.func -> (file, FunctionDef) searching under the repo root. Parsing only."""
    parts = dotted_path.split(".")
    if len(parts) < 2:
        return None
    for cut in (1,):
        mod, fn = parts[:-cut], parts[-1]
        for candidate in (repo.joinpath(*mod).with_suffix(".py"), repo.joinpath(*mod, "__init__.py")):
            if candidate.is_file():
                if candidate not in cache:
                    cache[candidate] = safe_parse(candidate.read_text(encoding="utf-8", errors="replace"))
                tree = cache[candidate]
                if tree is None:
                    return None
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn:
                        return candidate, node
    return None


def rel_to(path, root):
    try:
        return Path(path).relative_to(root).as_posix()
    except ValueError:
        return Path(path).as_posix()


def handler_paths(value):
    out_ = []
    if isinstance(value, str):
        out_.append(value)
    elif isinstance(value, (list, tuple)):
        for v in value:
            out_ += handler_paths(v)
    elif isinstance(value, dict):
        for v in value.values():
            out_ += handler_paths(v)
    return out_


def scan_app(name, repo):
    findings = defaultdict(list)
    stats = Counter()
    parse_fail = []
    for p in py_files(repo, include_patches=True):
        rel = p.relative_to(repo).as_posix()
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stats["py_files"] += 1
        tree = safe_parse(text)
        if tree is None:
            parse_fail.append(rel)
            continue
        in_patch = "/patches/" in f"/{rel}"
        sc = Scanner(rel, findings)
        sc.visit(tree)
        if in_patch:
            for m in re.finditer(r"(ALTER\s+TABLE|DROP\s+TABLE|TRUNCATE|DELETE\s+FROM\s+`?\w+`?\s*(?:\"|'|\)|$))", text, flags=re.I):
                findings["R16"].append((rel, text[:m.start()].count("\n") + 1, m.group(1)[:30]))
    # hooks: every hooks.py; dotted handler paths are resolved from the folder that contains the app package
    cache = {}
    for hooks_file, hooks in scan_hooks(repo):
        base = hooks_file.parent.parent
        hrel = hooks_file.relative_to(repo).as_posix() if hooks_file != repo else "hooks.py"
        doc_events = hooks.get("doc_events") or {}
        if isinstance(doc_events, dict):
            if "*" in doc_events:
                findings["H01"].append((hrel, 0, "doc_events['*']"))
            for dt, events in doc_events.items():
                for path in handler_paths(events):
                    res = resolve_function(base, path, cache)
                    if res:
                        f_, node = res
                        if any(isinstance(n, ast.Call) and dotted(n.func) == "frappe.db.commit" for n in ast.walk(node)):
                            findings["R02"].append((rel_to(f_, repo), node.lineno, f"{path} ({dt})"))
        hp_hooks = hooks.get("has_permission")
        if isinstance(hp_hooks, dict):
            for dt, path in hp_hooks.items():
                for hp in handler_paths(path):
                    res = resolve_function(base, hp, cache)
                    if res:
                        f_, node = res
                        if not any(isinstance(n, ast.Return) and const(n.value) is True for n in ast.walk(node)):
                            findings["R15"].append((rel_to(f_, repo), node.lineno, f"{hp} ({dt})"))
        sched = hooks.get("scheduler_events") or {}
        if isinstance(sched, dict):
            for cron in (sched.get("cron") or {}):
                if re.match(r"^(\*|\*/1)\s+\*\s+\*\s+\*\s+\*$", cron.strip()):
                    findings["H02"].append((hrel, 0, f"cron {cron}"))
            stats["scheduler_jobs"] += sum(len(v) if isinstance(v, list) else sum(len(x) for x in v.values()) for v in sched.values() if isinstance(v, (list, dict)))
        for dt in (hooks.get("override_doctype_class") or {}):
            findings["H03"].append((hrel, 0, dt))
        for m in (hooks.get("override_whitelisted_methods") or {}):
            findings["H04"].append((hrel, 0, m))
        for key in ("before_request", "after_request"):
            if hooks.get(key):
                findings["H05"].append((hrel, 0, key))
        stats["hooks_files"] += 1
    # DocType JSON
    dt_stats = Counter()
    for p in repo.glob("**/doctype/*/*.json"):
        if p.stem != p.parent.name or any(s in p.parts for s in ("node_modules", ".git")):
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if d.get("doctype") != "DocType":
            continue
        dt_stats["doctypes"] += 1
        child, single, virtual = d.get("istable"), d.get("issingle"), d.get("is_virtual")
        rel = p.relative_to(repo).as_posix()
        if d.get("sort_field") == "modified":
            findings["D01"].append((rel, 0, d.get("name")))
        if not (child or single or virtual) and not d.get("track_changes"):
            findings["D02"].append((rel, 0, d.get("name")))
        data_fields = [f for f in d.get("fields", []) if f.get("fieldtype") not in ("Section Break", "Column Break", "Tab Break", "Table", "HTML", "Button")]
        if len(data_fields) > 100:
            findings["D03"].append((rel, 0, f"{d.get('name')} ({len(data_fields)} fields)"))
        if str(d.get("autoname", "")).startswith("naming_series"):
            findings["D04"].append((rel, 0, d.get("name")))
    stats.update(dt_stats)
    # patches count
    pt = next(iter(repo.glob("*/patches.txt")), None) or next(iter(repo.glob("*/*/patches.txt")), None)
    if pt:
        stats["patches"] = sum(1 for l in pt.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip() and not l.startswith(("#", "[")))
    # compatibility
    compat = {"frappe_spec": None, "v16_ok": None, "python": None, "license": None}
    py = repo / "pyproject.toml"
    if py.is_file():
        try:
            t = tomllib.loads(py.read_text(encoding="utf-8", errors="replace"))
            spec = (((t.get("tool") or {}).get("bench") or {}).get("frappe-dependencies") or {}).get("frappe")
            compat.update(frappe_spec=spec, v16_ok=version_ok(spec), python=(t.get("project") or {}).get("requires-python"))
        except Exception:
            pass
    for lf in ("license.txt", "LICENSE", "LICENSE.md", "LICENSE.txt"):
        if (repo / lf).is_file():
            head = (repo / lf).read_text(encoding="utf-8", errors="replace")[:600].upper()
            compat["license"] = "AGPL-3.0" if "AFFERO" in head else "GPL-3.0" if "GNU GENERAL PUBLIC" in head else "MIT" if "MIT" in head else "Apache-2.0" if "APACHE" in head else "other"
            break
    # rules that only make sense on Frappe 16 are dropped when the target is older (rules.json min_frappe)
    for rid, info in load_json("rules.json")["code_rules"].items():
        if info.get("min_frappe", 0) > TARGET_FRAPPE[0]:
            findings.pop(rid, None)
    structure = {k: {"ok": v[0], "detail": str(v[1])[:80]} for k, v in check_structure(repo).items()}
    return {"name": name, "stats": dict(stats), "parse_failures": parse_fail, "compat": compat, "structure": structure,
            "findings": {r: {"count": len(v), "samples": v[:SAMPLE_CAP]} for r, v in findings.items()}}


ST_TITLES = {
    "ST01": "pyproject.toml declares a Frappe dependency range", "ST02": "requires-python is set",
    "ST03": "hooks.py defines app_name, title, publisher, description, email, license", "ST04": "modules.txt and patches.txt (with [pre_model_sync]/[post_model_sync])",
    "ST05": "pre-commit config with ruff", "ST06": "ruff configured in pyproject (line length, target version)",
    "ST07": "CI workflow for tests or linters", "ST08": "licence file", "ST09": "README",
    "ST10": "commit-message convention enforced (commitlint)", "ST11": "CODEOWNERS or SECURITY.md",
    "ST12": "automated tests present", "ST13": "semgrep (Frappe rules) in CI", "ST15": "DocType controllers carry the generated DF type block",
    "ST16": ".editorconfig",
}


def check_structure(repo):
    """Conformance with Frappe's app boilerplate and tooling. Returns {id: (True|False|None, detail)}; None = could not judge."""
    res = {}
    rd = lambda p: p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
    exists = lambda *names: any((repo / n).exists() for n in names)
    pkg = next((p.parent for p in list(repo.glob("*/hooks.py")) + list(repo.glob("*/*/hooks.py"))), None)
    try:
        pp = tomllib.loads(rd(repo / "pyproject.toml")) if (repo / "pyproject.toml").is_file() else {}
    except Exception:
        pp = {}
    spec = (((pp.get("tool") or {}).get("bench") or {}).get("frappe-dependencies") or {}).get("frappe")
    res["ST01"] = (bool(spec), spec or ("no pyproject.toml" if not pp else "no [tool.bench.frappe-dependencies]"))
    rp = (pp.get("project") or {}).get("requires-python")
    res["ST02"] = (bool(rp), rp or "missing")
    if pkg is None:
        res["ST03"] = res["ST04"] = (None, "no hooks.py found")
    else:
        h = rd(pkg / "hooks.py")
        miss = [k for k in ("app_name", "app_title", "app_publisher", "app_description", "app_email", "app_license") if not re.search(rf"^\s*{k}\s*=", h, re.M)]
        res["ST03"] = (not miss, "missing: " + ", ".join(miss) if miss else "ok")
        pt = rd(pkg / "patches.txt")
        files_ok = (pkg / "modules.txt").is_file() and (pkg / "patches.txt").is_file()
        sections_ok = "[pre_model_sync]" in pt or "[post_model_sync]" in pt
        res["ST04"] = (files_ok, ("ok" if sections_ok else "ok (patches.txt uses the legacy form without [pre_model_sync]/[post_model_sync] headers)") if files_ok else "modules.txt or patches.txt missing")
    pc = rd(repo / ".pre-commit-config.yaml")
    res["ST05"] = (bool(pc) and "ruff" in pc, "ok" if pc and "ruff" in pc else ("no .pre-commit-config.yaml" if not pc else "no ruff hook"))
    ruff = ((pp.get("tool") or {}).get("ruff") or {})
    res["ST06"] = (bool(ruff.get("line-length")) and bool(ruff.get("target-version")) or (repo / "ruff.toml").is_file(), f"line-length={ruff.get('line-length')} target={ruff.get('target-version')}" if ruff else "no [tool.ruff]")
    wf = list((repo / ".github" / "workflows").glob("*.y*ml")) if (repo / ".github" / "workflows").is_dir() else []
    wf_text = " ".join(rd(w).lower() for w in wf)
    res["ST07"] = (any(re.search(r"test|ci|lint", w.name, re.I) for w in wf), f"{len(wf)} workflow files")
    res["ST08"] = (exists("LICENSE", "license.txt", "LICENSE.md", "LICENSE.txt", "license.md"), "found" if exists("LICENSE", "license.txt", "LICENSE.md", "LICENSE.txt", "license.md") else "no licence file")
    res["ST09"] = (exists("README.md", "README.rst", "README"), "found" if exists("README.md", "README.rst", "README") else "no README")
    has_cl = any(repo.glob("commitlint*")) or "commitlint" in pc.lower() or "commitlint" in wf_text
    res["ST10"] = (has_cl, "found" if has_cl else "no commitlint config, pre-commit hook or workflow")
    res["ST11"] = (exists("CODEOWNERS", ".github/CODEOWNERS", "SECURITY.md", ".github/SECURITY.md"), "found" if exists("CODEOWNERS", ".github/CODEOWNERS", "SECURITY.md", ".github/SECURITY.md") else "no CODEOWNERS or SECURITY.md")
    tests = sum(1 for _ in repo.rglob("test_*.py") if "node_modules" not in _.parts and ".git" not in _.parts)
    res["ST12"] = (tests > 0, f"{tests} test files")
    res["ST13"] = ("semgrep" in wf_text or "semgrep" in pc.lower(), "semgrep referenced" if ("semgrep" in wf_text or "semgrep" in pc.lower()) else "not referenced in CI or pre-commit")
    n_dt = with_df = 0
    for p in repo.glob("**/doctype/*/*.json"):
        if p.stem != p.parent.name or ".git" in p.parts:
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if d.get("doctype") != "DocType" or d.get("is_virtual"):
            continue
        py = p.with_suffix(".py")
        if py.is_file():
            n_dt += 1
            with_df += "frappe.types import DF" in py.read_text(encoding="utf-8", errors="replace")
    res["ST15"] = (None, "no DocType controllers") if not n_dt else (with_df / n_dt >= 0.8, f"{with_df}/{n_dt} controllers")
    res["ST16"] = (exists(".editorconfig"), "found" if exists(".editorconfig") else "no .editorconfig")
    return res


def collisions(apps):
    """Cross-app hook collisions: the same DocType or method overridden by more than one app."""
    seen = defaultdict(lambda: defaultdict(list))
    for a in apps:
        for rule, key in (("H03", "override_doctype_class"), ("H04", "override_whitelisted_methods")):
            for _, _, item in a["findings"].get(rule, {}).get("samples", []):
                seen[key][item].append(a["name"])
    return {k: {i: names for i, names in v.items() if len(names) > 1} for k, v in seen.items()}


# ======================================================================= infra scanning
INFRA_NAMES = re.compile(r"(^|/)(Dockerfile[^/]*|Containerfile[^/]*|.*compose.*\.ya?ml|pwd\.yml|values[^/]*\.ya?ml|.*\.cnf|.*\.conf|site_config\.json|common_site_config\.json)$", re.I)
SECRET_RE = re.compile(r"(PASSWORD|SECRET|TOKEN|API_KEY)[A-Z_]*\s*[:=]\s*[\"']?(admin|password|passwd|123\w*|root|secret|changeme|test|frappe)[\"']?\s*$", re.I)


def service_blocks(text):
    """Very small compose reader: {service_name: text_block} from a `services:` section."""
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if re.match(r"^services:\s*$", l)), None)
    if start is None:
        return {}
    blocks, cur, name = {}, [], None
    for l in lines[start + 1:]:
        if l and not l.startswith((" ", "\t")) and not l.startswith("#"):
            break
        m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*(&\w+)?\s*$", l)
        if m:
            if name:
                blocks[name] = "\n".join(cur)
            name, cur = m.group(1), []
        elif name:
            cur.append(l)
    if name:
        blocks[name] = "\n".join(cur)
    return blocks


def scan_infra_file(path, rel, rules):
    f = defaultdict(list)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return f
    low = path.name.lower()
    is_compose = "compose" in low or low == "pwd.yml"
    is_dockerfile = low.startswith(("dockerfile", "containerfile"))
    is_values = low.startswith("values")
    is_cnf = low.endswith((".cnf", ".conf"))
    is_site = low in ("site_config.json", "common_site_config.json")
    stages = {x.lower() for x in re.findall(r"^FROM\s+.*?\s+AS\s+(\S+)", text, re.I | re.M)}
    for i, l in enumerate(text.splitlines(), 1):
        s = l.strip()
        m = re.match(r"^image:\s*[\"']?([^\s\"'#]+)", s) or re.match(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", s, re.I)
        if m and (is_compose or is_dockerfile or is_values or low.endswith((".yaml", ".yml"))):
            img = m.group(1)
            if "$" not in img and "@sha256" not in img and img.lower() not in ("scratch",) and img.lower() not in stages:
                tag = img.rsplit(":", 1)[1] if ":" in img.rsplit("/", 1)[-1] else ""
                if tag in ("", "latest"):
                    f["I01"].append((rel, i, img))
        if SECRET_RE.search(s):
            f["I08"].append((rel, i, re.sub(r"(:|=).*", r"\1 <value hidden>", s)[:60]))
    if is_compose:
        for name, blk in service_blocks(text).items():
            has = lambda pat: re.search(pat, blk, re.I) is not None
            # overlay files and services built from YAML anchors inherit these settings, so they cannot be judged line by line
            inherits = "overrides" in path.parts or "overrides/" in rel or has(r"^\s+<<:")
            if not inherits and not has(r"^\s+restart:"):
                f["I02"].append((rel, 0, name))
            if not inherits and not has(r"^\s+healthcheck:") and not has(r"^\s+test:"):
                f["I03"].append((rel, 0, name))
            if not inherits and not has(r"mem_limit|memory:|cpus:|mem_reservation"):
                f["I04"].append((rel, 0, name))
            if has(r"image:\s*[\"']?(library/)?(mariadb|mysql)"):
                if not has(r"open[-_]files[-_]limit|table[-_]open[-_]cache|nofile|ulimits"):
                    f["I05"].append((rel, 0, name))
                if not has(r"tmpdir|binlog[-_]expire|expire[-_]logs"):
                    f["I06"].append((rel, 0, name))
                if re.search(r"image:\s*[\"']?(library/)?mariadb:(1[1-9])", blk, re.I) and not has(r"innodb[-_]snapshot[-_]isolation"):
                    f["I07"].append((rel, 0, name))
    if is_values:
        if re.search(r"^\s*resources:\s*\{\}\s*$", text, re.M):
            f["I11"].append((rel, 0, "resources: {}"))
        if re.search(r"persistence:\s*\n(?:\s+.*\n)*?\s+enabled:\s*false", text):
            f["I11"].append((rel, 0, "persistence disabled"))
    if is_cnf:
        keys = {k.strip().lower().replace("-", "_") for k in re.findall(r"^\s*([A-Za-z_-]+)\s*=", text, re.M)}
        if "mysqld" in text.lower() or "mariadb" in text.lower():
            miss = [k for k in rules["cnf_expect"] if k not in keys and not (k == "binlog_expire_logs_seconds" and "expire_logs_days" in keys)]
            if miss:
                f["I12"].append((rel, 0, "missing: " + ", ".join(miss)))
    if is_site:
        try:
            cfg = json.loads(text)
        except ValueError:
            cfg = {}
        miss = [k for k in rules["site_config_expect"] if k not in cfg]
        if miss and low == "site_config.json":
            f["I13"].append((rel, 0, "not set: " + ", ".join(miss)))
        if cfg.get("developer_mode") in (1, True, "1"):
            f["I15"].append((rel, 0, "developer_mode on"))
        if low == "common_site_config.json" and cfg.get("redis_cache") and cfg.get("redis_cache") == cfg.get("redis_queue"):
            f["I14"].append((rel, 0, "same Redis URL"))
    return f


def scan_k8s_text(path, rel):
    f = defaultdict(list)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return f
    if not re.search(r"^kind:\s*(Deployment|StatefulSet|DaemonSet)\s*$", text, re.M):
        return f
    for doc in re.split(r"^---\s*$", text, flags=re.M):
        km = re.search(r"^kind:\s*(Deployment|StatefulSet|DaemonSet)\s*$", doc, re.M)
        if not km:
            continue
        nm = re.search(r"^\s*name:\s*(\S+)", doc, re.M)
        label = f"{km.group(1)}/{nm.group(1) if nm else '?'}"
        if "livenessProbe" not in doc and "readinessProbe" not in doc:
            f["I09"].append((rel, 0, label))
        if "resources:" not in doc:
            f["I10"].append((rel, 0, label))
    return f


def scan_infra(root, rules, rel_base=None):
    findings = defaultdict(list)
    n = 0
    base = rel_base or root
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules"}]
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(base).as_posix()
            if INFRA_NAMES.search(rel):
                n += 1
                for r, v in scan_infra_file(p, rel, rules).items():
                    findings[r] += v
            if fn.lower().endswith((".yaml", ".yml")) and ("templates" in p.parts or "k8s" in p.parts or "manifests" in p.parts):
                for r, v in scan_k8s_text(p, rel).items():
                    findings[r] += v
    summary = {}
    for r, v in findings.items():
        prod = [x for x in v if not is_dev_path(x[0])]
        dev = [x for x in v if is_dev_path(x[0])]
        summary[r] = {"count": len(v), "count_prod": len(prod), "count_dev": len(dev), "samples": (prod + dev)[:SAMPLE_CAP]}
    return summary, n


DEV_PATH = re.compile(r"(^|/)(\.devcontainer|\.github|devcontainer[^/]*|tests?|examples?|docs?|pwd\.yml|docker/docker-compose[^/]*)(/|$)", re.I)


def is_dev_path(rel):
    """Development, CI, demo and test files: their defaults are not what production runs."""
    return bool(DEV_PATH.search(rel))


# ======================================================================= commands
def cmd_fetch(a):
    manifest = load_json("apps.json")
    dest = Path(a.dest) if a.dest else Path(tempfile.gettempdir()) / "frappe-failproof-apps"
    dest.mkdir(parents=True, exist_ok=True)
    only = set(a.only.split(",")) if a.only else None
    skip = set(a.skip.split(",")) if a.skip else set()
    apps = [x for x in manifest["apps"] if (not only or x["name"] in only) and x["name"] not in skip]
    if a.repo:   # ad hoc: any git URL (GitHub, GitLab, self-hosted, ssh, local path); not stored in apps.json
        name = a.name or re.sub(r"\.git$", "", a.repo.rstrip("/")).rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        apps = [{"name": name, "repo": a.repo, "branch": a.branch or "HEAD", "role": "ad hoc"}]
    patterns = manifest["sparse_patterns"]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")

    def git(args, cwd=None, timeout=900):
        return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")

    def one(app):
        d = dest / app["name"]
        t0, note = time.time(), ""
        clone_base = ["-c", "core.longpaths=true", "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--single-branch", "--no-tags"]
        if d.exists():
            if a.update:
                r = git(["-c", "core.longpaths=true", "fetch", "--depth", "1", "origin", app["branch"]], cwd=d)
                if r.returncode == 0:
                    git(["-c", "core.longpaths=true", "checkout", "FETCH_HEAD"], cwd=d)
                git(["sparse-checkout", "set", "--no-cone", *patterns], cwd=d)   # re-apply patterns so newly listed files appear
                git(["-c", "core.longpaths=true", "checkout"], cwd=d)
                note = "updated" if r.returncode == 0 else "update failed: " + r.stderr.strip()[:80]
            else:
                note = "already present"
        else:
            r = git([*clone_base, *(["--branch", app["branch"]] if app["branch"] != "HEAD" else []), app["repo"], str(d)])
            if r.returncode != 0:
                r = git([*clone_base, app["repo"], str(d)])
                note = f"branch {app['branch']} missing, used the default branch" if app["branch"] != "HEAD" else ""
                if r.returncode != 0:
                    return {"name": app["name"], "ok": False, "error": r.stderr.strip()[:200]}
            git(["sparse-checkout", "set", "--no-cone", *patterns], cwd=d)
            r = git(["-c", "core.longpaths=true", "checkout"], cwd=d)
            if r.returncode != 0:
                return {"name": app["name"], "ok": False, "error": r.stderr.strip()[:200]}
        sha = git(["rev-parse", "HEAD"], cwd=d).stdout.strip()
        br = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=d).stdout.strip()
        size = sum(f.stat().st_size for f in d.rglob("*") if f.is_file() and ".git" not in f.parts)
        return {"name": app["name"], "ok": True, "sha": sha, "branch": br, "bytes": size, "seconds": round(time.time() - t0), "note": note}

    results = []
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        for fut in as_completed([ex.submit(one, x) for x in apps]):
            try:
                r = fut.result()
            except Exception as e:  # keep going: one failing repo must not stop the rest
                r = {"name": "?", "ok": False, "error": str(e)[:200]}
            results.append(r)
            out(f"{'ok  ' if r['ok'] else 'FAIL'} {r['name']:18} " + (f"{r['bytes']/1e6:7.1f} MB  {r.get('seconds', 0)}s  {r['sha'][:10]} {r.get('note','')}" if r["ok"] else r["error"]))
    meta = dest / "_fetch.json"
    old = []
    if meta.is_file():                      # keep records of earlier fetches into the same folder
        try:
            old = [r for r in json.loads(meta.read_text(encoding="utf-8"))["results"] if r.get("name") not in {x["name"] for x in results}]
        except (ValueError, KeyError):
            old = []
    meta.write_text(json.dumps({"date": str(date.today()), "results": old + results}, indent=1), encoding="utf-8")
    out(f"\n{sum(r['ok'] for r in results)}/{len(results)} apps in {dest} ({sum(r.get('bytes', 0) for r in results)/1e6:.0f} MB of working files)")
    out("These are read-only copies of third-party code: never run, install or import anything inside them. Remove with: python failproof.py clean " + str(dest))


def cmd_clean(a):
    import shutil
    p = Path(a.path)
    if not (p / "_fetch.json").exists():
        sys.exit("refusing: not a folder created by `fetch` (no _fetch.json)")
    shutil.rmtree(p, ignore_errors=True)
    out(f"removed {p}")


def app_dirs(apps_dir, extra):
    dirs = {}
    base = Path(apps_dir) if apps_dir else None
    if base and base.is_dir():
        for d in sorted(base.iterdir()):
            if d.is_dir() and ((d / ".git").exists() or (d / "pyproject.toml").is_file() or (d / "setup.py").is_file() or find_hooks_files(d, 2)):
                dirs[d.name] = d
    for e in extra or []:
        n, sep, p = e.partition("=")
        if not sep:                       # --path /some/app  ->  name = folder name
            n, p = Path(e).resolve().name, e
        dirs[n] = Path(p)
    return dirs


def set_target(a):
    global TARGET_FRAPPE
    if getattr(a, "target_frappe", None):
        nums = [int(x) for x in re.findall(r"\d+", a.target_frappe)][:3]
        TARGET_FRAPPE = tuple(nums + [0] * (3 - len(nums)))


def cmd_scan(a):
    set_target(a)
    rules = load_json("rules.json")
    dirs = app_dirs(a.apps_dir, a.link)
    if not dirs:
        sys.exit("no apps found: run `fetch` first, or pass --apps-dir / --link name=path")
    t0 = time.time()
    results = []
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(scan_app, n, d): n for n, d in dirs.items()}
        for fut in as_completed(futs):
            n = futs[fut]
            try:
                r = fut.result()
            except Exception as e:
                out(f"scan failed for {n}: {e}")
                continue
            infra, n_infra = scan_infra(dirs[n], rules)
            r["infra"], r["infra_files"] = infra, n_infra
            results.append(r)
            out(f"scanned {n:16} py={r['stats'].get('py_files', 0):5} doctypes={r['stats'].get('doctypes', 0):4} findings={sum(v['count'] for v in r['findings'].values()):5} infra_files={n_infra}")
    results.sort(key=lambda r: r["name"])
    fetch_meta = {}
    if a.apps_dir and (Path(a.apps_dir) / "_fetch.json").exists():
        fetch_meta = {r["name"]: r for r in json.loads((Path(a.apps_dir) / "_fetch.json").read_text(encoding="utf-8"))["results"]}
    for r in results:
        r["fetch"] = fetch_meta.get(r["name"], {})
    doc = {"date": str(date.today()), "seconds": round(time.time() - t0), "target_frappe": ".".join(map(str, TARGET_FRAPPE)),
           "apps": results, "collisions": collisions(results)}
    ensure_parent(a.out).write_text(json.dumps(doc, indent=1, ensure_ascii=False), encoding="utf-8")
    out(f"\nwrote {a.out} ({len(results)} apps, {doc['seconds']}s)")


def cmd_check_setup(a):
    rules = load_json("rules.json")
    root = Path(a.path)
    if not root.exists():
        sys.exit(f"not found: {root}")
    base = root if root.is_dir() else root.parent
    if root.is_file():
        f = scan_infra_file(root, root.name, rules)
        findings, n = {r: {"count": len(v), "samples": v} for r, v in f.items()}, 1
    else:
        findings, n = scan_infra(root, rules, base)
    out(f"checked {n} setup files under {root}")
    if not findings:
        out("no infrastructure findings from the built-in rules (that does not prove the setup is safe)")
    reg = {fp["id"]: fp for fp in load_json("register.json")["failure_points"]}
    for r, v in sorted(findings.items()):
        info = rules["infra_rules"][r]
        out(f"\n[{r}] {info['title']}  ({info['severity']})  -> {', '.join(info['fp'])}: " + "; ".join(reg[x]["title"] for x in info["fp"] if x in reg))
        for rel, line, txt in v["samples"][:8]:
            out(f"    {rel}{':' + str(line) if line else ''}  {txt}")
    if a.json:
        ensure_parent(a.json).write_text(json.dumps({"path": str(root), "date": str(date.today()), "findings": findings}, indent=1), encoding="utf-8")
        out(f"\nwrote {a.json}")
    return findings


DOMAIN = "Domain (laboratory)"   # example domain pack; replace or extend with your own area names in data/register.json


def checklist_md(name, kind, areas, findings=None):
    reg = load_json("register.json")["failure_points"]
    fp_hit = defaultdict(list)
    rules = load_json("rules.json")["infra_rules"]
    for r in (findings or {}):
        for fid in rules[r]["fp"]:
            fp_hit[fid].append(r)
    rows = [f for f in reg if f["area"] in areas]
    md = [f"# Failure-proofing checklist: {name}", "", f"Kind: {kind} · created {date.today()} · generated by the frappe-failproof skill from the register ({len(rows)} failure points).",
          "Fill the last three columns. `Status`: open / mitigated / accepted / n-a. Anything `accepted` needs a reason and an owner.", "",
          "| ID | Failure point | Design countermeasure | Auto-check | Applies (y/n) | Mitigation in this setup | Status |", "|---|---|---|---|---|---|---|"]
    for f in rows:
        auto = ("GAP " + ",".join(fp_hit[f["id"]])) if f["id"] in fp_hit else ""
        md.append(f"| {f['id']} | {f['title'].replace('|', '/')} | {f['design'].replace('|', '/')} | {auto} |  |  | open |")
    if kind == "app":
        std = load_json("standards.json")["standards"]
        md += ["", f"## Frappe engineering standards ({len(std)})", "", "Paraphrased from Frappe's own published material; `Auto-check` names the scan or structure rule that tests it (`manual` = review judgement).", "",
               "| ID | Area | Standard | Source | Auto-check | Applies (y/n) | Evidence / notes | Status |", "|---|---|---|---|---|---|---|---|"]
        for s in std:
            md.append(f"| {s['id']} | {s['area']} | {s['rule'].replace('|', '/')} | {s['source'].replace('|', '/')} | {s['check']} |  |  | open |")
    md += ["", "## Review log", "", "| Date | Reviewer | Notes |", "|---|---|---|", f"| {date.today()} | | created |", ""]
    return "\n".join(md)


def cmd_new_setup(a):
    areas = {"vm": ["Database", "Application", "Infrastructure"], "compose": ["Database", "Application", "Infrastructure"],
             "k8s": ["Database", "Application", "Infrastructure"], "design": ["Application", "Database", DOMAIN],
             "app": ["Application", "Database", DOMAIN],
             "all": ["Database", "Application", "Infrastructure", DOMAIN]}[a.kind]
    findings = None
    if a.check:
        findings = cmd_check_setup(argparse.Namespace(path=a.check, json=None))
    outdir = Path(a.out)
    outdir.mkdir(parents=True, exist_ok=True)
    p = outdir / f"{re.sub(r'[^a-z0-9]+', '-', a.name.lower()).strip('-')}.md"
    if p.exists() and not a.force:
        sys.exit(f"{p} exists; use --force to overwrite (it may contain your answers)")
    p.write_text(checklist_md(a.name, a.kind, areas, findings), encoding="utf-8")
    out(f"\nwrote checklist {p}")


def standard_status(std, findings, structure):
    """gap / ok / review for one standard, from rule hits and structure checks."""
    ids = [c.strip() for c in std["check"].split(",") if c.strip() and c.strip() != "manual"]
    if not ids:
        return "review", "manual review"
    gaps, notes = [], []
    code_rules = load_json("rules.json")["code_rules"]
    for i in ids:
        if i.startswith("ST"):
            s = structure.get(i)
            if s and s["ok"] is False:
                gaps.append(f"{i} {ST_TITLES.get(i, '')}: {s['detail']}")
        else:
            n = findings.get(i, {}).get("count", 0)
            if n:
                (gaps if code_rules.get(i, {}).get("severity") in ("medium", "high") else notes).append(f"{i} x{n}")
    if gaps:
        return "gap", "; ".join(gaps + notes)
    if notes:
        return "review", "informational hits, judge each: " + "; ".join(notes)
    return "ok", "automated checks pass"


def cmd_check_standards(a):
    """Check one app (or any repo with a Frappe app) against the Frappe standards catalog."""
    set_target(a)
    root = Path(a.path)
    if not root.is_dir():
        sys.exit(f"not a folder: {root}")
    app = scan_app(root.name, root)
    std = load_json("standards.json")["standards"]
    out(f"{root}: {app['stats'].get('py_files', 0)} Python files, {app['stats'].get('doctypes', 0)} DocTypes scanned\n")
    out("Structure checks")
    for k, v in sorted(app["structure"].items()):
        mark = {True: "ok  ", False: "FAIL", None: "n/a "}[v["ok"]]
        out(f"  {mark} {k} {ST_TITLES.get(k, '')}  ({v['detail']})")
    out("\nStandards")
    tally = Counter()
    for s in std:
        st, detail = standard_status(s, app["findings"], app["structure"])
        tally[st] += 1
        if st != "ok" and (a.all or st == "gap"):
            out(f"  [{st:6}] {s['id']} {s['area']}: {s['rule'][:110]}" + (f"\n           -> {detail}" if st == "gap" else ""))
    out(f"\n{tally['ok']} automated checks pass, {tally['gap']} gaps, {tally['review']} need manual review (use --all to list them)")
    if a.json:
        ensure_parent(a.json).write_text(json.dumps({"path": str(root), "date": str(date.today()), "structure": app["structure"],
                                            "findings": {r: v["count"] for r, v in app["findings"].items()},
                                            "standards": {s["id"]: standard_status(s, app["findings"], app["structure"])[0] for s in std}}, indent=1), encoding="utf-8")
        out(f"wrote {a.json}")


# ----------------------------------------------------------------------- register
def reg_load():
    return load_json("register.json")


def reg_save(r):
    (DATA / "register.json").write_text(json.dumps(r, indent=1, ensure_ascii=False), encoding="utf-8")


def cmd_register(a):
    r = reg_load()
    fps = r["failure_points"]
    if a.action == "list":
        for f in fps:
            out(f"{f['id']}  {f['area']:14} [{f['evidence']}] {f['title']}")
    elif a.action == "show":
        f = next((x for x in fps if x["id"] == a.id), None)
        if not f:
            sys.exit(f"no such id {a.id}")
        for k, v in f.items():
            out(f"{k:9}: {v}")
    elif a.action == "add":
        need = ("area", "title", "signal", "design", "detect", "evidence", "affects")
        miss = [k for k in need if not getattr(a, k)]
        if miss:
            sys.exit("missing: " + ", ".join("--" + m for m in miss))
        nid = f"F{max(int(x['id'][1:]) for x in fps) + 1:02d}"
        fps.append({"id": nid, "area": a.area, "title": a.title, "signal": a.signal, "design": a.design, "detect": a.detect, "evidence": a.evidence, "affects": a.affects})
        reg_save(r)
        out(f"added {nid}: {a.title}  (run `update` to regenerate the documents)")


# ----------------------------------------------------------------------- update
def replace_block(path, marker, content):
    begin, end = f"<!-- {marker}:begin -->", f"<!-- {marker}:end -->"
    block = f"{begin}\n{content.rstrip()}\n{end}"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    if begin in text and end in text:
        text = re.sub(re.escape(begin) + r".*?" + re.escape(end), lambda m: block, text, flags=re.S)
    else:
        text = text.rstrip() + "\n\n" + block + "\n"
    path.write_text(text, encoding="utf-8")


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def render_register(reg, scan, rules):
    seen = {}
    if scan:
        for rid, info in {**rules["code_rules"], **rules["doctype_rules"], **rules["hook_rules"]}.items():
            tot = sum(a["findings"].get(rid, {}).get("count", 0) for a in scan["apps"])
            napps = sum(1 for a in scan["apps"] if a["findings"].get(rid, {}).get("count", 0))
            for fid in info["fp"]:
                seen.setdefault(fid, []).append(f"{rid}: {tot:,} in {napps} apps")
        for rid, info in rules["infra_rules"].items():
            tot = sum(a.get("infra", {}).get(rid, {}).get("count_prod", 0) for a in scan["apps"])
            napps = sum(1 for a in scan["apps"] if a.get("infra", {}).get(rid, {}).get("count_prod", 0))
            if tot:
                for fid in info["fp"]:
                    seen.setdefault(fid, []).append(f"{rid}: {tot} in {napps} production-style setups")
    fps = reg["failure_points"]
    md = ["# Failure-point register for Frappe systems", "",
          "Generated by `failproof.py update` from `data/register.json`. Add or change entries with `failproof.py register add` or by editing that file, not here.", "",
          "**How to use it: before proposing or reviewing a design, read this register, name the failure points (by ID) that apply, and say how the design handles each one. Add new failure points when you find them.**", "",
          "Evidence tags: " + "; ".join(f"**{k}** {v}" for k, v in reg["evidence_levels"].items()) + ".", ""]
    if scan:
        md += [f"Last ecosystem scan: {scan['date']}, {len(scan['apps'])} apps, Frappe target {scan['target_frappe']} (details in `ecosystem-scan.md`). The column 'Seen in ecosystem' counts static-check hits (rule IDs from the skill) and is a risk signal, not proof of a bug.", ""]
    md += [f"{len(fps)} failure points. A machine-readable graph is written next to this file as `failure-points.jsonld`.", ""]
    for area in dict.fromkeys(f["area"] for f in fps):
        rows = [f for f in fps if f["area"] == area]
        if not rows:
            continue
        md += [f"## {area} ({len(rows)})", "", "| ID | Failure point | Signal | Design countermeasure | Detection | Evidence | Seen in ecosystem | Affects |", "|---|---|---|---|---|---|---|---|"]
        for f in rows:
            e = lambda s: str(s).replace("|", "\\|")
            md.append(f"| {f['id']} | {e(f['title'])} | {e(f['signal'])} | {e(f['design'])} | {e(f['detect'])} | {f['evidence']} | {e('; '.join(seen.get(f['id'], [])))} | {e(f['affects'])} |")
        md.append("")
    md += ["## Design rules distilled from the register", ""] + [f"{i}. {r}" for i, r in enumerate(reg["design_rules"], 1)]
    md += ["", "## Known gaps in this research", "",
           "- Forum and vendor reports (tag F) are anecdotal; measure on the real system.",
           "- Entries tagged G are general engineering knowledge and were not verified against source or documentation.",
           "- Static checks are heuristics: a hit marks a place to look, a miss is not proof of safety; runtime and load behaviour were not tested.",
           "- The register describes what to design for; it is not a validated risk assessment (no FMEA scoring yet).", ""]
    return "\n".join(md)


def render_graph(reg):
    ctx = {"fp": "https://example.org/failproof#", "schema": "https://schema.org/", "name": "schema:name", "description": "schema:description",
           "area": "fp:area", "evidence": "fp:evidence", "signal": "fp:signal", "detection": "fp:detection",
           "affects": {"@id": "fp:affects", "@type": "@id"}, "partOf": {"@id": "fp:partOf", "@type": "@id"}}
    fps = reg["failure_points"]
    g = [{"@id": "fp:register", "@type": "fp:Register", "name": "Failure-point register", "description": f"{len(fps)} failure points with design countermeasures"}]
    parts = sorted({p.strip() for f in fps for p in f["affects"].split(",")})
    g += [{"@id": f"fp:part-{slug(p)}", "@type": "fp:Part", "name": p} for p in parts]
    for f in fps:
        g.append({"@id": f"fp:{f['id'].lower()}", "@type": "fp:FailurePoint", "name": f"{f['id']} {f['title']}", "area": f["area"], "evidence": f["evidence"],
                  "signal": f["signal"], "detection": f["detect"], "description": f["design"], "partOf": "fp:register",
                  "affects": [f"fp:part-{slug(p.strip())}" for p in f["affects"].split(",")]})
    return {"@context": ctx, "@graph": g}


def render_scan_md(scan, rules):
    allr = {**rules["code_rules"], **rules["doctype_rules"], **rules["hook_rules"]}
    md = [f"# Ecosystem failure-spot scan ({scan['date']})", "",
          f"Static scan of {len(scan['apps'])} Frappe apps, read from shallow clones (never executed), judged against Frappe {scan['target_frappe']}. Produced by the `frappe-failproof` skill; hits are places to look, not confirmed bugs.", "",
          "## Apps", "", "| App | Branch @ commit | Py files | DocTypes | Frappe constraint | Admits v16? | Python | Licence | Parse failures |", "|---|---|---|---|---|---|---|---|---|"]
    for a in scan["apps"]:
        c, fm, s = a["compat"], a.get("fetch", {}), a["stats"]
        ok = {True: "yes", False: "**no**", None: "unknown"}[c["v16_ok"]]
        md.append(f"| {a['name']} | {fm.get('branch', '')} @ {fm.get('sha', '')[:8]} | {s.get('py_files', 0)} | {s.get('doctypes', 0)} | {c['frappe_spec'] or '-'} | {ok} | {c['python'] or '-'} | {c['license'] or '-'} | {len(a['parse_failures'])} |")
    md += ["", "## Code and hook checks (hits per app)", ""]
    rids = [r for r in allr if any(a["findings"].get(r) for a in scan["apps"])]
    md += ["| App | " + " | ".join(rids) + " |", "|---|" + "---|" * len(rids)]
    for a in scan["apps"]:
        md.append(f"| {a['name']} | " + " | ".join(str(a["findings"].get(r, {}).get("count", 0)) for r in rids) + " |")
    md += ["", "| Rule | Meaning | Failure points | Why it matters |", "|---|---|---|---|"]
    for r in rids:
        md.append(f"| {r} | {allr[r]['title']} | {', '.join(allr[r]['fp'])} | {allr[r].get('why', '')} |")
    # top apps per rule with samples
    md += ["", "## Examples (first locations per rule, top apps)", ""]
    for r in rids:
        top = sorted(scan["apps"], key=lambda a: -a["findings"].get(r, {}).get("count", 0))[:3]
        top = [a for a in top if a["findings"].get(r, {}).get("count", 0)]
        if not top:
            continue
        md.append(f"**{r} {allr[r]['title']}**")
        for a in top:
            samples = a["findings"][r]["samples"][:3]
            md.append(f"- {a['name']} ({a['findings'][r]['count']}): " + "; ".join(f"`{s[0]}:{s[1]}`" for s in samples))
        md.append("")
    md += ["## Cross-app hook collisions", ""]
    col = scan["collisions"]
    if not any(col.values()):
        md.append("None found among the scanned apps.")
    for k, v in col.items():
        for item, names in v.items():
            md.append(f"- `{k}` `{item}` is overridden by: {', '.join(names)}")
    irules = rules["infra_rules"]
    dev_total = sum(v.get("count_dev", 0) for a in scan["apps"] for v in a.get("infra", {}).values())
    md += ["", "## Infrastructure findings: production-style files", "",
           f"Files under `.devcontainer`, `.github`, `tests`, `docs`, `docker/docker-compose*` and demo `pwd.yml` are development or CI setups; their {dev_total} findings are excluded here (they mostly show that dev compose files use `:latest` images, default passwords and no limits, which is normal for development and a warning if copied into production).", ""]
    any_i = False
    for a in scan["apps"]:
        for r, v in sorted(a.get("infra", {}).items()):
            if not v.get("count_prod", 0):
                continue
            any_i = True
            prod = [s for s in v["samples"] if not is_dev_path(s[0])]
            md.append(f"- **{a['name']}** [{r}] {irules[r]['title']} ({irules[r]['severity']}): {v['count_prod']}; e.g. " + "; ".join(f"`{s[0]}{':' + str(s[1]) if s[1] else ''}` {s[2]}" for s in prod[:2]))
    if not any_i:
        md.append("None found by the built-in infrastructure rules.")
    md += ["", "## Limits of this scan", "",
           "- Heuristic AST and regex checks over default-branch or `version-16` code; no runtime, no load test, no dependency CVE audit.",
           "- A file that Python 3.11 cannot parse after the 3.12+ rewrite is counted under 'Parse failures' and skipped.",
           "- Frappe constraints are compared with version " + scan["target_frappe"] + ".", ""]
    return "\n".join(md)


def render_standards_md(scan, rules):
    sd = load_json("standards.json")
    std, src = sd["standards"], sd["sources"]
    md = ["# Frappe engineering standards (catalog and conformance)", "",
          "Generated by the `frappe-failproof` skill from `data/standards.json`. The standards are paraphrased from Frappe's own published material (sources below); read the originals for the exact wording. "
          "`Auto-check` names the scan rule (R/H/D) or structure check (ST) that tests a standard; `manual` means review judgement. Use `failproof.py check-standards <app folder>` on our own app, and `failproof.py new-setup <name> --kind app` for a checklist.", "",
          "## Sources", ""] + [f"- **{k}**: {v}" for k, v in src.items()]
    md += ["", f"## Standards ({len(std)})", ""]
    for area in dict.fromkeys(s["area"] for s in std):
        md += [f"### {area}", "", "| ID | Standard | Source | Auto-check | Failure points |", "|---|---|---|---|---|"]
        for s in std:
            if s["area"] == area:
                md.append(f"| {s['id']} | {s['rule'].replace('|', '/')} | {s['source'].replace('|', '/')} | {s['check']} | {', '.join(s['fp'])} |")
        md.append("")
    if scan:
        sts = sorted({k for a in scan["apps"] for k in a.get("structure", {})})
        md += [f"## Structure conformance of the {len(scan['apps'])} scanned apps ({scan['date']})", "",
               "ok = conforms, **-** = does not, ? = could not judge. Tooling repos (bench, helm, frappe_docker, semgrep-rules and similar) are not Frappe apps, so many rows do not apply to them.", "",
               "| App | " + " | ".join(sts) + " | Passed |", "|---|" + "---|" * (len(sts) + 1)]
        for a in scan["apps"]:
            cells, ok, n = [], 0, 0
            for k in sts:
                v = a.get("structure", {}).get(k, {}).get("ok")
                cells.append({True: "ok", False: "**-**", None: "?"}[v])
                if v is not None:
                    n += 1
                    ok += bool(v)
            md.append(f"| {a['name']} | " + " | ".join(cells) + f" | {ok}/{n} |")
        md += ["", "| Check | Meaning |", "|---|---|"] + [f"| {k} | {ST_TITLES.get(k, '')} |" for k in sts]
        # rule counts relevant to standards
        md += ["", "## Code-rule hits that map to standards (all scanned apps)", "", "| Standard | Rule hits | Apps affected |", "|---|---|---|"]
        for s in std:
            ids = [c.strip() for c in s["check"].split(",") if c.strip().startswith(("R", "H", "D"))]
            if not ids:
                continue
            per_rule = {i: sum(a["findings"].get(i, {}).get("count", 0) for a in scan["apps"]) for i in ids}
            napps = sum(1 for a in scan["apps"] if any(a["findings"].get(i, {}).get("count", 0) for i in ids))
            hits = ", ".join(f"{i}={n}" for i, n in per_rule.items())
            md.append(f"| {s['id']} {s['rule'][:70]}... | {hits} | {napps} |")
    md += ["", "## Reading this", "",
           "- A hit is a place to look, not proof of a defect; Frappe's own apps also show hits because several rules are heuristics.",
           "- Standards marked `manual` are the ones that matter most for correctness and security (S01, S03, S17, S28); a green scan says nothing about them.",
           "- Standards change: re-run `fetch --update`, `scan` and `update` after Frappe publishes new guidance, and edit `data/standards.json` when a source changes.", ""]
    return "\n".join(md)


def cmd_update(a):
    """Write the register, its graph, the standards report and (with a scan) the scan report into --out-dir."""
    od = Path(a.out_dir)
    od.mkdir(parents=True, exist_ok=True)
    reg, rules = reg_load(), load_json("rules.json")
    scan = json.loads(Path(a.scan).read_text(encoding="utf-8")) if a.scan and Path(a.scan).exists() else None
    (od / "failure-points-register.md").write_text(render_register(reg, scan, rules), encoding="utf-8")
    (od / "failure-points.jsonld").write_text(json.dumps(render_graph(reg), indent=1, ensure_ascii=False), encoding="utf-8")
    out(f"wrote failure-points-register.md and failure-points.jsonld ({len(reg['failure_points'])} failure points)")
    (od / "frappe-standards.md").write_text(render_standards_md(scan, rules), encoding="utf-8")
    out("wrote frappe-standards.md")
    if scan:
        (od / "ecosystem-scan.md").write_text(render_scan_md(scan, rules), encoding="utf-8")
        slim = {k: scan[k] for k in ("date", "target_frappe", "collisions")}
        slim["apps"] = [{kk: vv for kk, vv in x.items() if kk != "parse_failures"} | {"parse_failures": len(x["parse_failures"])} for x in scan["apps"]]
        (od / "ecosystem-scan.json").write_text(json.dumps(slim, indent=1, ensure_ascii=False), encoding="utf-8")
        out("wrote ecosystem-scan.md and ecosystem-scan.json")


def main(argv=None):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="failproof.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("fetch", help="shallow sparse clones of the apps in data/apps.json")
    s.add_argument("--dest"); s.add_argument("--only"); s.add_argument("--skip"); s.add_argument("--jobs", type=int, default=4); s.add_argument("--update", action="store_true")
    s.add_argument("--repo", help="clone any git URL instead of the manifest"); s.add_argument("--name"); s.add_argument("--branch")
    s.set_defaults(fn=cmd_fetch)
    s = sub.add_parser("clean", help="delete a folder created by fetch"); s.add_argument("path"); s.set_defaults(fn=cmd_clean)
    s = sub.add_parser("scan", help="static checks over cloned apps")
    s.add_argument("--apps-dir", help="folder whose sub-folders are apps (git clones, a bench apps/ folder, unzipped apps)"); s.add_argument("--link", action="append", help="name=path of an existing checkout"); s.add_argument("--path", action="append", dest="link", help="path of one app folder (name = folder name)")
    s.add_argument("--out", default="findings.json"); s.add_argument("--jobs", type=int, default=4); s.add_argument("--target-frappe", help="Frappe version to judge against, e.g. 15.50 (default 16.62.0); v16-only rules are skipped for older targets")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("check-setup", help="audit a deployment setup folder or file"); s.add_argument("path"); s.add_argument("--json"); s.set_defaults(fn=cmd_check_setup)
    s = sub.add_parser("new-setup", help="scaffold a failure-proofing checklist")
    s.add_argument("name"); s.add_argument("--kind", choices=["vm", "compose", "k8s", "design", "app", "all"], default="all"); s.add_argument("--out", default="setups")
    s.add_argument("--check", help="also audit this setup path and mark gaps"); s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_new_setup)
    s = sub.add_parser("check-standards", help="check an app folder against the Frappe standards catalog")
    s.add_argument("path"); s.add_argument("--all", action="store_true", help="also list standards that need manual review"); s.add_argument("--json"); s.add_argument("--target-frappe", help="Frappe version to judge against (default 16.62.0)")
    s.set_defaults(fn=cmd_check_standards)
    s = sub.add_parser("register", help="list, show or add failure points")
    s.add_argument("action", choices=["list", "show", "add"]); s.add_argument("id", nargs="?")
    for k in ("area", "title", "signal", "design", "detect", "evidence", "affects"):
        s.add_argument("--" + k)
    s.set_defaults(fn=cmd_register)
    s = sub.add_parser("update", help="regenerate the register, graph, standards and scan reports into a folder")
    s.add_argument("--out-dir", required=True, help="folder to write into"); s.add_argument("--scan", help="findings.json from `scan`")
    s.set_defaults(fn=cmd_update)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
