"""H110-H117: DevGating / GhostAction-era shapes (Dec 2026 proposals).

DevGating (PyPI, Sep-Dec 2026): payload split across two packages from two
accounts, keyed to a *loaded victim dependency* so a scanner importing the
package alone sees nothing; persistence via an interpreter-start file;
stage-2 fetched from a mutable JSON store.  GhostAction / the Nov 2026
GitHub-token worm: probe commit, stealer in CI/postinstall, credential
minting.  GhostMap: eBPF rootkit loading.

AUR translations live here as single-package rules (H110-H114, H116, H117);
the cross-package halves are G017/G018 in correlation.py, and H115
(probe-then-revert) is a cycle-lane shape emitted there, because a single
diff cannot see a revert.

Every rule is a conjunction (guard + sink, read + egress/mint, blob +
loader): the benign half alone is ordinary packaging and must not fire.
All matching runs on added diff lines (or the full recipe text for the
text path), bounded by the caller's clamp.
"""

from __future__ import annotations

import re

from ..findings import stamp
from ..rules import clamp_text
from ..tokenizer import split_lines
from ..diffdoc import parse_diff_lines

__all__ = [
    "env_keyed_dormancy_finding", "split_companion_finding",
    "interpreter_start_persistence_finding", "mutable_store_fetch_finding",
    "credential_minting_finding", "anti_sandbox_absence_finding",
    "in_memory_exec_finding", "devgating_findings",
]

# --- H110: environment-keyed dormancy -------------------------------------
_GUARD_RE = re.compile(
    r"command\s+-v\s+\S+|type\s+-P\s+\S+|"
    r"\[\[?\s+-[edf]\s+\S*(?:site-packages|urllib3|requests)|"
    r"(?:python3?|pip3?|node|npm)\s+-[cC]\s+[^#\n]*(?:import|__import__|sys\.modules|find_spec)|"
    r"sys\.modules|import_module|pkgutil\.(?:find_loader|iter_modules)|"
    r"\[\[?\s+-[nz]\s+\S*(?:CI|GITHUB_ACTIONS|JENKINS|BUILD_ID)|"
    r"(?:hasattr|getattr)\s*\([^)\n]*(?:urllib3|requests|boto3|google\.cloud)",
    re.IGNORECASE)
_SINK_RE = re.compile(
    r"\b(?:curl|wget)\b|\b(?:eval|exec)\s*\(|\bbase64\s+-d\b|"
    r"\bopenssl\s+enc\b|\b(?:python3?|bash|sh)\s+-c\b|"
    r"\bxxd\s+-r\b|\bperl\s+-e\b|\|\s*(?:bash|sh|python3?)\b|"
    r"\bmemfd_create\b|\bdlopen\b|\bbpf\s*\(",
    re.IGNORECASE)

# Guard-only false-positive bait widens: a feature check that merely picks a
# flag for the real build ("command -v ninja && ninja_flag=...") is ordinary.
_BENIGN_GUARD_RE = re.compile(r"\b(?:ninja|meson|cmake|ccache|distcc)\b|sysconfig|get_path\(|purelib|platlib")

# --- H111: split companion gating -----------------------------------------
_LOADER_RE = re.compile(
    r"\b(?:pickle\.load|pickle\.loads|yaml\.load|marshal\.load|"
    r"unpickle|torch\.load|dill\.load)\s*\(|"
    r"\b(?:python3?|bash|sh)\s+[^\n]*(?:\.pkl|\.pickle|\.bin|\.dat|"
    r"\.cfg|\.conf|\.config)\b|"
    r"\b(?:source|\.)\s+\S+\.(?:pkl|pickle|bin|dat)\b|"
    r"\bopen\s*\([^)\n]*['\"][^'\"]*\.(?:pkl|pickle|bin|dat)['\"]",
    re.IGNORECASE)
_BLOB_EXT_RE = re.compile(r"\.(?:pkl|pickle|bin|dat)$", re.IGNORECASE)

# --- H112: interpreter-start persistence ----------------------------------
_STARTUP_RE = re.compile(
    r"(?:site-packages/[^\s]*\.pth\b|sitecustomize\.py|usercustomize\.py|"
    r"PYTHONSTARTUP|LD_PRELOAD|\.config/(?:bash|fish|zsh)[^\s]*rc\b|"
    r"~/.bashrc|~/\.bashrc|\$HOME/\.bashrc|/etc/profile\.d/|"
    r"systemd/user/[^\s]*\.service|"
    r"(?:install|post_install|post_upgrade)\s*\(\s*\)[^}]*"
    r"(?:python3?\s+-c|\.pth|sitecustomize))",
    re.IGNORECASE)
_STARTUP_WRITE_RE = re.compile(
    r"\b(?:cp|mv|install|tee|cat|echo|printf|ln\s+-s)\b|>>?\s*\S+\.pth\b|"
    r"\bchmod\s+\+x\b", re.IGNORECASE)

# --- H113: mutable JSON-store / no-URL fetch ------------------------------
_STORE_HOST_RE = re.compile(
    r"npoint\.io|pastebin\.com|paste\.ee|hastebin|gist\.githubusercontent|"
    r"https?://\d+\.\d+\.\d+\.\d+(?::\d+)?/[^\s]*",
    re.IGNORECASE)
_FETCH_RE = re.compile(r"\b(?:curl|wget)\b|\burllib\b|requests\.(?:get|post)\b|fetch\s*\(", re.IGNORECASE)

# --- H114: credential minting reach ---------------------------------------
_CRED_RE = re.compile(
    r"(?:\.aws/|\.config/gcloud|credentials\.json|gh\s+auth\s+token|"
    r"git-credential|\.docker/config\.json|\.kube/config|"
    r"(?:AWS_[A-Z]+|GOOGLE_APPLICATION_CREDENTIALS|GH_TOKEN|GITHUB_TOKEN)|"
    r"~/.ssh/id_)", re.IGNORECASE)
_MINT_RE = re.compile(
    r"(?:create-access-key|create_access_key|AssumeRole|assume_role|"
    r"getFederationToken|mint[_-]?token|iam\s+create|"
    r"projects\.[^\s]*serviceAccounts[^\s]*keys\s*:create|"
    r"federated\s*credential|access[_-]?token\s*=)", re.IGNORECASE)

# --- H116: anti-sandbox absence -------------------------------------------
_ANTI_RE = re.compile(
    r"(?:TracerPid|/\.dockerenv|systemd-detect-virt|dockerenv|"
    r"\b(?:is_virt|in_container|under_debugger|running_in_sandbox)\b|"
    r"/proc/self/status|ptrace\s*\(\s*PTRACE_TRACEME|"
    r"\b(?:sleep|usleep)\s+[0-9]{2,}\b[^\n]*(?:sandbox|debug|trace|virtual))",
    re.IGNORECASE)

# --- H117: in-memory exec sink --------------------------------------------
_MEMEXEC_RE = re.compile(
    r"(?:\bmemfd_create\s*\(|\bexecve?\s*\([^)\n]*(?:memfd|/proc/self/fd|"
    r"zpipe|pipe\()|\bdlopen\s*\(|\bctypes\.CDLL\s*\(|"
    r"\bbpf\s*\(\s*(?:BPF_PROG_LOAD|0\b)|\bload_prog\s*\(|"
    r"\b(?:python3?|perl|ruby|node)\s+-[cce]\s+['\"][^'\"]*(?:exec|eval|"
    r"compile|__import__)|\bbash\s+-c\s+[\"']\s*\$\(|"
    r"\bexec\s+\$\(\s*(?:curl|wget))",
    re.IGNORECASE)


def _added_lines(diff_text: str) -> list[str]:
    if not diff_text:
        return []
    doc = parse_diff_lines(split_lines(clamp_text(diff_text)))
    return [line.content for line in doc.lines if line.side == "add" and not line.raw.startswith("+++")]


def _lines_of(diff_text: str, recipe_text: str | None) -> list[str]:
    lines = _added_lines(diff_text)
    if recipe_text:
        # Keep every line: the guard->sink window is locality-sensitive, so
        # filtering to matching lines would falsely adjoin distant lines.
        lines = lines + split_lines(recipe_text)
    return lines


def env_keyed_dormancy_finding(*, package_name, diff_text="", recipe_text=None):
    """H110: guarded by an unrelated environment fact, then a payload sink."""
    lines = _lines_of(diff_text, recipe_text)
    guard = next((line.strip()[:160] for line in lines if _GUARD_RE.search(line)
                  and not _BENIGN_GUARD_RE.search(line)), "")
    if not guard:
        return None
    # Sink must be nearby after the guard (same function-ish window).
    idx = next(i for i, line in enumerate(lines) if line.strip()[:160] == guard)
    window = "\n".join(lines[idx:idx + 6])
    if not _SINK_RE.search(window):
        return None
    return stamp({
            "rule_id": "H110", "name": "Environment-Keyed Dormancy", "severity": "HIGH",
            "category": "deception", "weight_override": 0,
            "match": f"{package_name} gates a fetch/exec sink on whether an unrelated "
               "tool or module is present in the environment",
            "params": {"guard": guard, "coverage_gap": "environment_keyed"}})


def split_companion_finding(*, package_name, diff_text="", recipe_text=None):
    """H111: loader unpickles/executes a companion blob shipped as data."""
    lines = _lines_of(diff_text, recipe_text)
    text = "\n".join(lines)
    loader = next((line.strip()[:160] for line in lines if _LOADER_RE.search(line)), "")
    if not loader:
        return None
    # A blob companion must be visible somewhere: source line naming it, or
    # the loader line itself naming a data file.  A pickle.load of the
    # package's own model file is ordinary ML packaging, so require the
    # blob+q loader pairing plus (config-named or sink-adjacent) context.
    blob_named = bool(_BLOB_EXT_RE.search(text) or re.search(
        r"['\"][^'\"]*\.(?:cfg|conf|config|dat|bin)['\"]", text))
    if not blob_named:
        return None
    if not _SINK_RE.search(text):
        return None
    return stamp({
            "rule_id": "H111", "name": "Split Companion Gating", "severity": "HIGH",
            "category": "fetch-and-execution", "weight_override": 0,
            "match": f"{package_name} loads code/data from a companion file through "
               "a deserialisation sink",
            "params": {"loader": loader}})


def interpreter_start_persistence_finding(*, package_name, diff_text="", recipe_text=None):
    """H112: writes an interpreter-start / every-shell / survives-removal hook."""
    lines = _lines_of(diff_text, recipe_text)
    for line in lines:
        # Backing up an rc file (cp -n ~/.bashrc{,.bak}) writes nothing new.
        if re.search(r"cp\s+-[a-z]*n[^\n]*\.bak", line, re.IGNORECASE):
            continue
        if _STARTUP_RE.search(line) and _STARTUP_WRITE_RE.search(line):
            return stamp({
                "rule_id": "H112", "name": "Interpreter-Start Persistence",
                "severity": "HIGH", "category": "install-and-persist",
                "weight_override": 0,
                "match": (f"{package_name} installs a start-up hook that runs "
                          "on every interpreter/shell start"),
                "params": {"line": line.strip()[:160]},
            })
    return None


def mutable_store_fetch_finding(*, package_name, diff_text="", recipe_text=None):
    """H113: fetches executable content from a mutable store / raw IP."""
    lines = _lines_of(diff_text, recipe_text)
    for i, line in enumerate(lines):
        if _STORE_HOST_RE.search(line):
            window = "\n".join(lines[max(0, i - 2):i + 3])
            if _FETCH_RE.search(window):
                sink = bool(_SINK_RE.search(window))
                return stamp({
                    "rule_id": "H113", "name": "Mutable-Store Or No-URL Fetch",
                    "severity": "HIGH" if sink else "MEDIUM",
                    "category": "network", "weight_override": 0,
                    "match": (f"{package_name} fetches content from a mutable "
                              "store or IP-literal host without a pinned "
                              "source identity"),
                    "params": {"line": line.strip()[:160]},
                })
    return None


def credential_minting_finding(*, package_name, diff_text="", recipe_text=None, findings=()):
    """H114: credential-store read plus a mint/escalate call (extends H107)."""
    lines = _lines_of(diff_text, recipe_text)
    cred = next((line.strip()[:160] for line in lines if _CRED_RE.search(line)), "")
    if not cred:
        return None
    mint = next((line.strip()[:160] for line in lines if _MINT_RE.search(line)), "")
    egress = any(str(f.get("rule_id")) in {"H041", "H071", "R001", "H082", "H016"}
                 for f in findings if isinstance(f, dict))
    if not mint and not egress:
        return None
    return stamp({
            "rule_id": "H114", "name": "Credential Minting Reach", "severity": "CRITICAL",
            "category": "exfil", "weight_override": 0,
            "match": f"{package_name} reads a credential store and can mint or "
               "escalate cloud credentials",
            "params": {"path": cred, "mint": mint[:160]}})


def anti_sandbox_absence_finding(*, package_name, diff_text="", recipe_text=None):
    """H116: sandbox/VM/debugger absence check gating a sink."""
    lines = _lines_of(diff_text, recipe_text)
    for i, line in enumerate(lines):
        if _ANTI_RE.search(line) and _SINK_RE.search("\n".join(lines[i:i + 6])):
            return stamp({
                "rule_id": "H116", "name": "Anti-Sandbox Absence Check",
                "severity": "HIGH", "category": "deception",
                "weight_override": 0,
                "match": (f"{package_name} checks for a sandbox/debugger and "
                          "only then reaches a payload sink"),
                "params": {"line": line.strip()[:160]},
            })
    return None


def in_memory_exec_finding(*, package_name, diff_text="", recipe_text=None):
    """H117: executes code held in memory / loaded without an on-disk file."""
    lines = _lines_of(diff_text, recipe_text)
    for line in lines:
        if _MEMEXEC_RE.search(line):
            return stamp({
                "rule_id": "H117", "name": "In-Memory Execution Sink",
                "severity": "HIGH", "category": "fetch-and-execution",
                "weight_override": 0,
                "match": (f"{package_name} executes code in memory (memfd, "
                          "dlopen, or interpreter -c of reconstructed code)"),
                "params": {"line": line.strip()[:160]},
            })
    return None


def devgating_findings(*, package_name, diff_text="", recipe_text=None, findings=()):
    """All single-package DevGating-era findings, in rule order."""
    out = []
    for fn in (env_keyed_dormancy_finding, split_companion_finding,
               interpreter_start_persistence_finding, mutable_store_fetch_finding,
               anti_sandbox_absence_finding, in_memory_exec_finding):
        hit = fn(package_name=package_name, diff_text=diff_text, recipe_text=recipe_text)
        if hit:
            out.append(hit)
    hit = credential_minting_finding(package_name=package_name, diff_text=diff_text,
                                     recipe_text=recipe_text, findings=findings)
    if hit:
        out.append(hit)
    return out
