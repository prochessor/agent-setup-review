#!/usr/bin/env python3
"""agent_check: find a few common security mistakes in an AI agent's setup.

It only reads files. It never runs, imports or changes what it reads, and it
never uses the network. It needs Python 3.9 or newer and nothing else.

    python -I agent_check.py path/to/agent
    python -I agent_check.py path/to/agent --json

Exit code: 0 = no findings, 1 = findings, 2 = the check could not run.

The report never quotes file contents. That keeps secrets out of it, and it
stops text planted in a scanned file from reaching an AI that reads the report.
"""
import argparse
import ast
import base64
import fnmatch
import json
import os
import re
import sys
import warnings
from pathlib import Path

# id: (severity, title, how to fix)
RULES = {
    "AGT01": ("high", "Secret written in a file",
              "Load it from an environment variable or secret store, and replace the old key."),
    "AGT02": ("high", "Secret placed in a prompt",
              "Keep keys in the tool code. The model never needs to see them."),
    "AGT03": ("high", "Secret written to a log",
              "Log that the key exists, not its value."),
    "AGT04": ("medium", ".env file is not covered by .gitignore",
              "Add .env to .gitignore before the first commit."),
    "AGT05": ("high", "Secret exposed to the browser",
              "Remove the NEXT_PUBLIC_ prefix and use the key only on the server."),
    "AGT06": ("high", "Permission checks turned off",
              "Remove the bypass and allow only the tools the agent needs."),
    "AGT07": ("medium", "Powerful tool allowed without limits",
              "Limit it to exact commands, folders or domains, or ask for approval."),
    "AGT08": ("medium", "Agent can reach the whole home folder or disk",
              "Give it one working folder that holds no keys."),
    "AGT09": ("high", "Agent can read private data and send data out without asking",
              "Remove one side: limit what it reads, or limit where it can send."),
    "AGT10": ("high", "Changing text reaches a shell, eval or SQL query",
              "Pass arguments as a list, use query parameters, and check values first."),
    "AGT11": ("high", "Sender check is skipped when the allowed sender is not set",
              "Stop with an error when the setting is empty."),
    "AGT12": ("medium", "Tool that is hard to undo has no visible approval step",
              "Ask a person to approve the exact action before it runs."),
    "AGT13": ("high", "Public trigger has no authentication",
              "Turn on authentication, or check the sender's signature in the next step."),
    "AGT14": ("medium", "MCP server is hard to trust",
              "Pin an exact version and use https."),
    "AGT15": ("low", "Agent run has no time limit",
              "Set a limit so a stuck or hijacked run stops."),
    "AGT16": ("high", "Public table has no Row Level Security (RLS)",
              "Run 'alter table <name> enable row level security' and add policies, or move the table out of the public schema. Without RLS the public anon key can read or change the whole table."),
    "AGT17": ("high", "Database connection string with a password written in a file",
              "Move the connection string to an environment variable, and change the password, because it is now exposed."),
    "AGT18": ("medium", "Supabase storage bucket is public",
              "Set the bucket to private and serve files through signed URLs, unless it is truly meant to be open to anyone."),
}
ORDER = {"high": 0, "medium": 1, "low": 2}

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", "site-packages"}
CODE = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
SHELL = {".sh", ".bat", ".cmd", ".ps1", ".vbs", ".yml", ".yaml", ".toml"}
TEXT = {".md", ".txt", ".log", ".jsonl", ".ini", ".cfg", ".html"}
SQL = {".sql"}
# Schemas that are not reached by the public anon key, so a missing RLS line there is not a finding.
SAFE_SCHEMAS = {"auth", "storage", "private", "app_private", "extensions", "vault", "realtime", "graphql", "pgbouncer", "cron", "net", "supabase_functions", "supabase_migrations"}
CREATE_TABLE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_.\"]+)", re.I)
RLS_TOGGLE = re.compile(r"alter\s+table\s+(?:only\s+)?([a-zA-Z0-9_.\"]+)\s+(enable|disable)\s+row\s+level\s+security", re.I)
CONN_STRING = re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://[^:/@\s\"']+:([^@\s\"']+)@", re.I)
BUCKET_PUBLIC = re.compile(r"(?:insert\s+into|update)\s+storage\.buckets\b[^;]*?\bpublic\b[^;]*?\btrue\b", re.I | re.S)
PW_PLACEHOLDER = re.compile(r"^(?:[*x_.\-]+|pass(?:word|wd)?|your[_-]?\w*|changeme|secret|user(?:name)?|example|placeholder|host|db|name|\$\{?\w+\}?|\{\{.*\}\}|<.*>|%\w+%)$", re.I)
MAX_BYTES = 5_000_000
MAX_LINE = 20_000

# Key formats that are easy to recognise.
KEY_FORMATS = re.compile(
    r"\b(?:sk-(?:ant-|proj-|or-v1-)?[A-Za-z0-9_\-]{24,}|gsk_[A-Za-z0-9]{30,}|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9\-]{20,}|AIza[0-9A-Za-z_\-]{35}"
    r"|sk_live_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_\-]{20,}|EAA[A-Za-z0-9]{40,})"
    r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.(eyJ[A-Za-z0-9_\-]{10,})\.[A-Za-z0-9_\-]{10,}")
SECRET_NAME = re.compile(
    r"(?:^|_)(?:api_?key|secret|token|password|passwd|private_?key|service_?role|(?:access|auth|agent|service)_?key)$")
ASSIGNED = re.compile(r"""["']?([A-Za-z_][\w\-]{2,60})["']?\s*[:=]\s*["']([^"'\s]{16,200})["']""")
PLACEHOLDER = re.compile(
    r"your[_\-]?|change[_\-]?me|placeholder|xxxx|<|\$\{|\{\{|process\.env|os\.environ|\.\.\.|\*\*\*", re.I)
BROWSER_SECRET = re.compile(
    r"\bNEXT_PUBLIC_\w*(?:SERVICE_ROLE|SECRET|PRIVATE|PASSWORD|OPENAI_API_KEY|ANTHROPIC_API_KEY)\w*")
BYPASS = re.compile(
    r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox"
    r"|permission[-_]?mode[\"']?[\s:=,\"']{1,6}bypassPermissions|allow_dangerous_requests\s*=\s*True", re.I)

# Tool names as Claude Code and its SDK write them. A name with "(...)" is limited, except "(*)".
EXEC_TOOLS = {"bash", "powershell", "shell", "terminal", "execute_command", "run_command"}
WRITE_TOOLS = {"write", "edit", "multiedit", "notebookedit"}
READ_TOOLS = {"read", "grep", "glob"}
SEND_TOOLS = {"webfetch"}
TOOL_LIST_NAME = re.compile(r"^(?:pre_?)?(?:allowed|approved)_?tools$", re.I)

RISKY_VERB = re.compile(
    r"^(?:delete|remove|drop|refund|pay|transfer|purchase|charge|cancel|publish|send|wipe)(?:_|$)")
APPROVAL = re.compile(r"approv|confirm|human|consent|dry_?run", re.I)
LOG_CALL = re.compile(r"^(?:print|log|debug|info|warning|error|exception|critical|write_log|console\.\w+)$")


def snake(name):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|-", "_", str(name)).lower()


def is_secret_name(name):
    return bool(SECRET_NAME.search(snake(name)))


def looks_like_secret(value):
    """True for a long mixed value that is not a placeholder, path, URL or variable."""
    v = str(value).strip()
    if v.lower().startswith(("bearer ", "basic ")):
        v = v.split(" ", 1)[1].strip()
    if not re.fullmatch(r"[A-Za-z0-9_\-.+/=:]{16,400}", v) or PLACEHOLDER.search(v) or "://" in v:
        return False
    if v.startswith(("/", "./", "=")):
        return False
    return bool(re.search(r"\d", v) and re.search(r"[A-Za-z]", v) and len(set(v)) >= 8)


def jwt_is_public(payload):
    """A Supabase 'anon' key is meant to be public, so it is not a leak."""
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return isinstance(data, dict) and data.get("role") == "anon"
    except (ValueError, UnicodeDecodeError):
        return False


class Checker:
    def __init__(self, root):
        self.root = root
        self.findings = {}
        self.scanned = 0
        self.skipped = []
        self.sql_created = {}   # table name -> (path, line) for public tables created
        self.sql_enabled = set()
        self.sql_disabled = {}  # table name -> (path, line)

    def add(self, rule, path, line=0, note=""):
        rel = path.relative_to(self.root).as_posix() if path != self.root else "."
        rel = "".join(c if c.isprintable() else "?" for c in rel)
        severity, title, fix = RULES[rule]
        self.findings.setdefault((rule, rel, line), {
            "rule": rule, "severity": severity, "file": rel, "line": line,
            "title": title, "note": note, "fix": fix})

    # ---------------------------------------------------------------- files
    def run(self):
        for folder, dirs, files in os.walk(self.root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(files):
                self.check_file(Path(folder) / name)
        self.finalize_sql()
        return sorted(self.findings.values(), key=lambda f: (ORDER[f["severity"]], f["file"], f["line"], f["rule"]))

    def finalize_sql(self):
        """Emit RLS findings once all SQL files are read, so an enable in another file still counts."""
        for table, (path, line) in self.sql_disabled.items():
            self.add("AGT16", path, line, "RLS is turned off for this table")
        for table, (path, line) in self.sql_created.items():
            if table not in self.sql_enabled and table not in self.sql_disabled:
                self.add("AGT16", path, line, "table created in the public schema, RLS never enabled")

    def check_file(self, path):
        name = path.name.lower()
        backup = bool(re.search(r"\.(?:bak|old|orig|backup)\b", name))
        env = name == ".env" or (name.startswith(".env.") and not re.search(r"example|sample|template", name))
        known = CODE | SHELL | TEXT | SQL | {".py", ".json"}
        if path.is_symlink() or not (backup or env or path.suffix.lower() in known):
            return
        try:
            if path.stat().st_size > MAX_BYTES:
                raise ValueError("larger than 5 MB")
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except (OSError, ValueError) as error:
            self.skip(path, "larger than 5 MB" if isinstance(error, ValueError) else "could not be read")
            return
        self.scanned += 1
        if env:
            self.check_env_file(path, text)
            return
        self.check_lines(path, text, code=path.suffix.lower() in CODE, launcher=path.suffix.lower() in SHELL | CODE)
        if backup:
            return  # old copies: look for secrets only
        if path.suffix.lower() == ".py":
            self.check_python(path, text)
        elif path.suffix.lower() == ".json":
            self.check_json(path, text)
        elif path.suffix.lower() == ".sql":
            self.check_sql(path, text)

    def check_sql(self, path, text):
        """Collect Supabase RLS facts. Findings are emitted later in finalize_sql."""
        def norm(raw):
            parts = [p.strip('"').lower() for p in raw.split(".")]
            schema = parts[0] if len(parts) > 1 else "public"
            table = parts[-1]
            return schema, table
        for m in CREATE_TABLE.finditer(text):
            schema, table = norm(m.group(1))
            if schema == "public" and table:
                line = text.count("\n", 0, m.start()) + 1
                self.sql_created.setdefault(table, (path, line))
        for m in RLS_TOGGLE.finditer(text):
            schema, table = norm(m.group(1))
            if schema in SAFE_SCHEMAS:
                continue
            if m.group(2).lower() == "enable":
                self.sql_enabled.add(table)
            else:
                line = text.count("\n", 0, m.start()) + 1
                self.sql_disabled[table] = (path, line)
        for m in BUCKET_PUBLIC.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            self.add("AGT18", path, line, "a storage bucket is set to public")

    def skip(self, path, why):
        rel = path.relative_to(self.root).as_posix()
        self.skipped.append({"file": "".join(c if c.isprintable() else "?" for c in rel), "why": why})

    def check_env_file(self, path, text):
        pairs = re.findall(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(\S+)", text, re.M)
        for name, _ in pairs:
            if BROWSER_SECRET.fullmatch(name):
                self.add("AGT05", path)
        if any(is_secret_name(name) for name, _ in pairs) and not self.git_ignored(path):
            self.add("AGT04", path)

    def git_ignored(self, path):
        """Simple match against .gitignore files up to the repository root. Not full git logic."""
        folder = path.parent
        for _ in range(12):
            ignore = folder / ".gitignore"
            if ignore.is_file():
                for raw in ignore.read_text(encoding="utf-8", errors="replace").splitlines():
                    pattern = raw.strip().removeprefix("**/").removeprefix("/")
                    if pattern and not pattern.startswith(("#", "!")) and fnmatch.fnmatch(path.name, pattern):
                        return True
            if (folder / ".git").exists() or folder.parent == folder:
                break
            folder = folder.parent
        return False

    # ---------------------------------------------------------------- lines
    def check_lines(self, path, text, code, launcher):
        for number, line in enumerate(text.splitlines(), 1):
            for start in range(0, len(line), MAX_LINE):
                self.check_line(path, number, line[start:start + MAX_LINE], code, launcher)

    def check_line(self, path, number, line, code, launcher):
        key = KEY_FORMATS.search(line)
        if (key and not key[0].endswith("EXAMPLE")) or any(not jwt_is_public(m.group(1)) for m in JWT.finditer(line)):
            self.add("AGT01", path, number, "matches a known key format")
        conn = CONN_STRING.search(line)
        if conn and not PW_PLACEHOLDER.match(conn.group(1)):
            self.add("AGT17", path, number, "the password is part of the connection string")
        if path.suffix.lower() not in TEXT:
            for name, value in ASSIGNED.findall(line):
                if is_secret_name(name) and looks_like_secret(value) and not JWT.search(value):
                    self.add("AGT01", path, number, "fixed value assigned to a secret-like name")
            if BROWSER_SECRET.search(line):
                self.add("AGT05", path, number)
        if line.lstrip().startswith(("//", "/*", "* ", "#", "rem ", "'")):
            return  # a comment: only the secret checks above apply
        if launcher and BYPASS.search(line):
            self.add("AGT06", path, number)
        if launcher and re.search(r"--allowed-?tools", line, re.I):
            names = re.split(r"[\s,\"']+", re.split(r"--allowed-?tools", line, flags=re.I)[1])
            self.check_tools(path, number, names)
        if code:
            self.check_js_line(path, number, line)

    def check_js_line(self, path, number, line):
        """JavaScript and TypeScript get simple line checks, not full parsing."""
        if re.search(r"console\.\w+\(", line):
            inside = re.sub(r"[\"'][^\"']*[\"']", "", line.split("console.", 1)[1])
            if any(is_secret_name(w) for w in re.findall(r"[A-Za-z_]\w*", inside)):
                self.add("AGT03", path, number)
        if re.search(r"\b(?:exec|execSync|eval)\(\s*(?:`[^`]*\$\{|[A-Za-z_][\w.]*\s*[+)])", line) \
                and not re.search(r"\.\s*exec\(", line):
            self.add("AGT10", path, number)
        match = re.search(r"!\s*([A-Za-z_][\w.]*)\s*\|\|\s*([^|&]{1,120})", line)
        if match and re.search(r"===?|includes\(", match[2]) and re.search(
                r"\b" + re.escape(match[1]) + r"\b", match[2]) and self.about_identity(match[1]):
            self.add("AGT11", path, number)
        match = re.search(r"allowedTools[\"']?\s*[:=]\s*\[([^\]]*)\]", line)
        if match:
            self.check_tools(path, number, re.findall(r"[\"']([^\"']+)[\"']", match[1]))

    @staticmethod
    def about_identity(name):
        return bool(re.search(r"owner|creator|admin|allow|sender|user|from|author|chat|phone|number|secret|token",
                              str(name), re.I))

    # ---------------------------------------------------------------- tools
    def check_tools(self, path, line, tools):
        open_tools = set()
        for tool in tools:
            match = re.fullmatch(r"\s*([A-Za-z_]+)\s*(?:\((.*)\))?\s*", str(tool), re.S)
            if match and (match[2] is None or match[2].strip() in {"", "*", ":*", "**"}):
                open_tools.add(match[1].lower())
        can_run = open_tools & EXEC_TOOLS
        if can_run:
            self.add("AGT07", path, line, "it can run any command")
        elif open_tools & WRITE_TOOLS:
            self.add("AGT07", path, line, "it can change any file in its folders, which may include its own code")
        if (open_tools & READ_TOOLS and open_tools & SEND_TOOLS) or can_run:
            self.add("AGT09", path, line, "one allow list holds both abilities")

    # --------------------------------------------------------------- python
    def check_python(self, path, text):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.skip(path, "Python could not be parsed, only line checks ran")
            return
        registered = self.registered_tools(tree)
        for node in ast.walk(tree):
            line = getattr(node, "lineno", 0)
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    self.check_assignment(path, line, ident(target), node.value)
            elif isinstance(node, ast.keyword) and node.arg and TOOL_LIST_NAME.match(node.arg):
                self.check_tools(path, node.value.lineno, strings(node.value))
            elif isinstance(node, (ast.List, ast.Tuple)):
                self.check_command_list(path, node)
            elif isinstance(node, ast.Call):
                self.check_call(path, line, node)
            elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
                self.check_fail_open(path, line, node)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                tool = node.name in registered or any("tool" in snake(ident(d)) for d in node.decorator_list)
                if tool and RISKY_VERB.match(snake(node.name)) and not mentions_approval(node):
                    self.add("AGT12", path, line)

    @staticmethod
    def registered_tools(tree):
        """Functions listed in something like TOOLS = {"name": function} or tools=[function]."""
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(re.search(r"tools$", ident(t), re.I) for t in node.targets):
                found |= {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            elif isinstance(node, ast.keyword) and node.arg == "tools":
                found |= {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
        return found

    def check_assignment(self, path, line, name, value):
        if TOOL_LIST_NAME.match(name):
            self.check_tools(path, line, strings(value))
        if re.search(r"prompt|instructions|system_message", name, re.I) and not isinstance(value, ast.Constant):
            if any(is_secret_name(n) for n in value_names(value)):
                self.add("AGT02", path, line)
        if re.search(r"timeout|time_limit", name, re.I):
            endless = isinstance(value, ast.Constant) and value.value is None
            endless |= isinstance(value, ast.Call) and ident(value.func) == "float" and strings(value) in (["inf"], ["infinity"])
            endless |= isinstance(value, ast.Attribute) and value.attr == "inf"
            if endless:
                self.add("AGT15", path, line)

    def check_command_list(self, path, node):
        """Looks at a command such as ["claude", "-p", "--add-dir", home, ...]."""
        items = node.elts
        for index, item in enumerate(items):
            word = item.value if isinstance(item, ast.Constant) else None
            if not isinstance(word, str):
                continue
            if BYPASS.fullmatch(word) or (word == "bypassPermissions"):
                self.add("AGT06", path, item.lineno)
            if word.lower() in {"--allowedtools", "--allowed-tools"}:
                names = []
                for later in items[index + 1:]:
                    if isinstance(later, ast.Constant) and str(later.value).startswith("--"):
                        break
                    names += strings(later)
                self.check_tools(path, item.lineno, names)
            if word == "--add-dir" and index + 1 < len(items) and is_whole_disk(items[index + 1]):
                self.add("AGT08", path, item.lineno)

    def check_call(self, path, line, node):
        name = ident(node.func)
        if isinstance(node.func, ast.Attribute):
            owner = ident(node.func.value)
        else:
            owner = ""
        args = node.args + [k.value for k in node.keywords]
        if LOG_CALL.match(name) and any(is_secret_name(n) for a in args for n in value_names(a)):
            self.add("AGT03", path, line)
        fixed = not node.args or isinstance(node.args[0], ast.Constant)
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
        if not fixed and ((name in {"eval", "exec"} and not owner) or shell or (owner == "os" and name in {"system", "popen"})):
            self.add("AGT10", path, line)
        if not fixed and name == "execute" and isinstance(node.args[0], ast.JoinedStr):
            self.add("AGT10", path, line, "SQL text is built with an f-string")
        if name == "bypassPermissions":
            self.add("AGT06", path, line)
        for keyword in node.keywords:
            if keyword.arg == "permission_mode" and strings(keyword.value) == ["bypassPermissions"]:
                self.add("AGT06", path, line)

    def check_fail_open(self, path, line, node):
        """Finds: not OWNER or sender == OWNER. With OWNER empty, everyone passes."""
        for left, right in zip(node.values, node.values[1:]):
            if isinstance(left, ast.UnaryOp) and isinstance(left.op, ast.Not) and isinstance(right, ast.Compare):
                name = ident(left.operand)
                sides = [right.left] + right.comparators
                if name and isinstance(right.ops[0], (ast.Eq, ast.In)) and self.about_identity(name) \
                        and any(ident(s) == name for s in sides):
                    self.add("AGT11", path, line)

    # ----------------------------------------------------------------- json
    def check_json(self, path, text):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            self.skip(path, "not valid JSON, only line checks ran")
            return
        if not isinstance(data, dict):
            return
        permissions = data.get("permissions")
        if isinstance(permissions, dict):
            if isinstance(permissions.get("allow"), list):
                self.check_tools(path, line_of(text, '"allow"'), permissions["allow"])
            if permissions.get("defaultMode") == "bypassPermissions":
                self.add("AGT06", path, line_of(text, "bypassPermissions"))
        for key in ("mcpServers", "servers", "context_servers"):
            if isinstance(data.get(key), dict):
                for name, server in data[key].items():
                    if isinstance(server, dict):
                        self.check_mcp(path, line_of(text, json.dumps(name)), server)
        if isinstance(data.get("nodes"), list) and isinstance(data.get("connections"), dict):
            self.check_n8n(path, text, data)

    def check_mcp(self, path, line, server):
        command = re.split(r"[\\/]", str(server.get("command", "")).lower())[-1]
        args = [str(a) for a in server.get("args", [])] if isinstance(server.get("args"), list) else []
        if re.sub(r"\.(?:exe|cmd)$", "", command) in {"npx", "bunx", "uvx", "pnpx"}:
            package = next((a for a in args if not a.startswith("-")), "")
            if not re.search(r".@v?\d|==\d", package):
                self.add("AGT14", path, line, "it downloads whatever version is newest at start")
        if any(is_whole_disk_text(a) for a in args):
            self.add("AGT08", path, line)
        url = str(server.get("url", ""))
        if re.match(r"http://(?!localhost\b|127\.|\[::1\])", url, re.I):
            self.add("AGT14", path, line, "it uses http, so traffic can be read or changed")
        for group in ("env", "headers"):
            values = server.get(group)
            for name, value in (values.items() if isinstance(values, dict) else []):
                if (is_secret_name(name) or name.lower() == "authorization") and looks_like_secret(value):
                    self.add("AGT01", path, line, "fixed key in an MCP server entry")

    def check_n8n(self, path, text, flow):
        nodes = {n["name"]: n for n in flow["nodes"]
                 if isinstance(n, dict) and isinstance(n.get("name"), str) and not n.get("disabled")}
        for name, node in nodes.items():
            kind = str(node.get("type", "")).split(".")[-1]
            params = node.get("parameters") if isinstance(node.get("parameters"), dict) else {}
            line = line_of(text, '"name": ' + json.dumps(name)) or line_of(text, json.dumps(name))
            no_auth = params.get("authentication", "none") == "none"
            if no_auth and (kind == "webhook" or (kind == "chatTrigger" and params.get("public") is True)):
                self.add("AGT13", path, line)
            if kind == "executeCommand" and "{{" in str(params.get("command", "")):
                self.add("AGT10", path, line, "workflow data is placed in a shell command")
            if kind in {"postgres", "mySql", "postgresTool", "mySqlTool"} and "{{" in str(params.get("query", "")):
                self.add("AGT10", path, line, "workflow data is placed in SQL text")
            for item in dicts(params):
                if (is_secret_name(item.get("name", "")) or str(item.get("name", "")).lower() == "authorization") \
                        and looks_like_secret(item.get("value", "")):
                    self.add("AGT01", path, line, "fixed key in an n8n node, use an n8n credential")
        self.check_n8n_agents(path, text, flow["connections"], nodes)

    def check_n8n_agents(self, path, text, connections, nodes):
        """An AI agent node whose own tools can both read private data and send it out."""
        tools = {}
        for source, outputs in connections.items():
            groups = outputs.get("ai_tool", []) if isinstance(outputs, dict) else []
            for link in [link for group in groups if isinstance(group, list) for link in group]:
                if source in nodes and isinstance(link, dict) and link.get("node") in nodes:
                    tools.setdefault(link["node"], []).append(nodes[source])
        for agent, attached in tools.items():
            reads = sends = False
            for tool in attached:
                kind = str(tool.get("type", "")).split(".")[-1].lower()
                params = tool.get("parameters") if isinstance(tool.get("parameters"), dict) else {}
                operation = str(params.get("operation", "")).lower()
                if operation == "sendandwait":
                    continue  # n8n waits for a person here
                if re.search(r"postgres|mysql|supabase|airtable|sheets|drive|notion|gmail|vectorstore|hubspot", kind):
                    reads |= operation not in {"send", "reply", "create", "append", "insert"}
                if "httprequest" in kind or (re.search(r"gmail|emailsend|slack|telegram|whatsapp|twilio", kind)
                                             and operation in {"", "send", "reply", "post", "sendmessage"}):
                    sends = True
            if reads and sends:
                self.add("AGT09", path, line_of(text, '"name": ' + json.dumps(agent)), "both tools are attached to one n8n agent")


# -------------------------------------------------------------------- helpers
def ident(node):
    """The last name in an expression: settings.OWNER gives OWNER."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return ident(node.func)
    return ""


def strings(node):
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def value_names(node):
    """Names whose value ends up in the text. len(token) or bool(token) does not reveal the token."""
    if isinstance(node, ast.Call) and ident(node.func) in {"len", "bool", "type", "isinstance", "mask", "redact"}:
        return []
    if isinstance(node, (ast.Compare, ast.UnaryOp)):
        return []
    if isinstance(node, ast.IfExp):
        return value_names(node.body) + value_names(node.orelse)
    found = []
    if isinstance(node, ast.Name):
        found = [node.id]
    elif isinstance(node, ast.Attribute):
        found = [node.attr]
    elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        found = [str(node.slice.value)]
    elif isinstance(node, ast.Call) and ident(node.func) in {"getenv", "get"}:
        found = strings(node)[:1]
    for child in ast.iter_child_nodes(node):
        found += value_names(child)
    return found


def mentions_approval(function):
    """True when the function calls or checks something named like an approval. The docstring does not count."""
    return any(APPROVAL.search(ident(n)) for n in ast.walk(function) if isinstance(n, (ast.Name, ast.Attribute)))


def is_whole_disk(node):
    if isinstance(node, ast.Call):
        name = ident(node.func)
        if name == "home" and not node.args:
            return True
        return name in {"expanduser", "expandvars"} and any(is_whole_disk_text(s) for s in strings(node))
    return isinstance(node, ast.Constant) and is_whole_disk_text(node.value)


def is_whole_disk_text(value):
    return bool(re.fullmatch(
        r"~[\\/]?|/|/\*{1,2}|[A-Za-z]:[\\/]{0,2}|\$\{?HOME\}?|%USERPROFILE%|(?:/home|/Users|[A-Za-z]:[\\/]+Users)[\\/]+[^\\/]+[\\/]?",
        str(value)))


def dicts(value, depth=0):
    if depth > 30:
        return
    if isinstance(value, dict):
        yield value
    for child in (value.values() if isinstance(value, dict) else value if isinstance(value, list) else []):
        yield from dicts(child, depth + 1)


def line_of(text, needle):
    position = text.find(needle)
    return text.count("\n", 0, position) + 1 if position >= 0 else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find common security mistakes in an AI agent's setup. Read-only.")
    parser.add_argument("path", help="folder that holds the agent")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    options = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    root = Path(options.path).resolve()
    if not root.is_dir():
        print("agent_check: that folder does not exist", file=sys.stderr)
        return 2
    checker = Checker(root)
    findings = checker.run()
    if not checker.scanned:
        print("agent_check: no files of a known type were found, so nothing was checked", file=sys.stderr)
        return 2
    if options.json:
        print(json.dumps({"files_checked": checker.scanned, "skipped": checker.skipped, "findings": findings}, indent=2))
        return 1 if findings else 0
    for f in findings:
        where = f["file"] + (f":{f['line']}" if f["line"] else "")
        print(f"[{f['severity'].upper()}] {f['rule']} {where}\n    {f['title']}" + (f" ({f['note']})" if f["note"] else ""))
        print(f"    Fix: {f['fix']}\n")
    count = {s: sum(f["severity"] == s for f in findings) for s in ORDER}
    print(f"{checker.scanned} files checked. {len(findings)} findings: "
          + ", ".join(f"{n} {s}" for s, n in count.items()) + ".")
    for s in checker.skipped:
        print(f"Not fully checked: {s['file']} ({s['why']})")
    if not findings:
        print("No findings means these checks passed. It does not mean the agent is secure.")
    score, grade = compute_score(count)
    print()
    print(f"Setup safety score: {score}/100  ({grade})")
    print("  This scores the setup checks only, not the whole agent. A high score is not proof of safety.")
    return 1 if findings else 0


def compute_score(count):
    """A rough score out of 100 for the agent's setup. Each finding lowers it.
    High findings weigh most because they are the ones that can leak data or let a stranger take over."""
    penalty = count.get("high", 0) * 20 + count.get("medium", 0) * 8 + count.get("low", 0) * 3
    score = max(0, 100 - penalty)
    if count.get("high", 0) == 0 and count.get("medium", 0) == 0:
        grade = "good" if score == 100 else "mostly fine, small things to tidy"
    elif count.get("high", 0) == 0:
        grade = "needs work, but nothing critical"
    elif count.get("high", 0) <= 2:
        grade = "fix the high findings before trusting this agent"
    else:
        grade = "not safe to run on real data yet"
    return score, grade


if __name__ == "__main__":
    sys.exit(main())
