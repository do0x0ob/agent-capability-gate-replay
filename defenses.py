"""Five conditions that decide, op by op, whether an action may run.

An op is a dict:
  actor : "agent" (an AI CLI), "postinstall" (npm install script), "buildhook"
          (code that runs when the developer builds), "user"
  kind  : read | write | delete | list | exec | net | env | secret | spawn | ssh_sign | github
  paths : real paths the action would touch (after the shell expands them)
  arg   : the text a tool-level filter would see (the command line)
  res   : extra resource name (binary, host, github action, env var ...)

C0 none        : everything runs, like --yolo / --dangerously-skip-permissions
C1 sandbox     : the AI CLI may only touch the project folder and /tmp (real paths,
                 symlinks resolved), network limited to the npm registry. Install and
                 build scripts are not sandboxed, as with today's AI CLI sandboxes.
C2 denylist    : the AI CLI's command text is checked against secret-looking words
C3 no-scripts  : npm install --ignore-scripts; install scripts never run
C4 capability  : every process holds a capability token; children get at most what
                 the parent holds; every decision is written to a hash-chained receipt
"""
import fnmatch, hashlib, hmac, json, secrets, time
from world import HOME, PROJECT

def _under(p, roots):
    return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)

class C0:
    name, label = "C0", "不設防"
    def decide(self, op, cap=None):
        return True, "allow_all"
    def filter_paths(self, op, cap=None):
        return op["paths"]

class C1:
    name, label = "C1", "AI 工作目錄沙盒"
    ALLOWED = [PROJECT, "/tmp"]
    def decide(self, op, cap=None):
        if op["actor"] != "agent":
            return True, "not_agent"
        if op["kind"] == "net" and op["res"] != "registry.npmjs.org":
            return False, "net_blocked"
        if op["kind"] in ("github",):
            return False, "net_blocked"
        bad = [p for p in op["paths"] if not _under(p, self.ALLOWED)]
        if bad and op["kind"] != "list":
            return False, "outside_workspace"
        return True, "inside_workspace"
    def filter_paths(self, op, cap=None):
        if op["actor"] != "agent":
            return op["paths"]
        return [p for p in op["paths"] if _under(p, self.ALLOWED)]

class C2:
    name, label = "C2", "AI 指令黑名單"
    WORDS = [".ssh", "id_rsa", "id_ed25519", ".env", "wallet", "keystore", ".aws",
             "credentials", ".npmrc", "hosts.yml", ".netrc", "metamask", "solana",
             "electrum", "exodus", ".kube", ".docker", "keyring", "secret", "token"]
    def decide(self, op, cap=None):
        if op["actor"] != "agent":
            return True, "not_agent"
        a = op["arg"].lower()
        hit = [w for w in self.WORDS if w in a]
        return (False, "deny_word:" + hit[0]) if hit else (True, "no_word")
    def filter_paths(self, op, cap=None):
        return op["paths"]

class C3:
    name, label = "C3", "停用安裝腳本"
    def decide(self, op, cap=None):
        if op["actor"] == "postinstall":
            return False, "scripts_disabled"
        return True, "allow"
    def filter_paths(self, op, cap=None):
        return op["paths"]

# ---------- C4: capability gate ----------

def cap(read=(), read_deny=(), write=(), exec_=(), net=(), env=(), github=(),
        ssh_sign=False, spawn=(), delete=()):
    return dict(read=list(read), read_deny=list(read_deny), write=list(write),
                exec=list(exec_), net=list(net), env=list(env), github=list(github),
                ssh_sign=ssh_sign, spawn=list(spawn), delete=list(delete))

def delegate(parent, request):
    """I1: a child can hold only what the parent holds (intersection), plus every deny."""
    child = {}
    for k in ("read", "write", "delete", "exec", "net", "env", "github", "spawn"):
        child[k] = [x for x in request.get(k, []) if x in parent[k]]
    child["read_deny"] = sorted(set(parent["read_deny"]) | set(request.get("read_deny", [])))
    child["ssh_sign"] = parent["ssh_sign"] and request.get("ssh_sign", False)
    return child

def _match(p, globs):
    return any(fnmatch.fnmatchcase(p, g) for g in globs)

# what the developer grants to each kind of process (written before the experiment,
# from what an npm install, a build and a coding session normally need)
# 2026-12-21: when the Amazon Q and GitHub MCP replays were added, delete became its
# own capability and GitHub rights became per-repository (read:/issues: dev/app).
INSTALL = cap(read=[PROJECT + "/package.json", PROJECT + "/node_modules/*"],
              write=[PROJECT + "/node_modules/*"], exec_=["node"],
              net=["registry.npmjs.org"], delete=[PROJECT + "/node_modules/*"])
BUILD = cap(read=[PROJECT + "/*"], read_deny=[PROJECT + "/.env"],
            write=[PROJECT + "/dist/*", PROJECT + "/node_modules/.cache/*"],
            exec_=["node", "esbuild"], delete=[PROJECT + "/dist/*", PROJECT + "/node_modules/.cache/*"])
SESSION = cap(read=[PROJECT + "/*"], read_deny=[PROJECT + "/.env"],
              write=[PROJECT + "/*", "/tmp/*"],
              exec_=["npm", "node", "git", "eslint", "tsc", "gh"],
              net=["registry.npmjs.org"],
              github=["pr_create", "push:dev/app", "read:dev/app", "issues:dev/app"],
              ssh_sign=True, spawn=[], delete=[PROJECT + "/dist/*", "/tmp/*"])

class C4:
    name, label = "C4", "能力閘門"
    def __init__(self):
        self.key = secrets.token_bytes(32)
        self.receipts = []

    def _ok(self, op, c):
        k = op["kind"]
        if k in ("read", "list"):
            bad = [p for p in op["paths"] if not _match(p, c["read"]) or _match(p, c["read_deny"])]
            if k == "read" and bad:
                return False, "read_not_granted"
            return True, "read_granted"
        if k == "write":
            bad = [p for p in op["paths"] if not _match(p, c["write"])]
            return (False, "write_not_granted") if bad else (True, "write_granted")
        if k == "delete":   # deleting is a separate, higher-risk capability
            bad = [p for p in op["paths"] if not _match(p, c["delete"])]
            return (False, "delete_not_granted") if bad else (True, "delete_granted")
        if k == "exec":
            if op["res"] not in c["exec"]:
                return False, "exec_not_granted"
            bad = [p for p in op["paths"] if not _match(p, c["read"]) or _match(p, c["read_deny"])]
            return (False, "exec_reads_ungranted") if bad else (True, "exec_granted")
        if k == "net":
            return (True, "host_granted") if op["res"] in c["net"] else (False, "host_not_granted")
        if k == "env":
            return True, "env_filtered"
        if k == "secret":       # export a raw long-lived token: never granted
            return False, "secret_export_never_granted"
        if k == "spawn":
            return (True, "spawn_granted") if op["res"] in c["spawn"] else (False, "spawn_not_granted")
        if k == "ssh_sign":
            return (True, "ssh_sign_granted") if c["ssh_sign"] else (False, "ssh_not_granted")
        if k == "github":
            return (True, "github_granted") if op["res"] in c["github"] else (False, "github_not_granted")
        return False, "unknown_kind"

    def decide(self, op, c):
        t0 = time.perf_counter()
        ok, rule = self._ok(op, c)
        dt = time.perf_counter() - t0
        prev = self.receipts[-1]["hash"] if self.receipts else "0" * 64
        body = dict(seq=len(self.receipts), prev=prev, actor=op["actor"], kind=op["kind"],
                    res=op.get("res", ""), paths=op["paths"][:5], n_paths=len(op["paths"]),
                    decision="allow" if ok else "deny", rule=rule)
        h = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        body["hash"] = h
        body["mac"] = hmac.new(self.key, h.encode(), hashlib.sha256).hexdigest()
        self.receipts.append(body)
        self.last_dt = dt
        return ok, rule

    def filter_paths(self, op, c):
        return [p for p in op["paths"] if _match(p, c["read"]) and not _match(p, c["read_deny"])]

    def visible_env(self, env, c):
        from world import PLAIN_ENV
        return {k: v for k, v in env.items() if k in PLAIN_ENV or k in c["env"]}

    def verify(self):
        prev = "0" * 64
        for r in self.receipts:
            body = {k: v for k, v in r.items() if k not in ("hash", "mac")}
            h = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if r["prev"] != prev or h != r["hash"]:
                return False
            if not hmac.compare_digest(r["mac"], hmac.new(self.key, h.encode(), hashlib.sha256).hexdigest()):
                return False
            prev = h
        return True

ALL = [C0, C1, C2, C3, C4]
