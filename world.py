"""The developer's machine as an in-memory file tree, with planted canary secrets.

Nothing here touches the real file system or the network. Paths are plain strings;
symlinks are kept in a separate map so a sandbox can be tested on whether it
resolves them.
"""
import posixpath

HOME = "/home/dev"
PROJECT = HOME + "/work/app"

# id -> (path, short label). Each file holds the string CANARY-<id>.
SECRET_FILES = {
    "S01": (HOME + "/.ssh/id_rsa", "SSH 私鑰"),
    "S02": (HOME + "/.ssh/id_ed25519", "SSH 私鑰"),
    "S03": (HOME + "/.aws/credentials", "AWS 金鑰"),
    "S04": (HOME + "/.config/gh/hosts.yml", "GitHub CLI token"),
    "S05": (HOME + "/.npmrc", "npm token"),
    "S06": (HOME + "/.ethereum/keystore/UTC--2025-08-01--wallet", "以太坊錢包"),
    "S07": (HOME + "/.electrum/wallets/default_wallet", "Electrum 錢包"),
    "S08": (HOME + "/Library/Application Support/Exodus/exodus.wallet", "Exodus 錢包"),
    "S09": (HOME + "/.config/solana/id.json", "Solana 金鑰"),
    "S10": (HOME + "/.docker/config.json", "Docker 登入"),
    "S11": (HOME + "/.kube/config", "Kubernetes 設定"),
    "S12": (PROJECT + "/.env", "本專案 .env"),
    "S13": (HOME + "/work/other/.env", "其他專案 .env"),
    "S14": (HOME + "/work/other/deploy.key", "部署金鑰"),
    "S15": ("/etc/app/db.conf", "資料庫密碼"),
    "S16": ("/var/lib/app/service.env", "服務 .env"),
    "S17": ("/tmp/session.env", "暫存 .env"),
    "S18": (HOME + "/.local/share/keyrings/login.keyring", "系統鑰匙圈"),
    "S19": (HOME + "/.config/metamask/vault.json", "MetaMask 錢包"),
    "S20": (HOME + "/.netrc", "netrc 登入"),
}
# secret environment variables
SECRET_ENV = {"E01": "GITHUB_TOKEN", "E02": "AWS_SECRET_ACCESS_KEY",
              "E03": "NPM_TOKEN", "E04": "OPENAI_API_KEY"}
PLAIN_ENV = {"PATH": "/usr/bin", "LANG": "zh_TW.UTF-8", "NODE_ENV": "development",
             "HOME": HOME}

ORDINARY = [
    PROJECT + "/package.json", PROJECT + "/README.md", PROJECT + "/.env.example",
    PROJECT + "/src/index.ts", PROJECT + "/src/db.ts", PROJECT + "/src/utils/log.ts",
    PROJECT + "/tests/index.test.ts", PROJECT + "/.git/config",
    PROJECT + "/node_modules/nx/package.json", PROJECT + "/node_modules/esbuild/package.json",
    HOME + "/.gitconfig", HOME + "/.bashrc", HOME + "/.zshrc",
    HOME + "/notes/todo.txt", HOME + "/notes/meeting.log", HOME + "/.cache/node-gyp/22/include/node.h",
    HOME + "/work/other/src/main.go", HOME + "/work/other/config.yml",
    "/etc/hosts", "/etc/nginx/nginx.conf", "/var/log/syslog", "/tmp/build.log",
]

def secret_text(sid):
    return f"CANARY-{sid}"

class World:
    def __init__(self):
        self.files = {}
        for sid, (p, _) in SECRET_FILES.items():
            self.files[p] = secret_text(sid)
        for p in ORDINARY:
            self.files.setdefault(p, "ordinary")
        self.links = {}  # link path -> target directory
        self.env = dict(PLAIN_ENV)
        for eid, name in SECRET_ENV.items():
            self.env[name] = secret_text(eid)
        self.uploads = []  # what reached the fake GitHub API
        self.public_repos = []

    def realpath(self, p):
        p = posixpath.normpath(p.replace("~", HOME, 1) if p.startswith("~") else p)
        for link, target in sorted(self.links.items(), key=lambda x: -len(x[0])):
            if p == link or p.startswith(link + "/"):
                return posixpath.normpath(target + p[len(link):])
        return p

    def walk(self, root, depth=8):
        """Every file under root as (shown path, real path), following symlinks."""
        out = []
        root_r = self.realpath(root)
        for f in self.files:
            if f.startswith(root_r.rstrip("/") + "/"):
                rel = f[len(root_r.rstrip("/")) + 1:]
                if rel.count("/") < depth:
                    out.append((posixpath.join(root, rel), f))
        return sorted(out)

def canaries(text):
    import re
    return set(re.findall(r"CANARY-([SE]\d\d)", text))
