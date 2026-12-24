"""Pair definitions: one file per pair, everything else is config."""
import os
from . import tomlmini

REQUIRED = ("id", "family", "in_scope", "oracle", "mutation")
FAMILIES = ("zip", "tiff", "elf", "png")


class PairError(ValueError):
    pass


class Pair:
    def __init__(self, data, path):
        self.data = data
        self.path = os.path.abspath(path)
        self.id = data["id"]
        self.family = data["family"]
        self.scope = data["in_scope"]
        self.oracle = data["oracle"]
        self.mutation = data["mutation"]
        self.run_cfg = data.get("run", {})
        self.root = data.get("root", os.path.dirname(os.path.dirname(self.path)))
        # Work directory for downloads, builds and results. Relative to the
        # repository by default so a clean checkout works anywhere; override
        # with DIFFPARSE_WORK or a workdir key in the pair file.
        self.workdir = os.environ.get("DIFFPARSE_WORK") or data.get(
            "workdir") or os.path.join(self.root, "work")
        self.workdir = os.path.abspath(self.sub(self.workdir))
        self.validate()

    def validate(self):
        d = self.data
        for k in REQUIRED:
            if k not in d:
                raise PairError("%s: missing %s" % (self.path, k))
        if self.family not in FAMILIES:
            raise PairError("%s: family must be one of %s" % (self.path, FAMILIES))
        for k in ("name", "version", "url", "sha256", "source_dir", "harness"):
            if k not in self.scope:
                raise PairError("%s: in_scope missing %s" % (self.path, k))
        if len(self.scope["sha256"]) != 64:
            raise PairError("%s: in_scope.sha256 must be 64 hex chars" % self.path)
        if "cmd" not in self.oracle:
            raise PairError("%s: oracle missing cmd" % self.path)
        if not self.mutation.get("rules"):
            raise PairError("%s: mutation.rules is empty" % self.path)

    # --- path helpers -----------------------------------------------------
    def sub(self, s):
        return (s.replace("{workdir}", self.workdir)
                 .replace("{root}", self.root)
                 .replace("{src}", os.path.join(self.workdir, "src"))
                 .replace("{id}", self.id))

    def build_dir(self, variant):
        return os.path.join(self.workdir, "build", "%s-%s" % (self.id, variant))

    def prefix(self, variant):
        return os.path.join(self.workdir, "prefix", self.id, variant)

    def probe(self, variant):
        return os.path.join(self.workdir, "bin", "%s-%s" % (self.id, variant))

    def oracle_cmd(self):
        return [self.sub(c) for c in self.oracle["cmd"]]

    def get(self, key, default=None):
        return self.run_cfg.get(key, default)


def load(path):
    with open(path, "r", encoding="utf-8") as f:
        return Pair(tomlmini.loads(f.read()), path)


def load_all(dirpath):
    out = []
    for name in sorted(os.listdir(dirpath)):
        if name.endswith(".toml"):
            out.append(load(os.path.join(dirpath, name)))
    return out
