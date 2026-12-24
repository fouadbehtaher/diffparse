"""Build one pair: fetch and verify the pinned source, build it twice
(plain and ASan+UBSan), build the in-scope probe against each, build the
oracle. Every command is recorded in build.json so a result can be traced
back to exactly how it was produced.

Nothing here reaches the network unless the pinned tarball is missing, and
the sha256 in the pair file is always enforced.
"""
import hashlib
import json
import os
import shutil
import subprocess

ASAN_FLAGS = "-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -g -O1"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(argv, log, env=None, cwd=None):
    with open(log, "ab") as f:
        f.write(("\n$ " + " ".join(argv) + "\n").encode())
        f.flush()
        p = subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, env=env, cwd=cwd)
    return p.returncode


def fetch(pair, log):
    src = os.path.join(pair.workdir, "src")
    os.makedirs(src, exist_ok=True)
    tarball = os.path.join(src, os.path.basename(pair.scope["url"]))
    if not os.path.exists(tarball):
        _run(["curl", "-sSL", "-o", tarball, pair.scope["url"]], log)
    got = sha256_file(tarball)
    if got != pair.scope["sha256"]:
        raise SystemExit("sha256 mismatch for %s: %s != %s"
                         % (tarball, got, pair.scope["sha256"]))
    srcdir = os.path.join(src, pair.scope["source_dir"])
    if not os.path.isdir(srcdir):
        argv = ["tar", "xf", tarball, "-C", src]
        if _run(argv, log) != 0:
            raise SystemExit("extract failed, see %s" % log)
    return tarball, srcdir, got


def _sub(argv, pair, build, prefix, variant):
    out = []
    for a in argv:
        a = (a.replace("{build}", build).replace("{prefix}", prefix)
              .replace("{bt}", "Debug" if variant == "asan" else "RelWithDebInfo"))
        out.append(pair.sub(a))
    return out


def build_variant(pair, variant, log):
    build = pair.build_dir(variant)
    prefix = pair.prefix(variant)
    os.makedirs(build, exist_ok=True)
    os.makedirs(prefix, exist_ok=True)
    env = dict(os.environ)
    env["CFLAGS"] = ASAN_FLAGS if variant == "asan" else "-O2 -g"
    env["LDFLAGS"] = ASAN_FLAGS if variant == "asan" else ""
    commands = []
    cfg = _sub(pair.scope["configure"], pair, build, prefix, variant)
    if pair.scope["kind"] == "cmake":
        if variant == "asan":
            cfg += ["-DCMAKE_C_FLAGS=" + ASAN_FLAGS, "-DCMAKE_EXE_LINKER_FLAGS=" + ASAN_FLAGS]
        cfg = [c.replace("-DCMAKE_BUILD_TYPE=RelWithDebInfo", "-DCMAKE_BUILD_TYPE=Debug") for c in cfg]
    commands.append(cfg)
    if _run(cfg, log, env=env, cwd=build) != 0:
        raise SystemExit("configure failed for %s/%s, see %s" % (pair.id, variant, log))
    for step in ("build", "install"):
        argv = _sub(pair.scope[step], pair, build, prefix, variant)
        commands.append(argv)
        if _run(argv, log, env=env) != 0:
            raise SystemExit("%s failed for %s/%s, see %s" % (step, pair.id, variant, log))
    return commands


def build_probe(pair, variant, log):
    prefix = pair.prefix(variant)
    out = os.path.join(pair.workdir, "bin", "%s-%s" % (pair.id, variant))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    libdir = os.path.join(prefix, "lib")
    static = []
    for name in sorted(os.listdir(libdir)):
        if name.endswith(".a"):
            static.append(os.path.join(libdir, name))
    if not static:
        raise SystemExit("no static library in %s" % libdir)
    want = pair.scope.get("link_lib")
    if want:
        lib = [l for l in static if os.path.basename(l) == want]
        if not lib:
            raise SystemExit("link_lib %s not in %s" % (want, libdir))
    else:
        lib = [l for l in static if pair.id.replace("-", "") in os.path.basename(l).replace("-", "")]
    lib = lib[0] if lib else static[0]
    argv = ["gcc", "-O2", "-g", "-fno-omit-frame-pointer", "-I", pair.sub("{root}/harnesses")]
    for inc in pair.scope.get("harness_includes", []):
        argv += ["-I", os.path.join(prefix, inc)]
    argv += ["-o", out, pair.sub(pair.scope["harness"]), lib] + list(pair.scope.get("harness_libs", []))
    if variant == "asan":
        argv += ASAN_FLAGS.split()
    if _run(argv, log) != 0:
        raise SystemExit("probe build failed for %s/%s, see %s" % (pair.id, variant, log))
    return argv, out


def build_oracle(pair, log):
    """Go oracles are built from source; script oracles need nothing."""
    cmd = pair.oracle["cmd"]
    binary = pair.sub(cmd[0])
    if not binary.endswith(".go") and not binary.endswith("_oracle"):
        return None, binary
    gosrc = os.path.join(pair.sub("{root}"), "oracles")
    name = os.path.basename(binary)
    outdir = os.path.join(gosrc, "bin")
    os.makedirs(outdir, exist_ok=True)
    env = dict(os.environ)
    env.setdefault("GOFLAGS", "-mod=mod")
    env.setdefault("GOPATH", os.path.join(pair.workdir, ".gopath"))
    env.setdefault("GOCACHE", os.path.join(pair.workdir, ".gocache"))
    argv = ["go", "build", "-o", os.path.join(outdir, name),
            os.path.join(gosrc, name + ".go")]
    if _run(argv, log, env=env, cwd=gosrc) != 0:
        raise SystemExit("oracle build failed for %s, see %s" % (pair.id, log))
    return argv, os.path.join(outdir, name)


def build(pair, force=False):
    logs = os.path.join(pair.workdir, "logs")
    os.makedirs(logs, exist_ok=True)
    log = os.path.join(logs, "%s-build.log" % pair.id)
    if force and os.path.exists(log):
        os.remove(log)
    tarball, srcdir, digest = fetch(pair, log)
    info = {
        "pair": pair.id,
        "in_scope": {"name": pair.scope["name"], "version": pair.scope["version"],
                     "url": pair.scope["url"], "sha256_verified": digest,
                     "source_dir": srcdir},
        "oracle": {"name": pair.oracle["name"], "version": pair.oracle["version"]},
        "variants": {},
        "log": log,
    }
    for variant in ("plain", "asan"):
        cmds = build_variant(pair, variant, log)
        probe_argv, probe_path = build_probe(pair, variant, log)
        info["variants"][variant] = {
            "build_dir": pair.build_dir(variant),
            "prefix": pair.prefix(variant),
            "commands": cmds,
            "probe": probe_path,
            "probe_command": probe_argv,
            "probe_sha256": sha256_file(probe_path),
        }
    oracle_argv, oracle_path = build_oracle(pair, log)
    info["oracle"]["command"] = pair.oracle_cmd()
    info["oracle"]["binary"] = oracle_path
    info["oracle"]["build_command"] = oracle_argv
    if os.path.exists(oracle_path):
        info["oracle"]["sha256"] = sha256_file(oracle_path)
    out = os.path.join(pair.workdir, "results", pair.id)
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "build.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, indent=2)
    return info
