"""Native Git tree and deterministic binary shards for the lazy-mount benchmark."""
import hashlib
import os
import subprocess

SHARD = 128
FULL_FILES = 2_000_000
FULL_BYTES = 10_000_000_000
MANIFEST_LIMIT = 131_072
MANIFEST_BYTES = 64 * 1024 * 1024
SOURCE = {
    "Cargo.toml": b'[package]\nname = "shard-reader"\nversion = "0.1.0"\nedition = "2021"\n',
    "src/lib.rs": b'/// Interpret a little-endian eight-byte record.\npub fn record(raw: [u8; 8]) -> u64 { u64::from_le_bytes(raw) }\n',
    "README.md": b"# Shard reader\nPackages own deterministic binary test records.\n",
}


def relative(index):
    return f"packages/p{index // SHARD:05d}/fixtures/part-{index:08d}.bin"


def plan(files, payload_bytes, seed):
    if not 1 <= files <= 10_000_000 or not files <= payload_bytes <= 100_000_000_000:
        raise ValueError("require at least one byte per file and bounded positive file count")
    if not 0 < len(seed.encode()) <= 128:
        raise ValueError("seed must contain 1 through 128 UTF-8 bytes")
    groups = (files + SHARD - 1) // SHARD
    dirs = ["src", "packages"] + [name for n in range(groups)
           for name in (f"packages/p{n:05d}", f"packages/p{n:05d}/fixtures")]
    encoded = 18 + sum(7+len(p.encode()) for p in dirs) + sum(39+len(p.encode()) for p in SOURCE)
    encoded += files * (39 + len(relative(0)))
    entries = len(dirs) + len(SOURCE) + files
    total = payload_bytes + sum(map(len,SOURCE.values()))
    return {"schema":"casfs.monorepo-plan.v1","seed":seed,"payload_files":files,"payload_bytes":payload_bytes,
            "tracked_files":files+len(SOURCE),"tracked_bytes":total,"directories":len(dirs),
            "manifest_entries":entries,"manifest_v1_encoded_bytes":encoded,
            "manifest_v1_entry_limit":MANIFEST_LIMIT,"manifest_v1_byte_limit":MANIFEST_BYTES,
            "manifest_v1_supported":entries <= MANIFEST_LIMIT and encoded <= MANIFEST_BYTES,
            "matches_requested_scale":files >= FULL_FILES and payload_bytes >= FULL_BYTES,
            "dataset":"deterministic SHAKE-256 record shards and Rust reader sources, committed by native Git"}


def git(source, metadata, *args, data=None):
    # The fixture owns its index, refs and object database, including when the
    # benchmark is invoked inside another checkout or a Git hook.
    env={key:value for key,value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL="/dev/null",GIT_ATTR_NOSYSTEM="1",
             GIT_AUTHOR_NAME="CASFS Fixture",GIT_AUTHOR_EMAIL="fixture@invalid",
             GIT_COMMITTER_NAME="CASFS Fixture",GIT_COMMITTER_EMAIL="fixture@invalid",
             GIT_AUTHOR_DATE="1700000000 +0000",GIT_COMMITTER_DATE="1700000000 +0000")
    cmd=["git"]
    if metadata is not None:
        cmd.extend(["--git-dir",str(metadata),"--work-tree",str(source)])
    cmd.extend(args)
    p=subprocess.run(cmd,cwd=source,env=env,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
    if p.returncode:
        raise OSError(f"git {args[0]} exited {p.returncode}: {p.stderr[-512:]!r}")
    return p.stdout


def prepare(source, metadata, recipe):
    source.mkdir()
    for name, content in SOURCE.items():
        target=source/name
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(content)
    n, size = recipe["payload_files"], recipe["payload_bytes"]
    quotient, remainder = divmod(size,n)
    for i in range(n):
        path=source/relative(i)
        if i % SHARD == 0:
            path.parent.mkdir(parents=True)
        length=quotient+int(i<remainder)
        with path.open("xb") as out:
            for offset in range(0,length,65536):
                key=(b"casfs.monorepo.v1\0"+recipe["seed"].encode()+b"\0"+
                     i.to_bytes(8,"big")+offset.to_bytes(8,"big"))
                out.write(hashlib.shake_256(key).digest(min(65536,length-offset)))
    git(source,None,"init","--bare","--template=","--object-format=sha1",str(metadata))
    git(source,metadata,"-c","core.autocrlf=false","-c","core.excludesFile=/dev/null",
        "-c","core.attributesFile=/dev/null","add","--all","--",".")
    tree=git(source,metadata,"write-tree").strip().decode()
    commit=git(source,metadata,"commit-tree",tree,data=b"Deterministic monorepo benchmark\n").strip().decode()
    git(source,metadata,"update-ref","refs/heads/main",commit)
    records=git(source,metadata,"ls-tree","-r","-l","-z",commit)
    expected={}
    for row in records.rstrip(b"\0").split(b"\0"):
        header,path=row.split(b"\t",1)
        mode,kind,digest,length=header.split()
        if kind!=b"blob" or mode not in (b"100644",b"100755"):
            raise ValueError("unexpected native Git entry")
        expected[os.fsdecode(path)]=(digest.decode(),int(length),int(mode,8)&0o777)
    if len(expected)!=recipe["tracked_files"] or sum(v[1] for v in expected.values())!=recipe["tracked_bytes"]:
        raise ValueError("native Git inventory differs from plan")
    return expected, {"commit":commit,"tree":tree,"ls_tree_sha256":hashlib.sha256(records).hexdigest(),
                      "unique_git_blobs":len({v[0] for v in expected.values()})}
