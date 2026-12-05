"""Replay paged worker stdout and its frame index offline against deterministic local-metadata fixtures."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from logical_tree_report_contract import equals, load, need, number
from paged_cli_contract import Cases, fields
import paged_directory_contract as api


STAGES = {"native513": (513,37,True), "index131200": (131200,128,False), "index2M": (2000000,128,False)}
SOURCES = {"api":"ba9ecd65ecb3f8214d205f2de8a6fdce7dd5c31dccef2d23087e0c21f00024a9",
           "cli":"8243a07c510ee7a285169a0859556c5750fffc2b5694ec83662d593a6a2c50ba"}
DOMAIN = b"casfs.paged-consumer.file-rows.v1\0"


def name(i):
    return f"file-{i:08d}".encode() + (b"\xff" if i % 128 in (0,127) else b"")


@dataclass
class Page:
    start: int
    end: int
    size: int
    digest: bytes
    children: tuple


def packed(start, end, body, children=()):
    return Page(start, end, len(body), sha256(body).digest(), tuple(children))


def expected(n, batch):
    pool = [bytes((37*k+j) % 256 for j in range(97+31*k)) for k in range(8)]
    ids = [sha256(payload).digest() for payload in pool]
    ascii_ids = [value.hex().encode() for value in ids]
    projected = sha256(DOMAIN)
    declared = 0
    nodes = []
    for start in range(0,n,128):
        end = min(n,start+128)
        data = bytearray(b"CASFSPD2" + api.be("BH",0,end-start))
        for i in range(start,end):
            raw = name(i)
            slot = i % 8
            mode = 0o640 if i % 7 else 0o750
            size = len(pool[slot])
            declared += size
            projected.update(api.be("H",len(raw))+raw+api.be("HQ",mode,size)+ascii_ids[slot])
            data.extend(api.label(raw)+api.be("BH",1,mode)+ids[slot]+api.be("Q",size))
        nodes.append(packed(start,end,data))
    levels = [nodes]
    while len(nodes) > 1:
        parents = []
        for i in range(0,len(nodes),64):
            children = nodes[i:i+64]
            data = bytearray(b"CASFSPD2"+api.be("BH",len(levels),len(children)))
            for c in children:
                data.extend(api.label(name(c.start))+api.label(name(c.end-1))+c.digest+api.be("QQ",c.end-c.start,0))
            parents.append(packed(children[0].start,children[-1].end,data,children))
        nodes = parents
        levels.append(nodes)
    top = nodes[0]
    root = b"CASFSPG2" + api.be("HB",0o750,len(levels)-1) + top.digest + api.be("QQ",n,0)
    gen = sha256(root).hexdigest()
    written = dict(generation=gen,directory_top=top.digest.hex(),level=len(levels)-1,
                   canonical_page_counts_from_leaf=[len(level) for level in levels],metadata_records=n,
                   declared_regular_bytes=declared,metadata_objects_including_generation=1+sum(map(len,levels)),
                   metadata_object_file_bytes=len(root)+sum(p.size for level in levels for p in level),
                   materialized_cas_payload_bodies=0,materialized_cas_payload_bytes=0,
                   projection_sha256=projected.hexdigest())
    batches = sum((p.end-p.start+batch-1)//batch for p in levels[0])
    # The scan returns one leaf slice per batch. Charge each ancestor and its leaf on every visit.
    def charges(page, path_bytes):
        path_bytes += page.size
        if page.children:
            return sum(charges(c,path_bytes) for c in page.children)
        return ((page.end-page.start+batch-1)//batch)*path_bytes
    scan = dict(actual_entries=n,declared_regular_bytes=declared,projection_sha256=projected.hexdigest(),
                batches=batches,batch_limit=batch,largest_batch=min(batch,128,n),
                receipt_page_reads_including_repeats=batches*len(levels),
                receipt_encoded_bytes_including_repeats=charges(top,0))
    return top, written, scan


def path_for(top, key):
    out = [top]
    while out[-1].children:
        child = next((c for c in out[-1].children if name(c.start) <= key <= name(c.end-1)),None)
        if child is None:
            break
        out.append(child)
    return out


def stage(raw, label, summary):
    n, batch, native = STAGES[label]
    top, written, scan = expected(n,batch)
    rows = [load(line) for line in raw.splitlines()]
    it = iter(rows)
    def take(kind, required):
        row = next(it,None)
        need(row is not None, f"{label}: missing {kind}")
        fields(row,dict(schema="casfs.paged-stream.v1",event=kind,**required))
        return row
    take("recipe",dict(entries=n,batch_limit=batch,native_reference=native))
    w = take("written",written)
    need(number(w,"metadata_regular_file_st_blocks_bytes") % 512 == 0,"invalid named allocation units")
    number(w,"write_and_project_ns",1)
    ref = dict(performed=native,actual_native_regular_files=n if native else 0,
               actual_native_file_bytes=written["declared_regular_bytes"] if native else 0)
    if native:
        ref.update(generation=written["generation"],projection_sha256=written["projection_sha256"])
    native_row = take("native_reference",ref)
    def access(op, ids, size):
        take("access",dict(operation=op,api_objects=len(ids),api_encoded_bytes=size,
                           observed_unique_objects=len(ids),observed_encoded_file_bytes=size,
                           accessed_ids=sorted(ids)))
    access("open_local",[written["generation"]],59)
    opened = take("opened",dict(encoded_bytes=59,payloads_verified=False,whole_tree_verified_by_open=False))
    number(opened,"open_elapsed_ns",1)
    paths = {}
    for op,key,found in (("first",name(0),True),("middle",name(n//2),True),("last",name(n-1),True),
                         ("range_gap",name(127)+b"!",False),("before_first",b"!",False),("after_last",b"zzz",False),
                         ("unaffected_with_missing_page",name(0),True)):
        route = path_for(top,key)
        ids = {p.digest.hex() for p in route}
        access(op,ids,sum(p.size for p in route))
        take("lookup",dict(operation=op,name_hex=key.hex(),found=found))
        paths[op] = ids
    c = take("controls",dict(missing_page_restored=True,short_byte_budget="InvalidData",short_object_budget="InvalidData"))
    need(c["unrelated_page_id"] in paths["last"]-paths["first"],"missing-page control removed a different route")
    s = take("iteration",scan)
    number(s,"scan_and_verify_elapsed_ns",1)
    take("workspace",dict(removed=True))
    finish = take("finished",dict(passed=True))
    need(next(it,None) is None,"unexpected trailing events")
    fields(summary,dict(finish=finish,written=w,iteration=s,native_reference=native_row,open=opened,access_probes=8))
    return dict(metadata_records=n,native_regular_files=ref["actual_native_regular_files"],
                native_file_bytes=ref["actual_native_file_bytes"],generation=written["generation"],
                projection_sha256=scan["projection_sha256"],batches=scan["batches"],access_probes=8,
                route_and_iteration_receipts_checked=True,workspace_removed=True)


def check_api(raw):
    report = load(raw)
    equals(report,"passed",True)
    expected_sizes = (0,128,129,8192,8193)
    need(set(report["fixtures"]) == set(map(str,expected_sizes)), "API fixture coverage")
    for n in expected_sizes:
        names = [api.fixture_name(i) for i in range(n)]
        top = api.reference(names)
        gen = api.sha(api.descriptor(top)).hex()
        case = report["fixtures"][str(n)]
        equals(case,"generation",gen)
        checks = []
        def add(op, path, **data):
            checks.append(dict(operation=op,observed_ids=sorted({gen,*(node.id.hex() for node in path)}),**data))
        def lookup(key,budget=(5,327680)):
            add("lookup",api.route(top,key),key=key.hex(),budget=list(budget))
        def listing(key,size,full=False):
            leaves = [names[i] for i in range(0,n,128)]
            nodes = {}
            batches = 1
            if full and n:
                batches = 0
                for i,first in enumerate(leaves):
                    p = api.route(top,first)
                    batches += (min(128,n-128*i)+size-1)//size
                    nodes.update({x.id:x for x in p})
            else:
                nodes.update({x.id:x for x in api.route(top,key,listing=True)})
            add("scan" if full else "list",nodes.values(),start=key.hex() if key is not None else "-",
                limit=size,batches=batches)
        for budget in ([1,59],[2,60]):
            add("open",[],budget=budget)
        listing(None,101,True)
        listing(b"z",2)
        for key in sorted({b"a",b"z",*(names[i] for i in (0,127,128,8191,8192,n-1) if 0 <= i < n)}):
            lookup(key)
        if n>128:
            lookup(names[127]+b"x")
            listing(names[127]+b"x",1)
            listing(names[127],1)
        if n:
            listing(names[-1],1)
            p = api.route(top,names[-1])
            size = sum(len(node.body) for node in p)
            lookup(names[-1],(len(p),size))
            lookup(names[-1],(len(p)+1,size+1))
        if n == 8193:
            lookup(names[0])
            listing(None,1)
        fields(case["access_sets"],checks)
    return list(expected_sizes)


class DiscardObjects:
    """Allow the frozen CLI fixture to encode bytes without materializing any files."""
    def __truediv__(self, name):
        return self

    def write_bytes(self, body):
        return len(body)

    def unlink(self):
        pass


class CliExpectations(Cases):
    def __init__(self):
        self.objects = DiscardObjects()
        self.checked = []

    def check(self, op, args, pages, expected, limits=(5,327680)):
        self.checked.append(dict(op=op,args=args,access=sorted({self.gen,*(api.sha(p).hex() for p in pages)})))

    def invalid(self, op, args):
        self.checked.append(dict(op=op,args=args))


def check_cli(raw):
    report = load(raw)
    equals(report,"passed",True)
    spec = CliExpectations()
    spec.regular()
    spec.mixed()
    spec.empty()
    fields(report["cases"],spec.checked)
    for actual,expected in zip(report["cases"],spec.checked):
        if "access" not in expected:
            number(actual,"exit",1)
            need("access" not in actual,"successful access claim on failed CLI command")
        else:
            need("exit" not in actual,"exit failure on successful CLI command")
    return len(spec.checked)


def digest(data):
    return sha256(data).hexdigest()


def framed(stdout, index):
    equals(index,"schema","casfs.worker-output-frames.v1")
    equals(index,"stdout_bytes",len(stdout))
    equals(index,"stdout_sha256",digest(stdout))
    prefix, logs, _ = stdout.split(b"\n",2)
    need(prefix.startswith(b"SUMMARY ") and logs.startswith(b"COMMAND_LOGS "), "missing worker capture header")
    summary = load(prefix[len(b"SUMMARY "):])
    commands = load(logs[len(b"COMMAND_LOGS "):])
    offset = len(prefix)+len(logs)+2
    frames = {}
    for name,span in sorted(index["raw_frames"].items(),key=lambda kv:kv[1]["offset"]):
        equals(span,"offset",offset)
        length = number(span,"bytes",1)
        body = stdout[offset:offset+length]
        need(len(body)==length and digest(body)==span["sha256"],f"{name}: frame digest")
        fields(commands[name]["stdout"],dict(raw_frame=name,bytes=length,sha256=span["sha256"]))
        frames[name] = body
        offset += length
    need(offset == len(stdout), "unindexed bytes")
    for name,cmd in commands.items():
        for key in ("stdout","stderr"):
            part = cmd[key]
            if "raw_frame" in part:
                need(key=="stdout" and name in frames and part["raw_frame"]==name,"unindexed raw capture")
                continue
            equals(part,"capture_complete",True)
            data = part["text"].encode()
            equals(part,"bytes",len(data))
            equals(part,"sha256",digest(data))
    return summary,commands,frames


def replay(stdout, index, revision, result):
    need(re.fullmatch("[0-9a-f]{40}",revision),"expected full frozen revision")
    summary,cmds,frames = framed(stdout,index)
    fields(summary,dict(schema="casfs.paged-integration.v1",revision=revision))
    fields(summary["binary"]["version"],dict(revision=revision,digest_backend="portable-sha256"))
    for key in ("casfs_sha256","paged_stream_sha256"):
        need(re.fullmatch("[a-f0-9]{64}",summary["binary"][key]),"binary SHA256")
    need(re.fullmatch("[a-f0-9]{40}",summary["tree"]) and re.fullmatch("[a-f0-9]{64}",summary["source_sha256"]),
         "source tree or archive hash missing")
    need(all(isinstance(summary[k],str) and summary[k] for k in ("worker","kernel")),"worker identity incomplete")
    need(type(summary["gate"]) is bool,"missing worker verdict")
    mode = summary["mode"]
    need(mode in ("full","scale"),"unknown run mode")
    result.update(worker_gate=summary["gate"],driver_error=summary.get("driver_error"),
                  mode=mode,worker=summary["worker"],kernel=summary["kernel"],revision=revision,
                  tree=summary["tree"],stdout_sha256=digest(stdout),verified_stages={},frame_sha256={})
    expected_labels = list(STAGES) if mode=="full" else ["index2M"]
    if summary.get("scale_deferred") is True:
        budget = summary["scale_budget"]
        need(mode=="full" and summary["gate"] is False and "index2M" not in frames and
             "index2M" not in cmds and "index2M" not in summary["steps"] and
             budget["available_s"] < budget["estimate_s"],"unsubstantiated deadline deferral")
        expected_labels.remove("index2M")
    names = (["api-contract","cli-contract"] if mode=="full" else [])+expected_labels
    need(list(frames)==names and set(summary["benchmarks"])==set(expected_labels),"frame/stage set or order differs")
    for k in names:
        fields(summary["steps"][k],dict(exit=0,timed_out=False))
        result["frame_sha256"][k]=digest(frames[k])
    if mode=="full":
        for tag, validate in (("api",check_api),("cli",check_cli)):
            fields(summary[tag+"_contract"],dict(passed=True,error=None,source_sha256=SOURCES[tag]))
            key = tag+"-contract"
            argv = cmds[key]["argv"]
            file = "tests/paged_directory_contract.py" if tag=="api" else "tests/paged_cli_contract.py"
            need(len(argv)==5 and argv[1:4]==["-B",file,"--consumer" if tag=="api" else "--binary"],"wrong contract command")
            result[tag+"_replayed"] = validate(frames[key])
    for key in expected_labels:
        n,batch,native=STAGES[key]
        argv=cmds[key]["argv"]
        start = argv.index("--entries")
        need(Path(argv[start-1]).name=="paged_stream" and argv[start:]==["--entries",str(n),"--batch",str(batch)]
             +(["--native-reference"] if native else []),"wrong paged_stream command")
        result["verified_stages"][key]=stage(frames[key],key,summary["benchmarks"][key])
    result["two_million_status"]="observed" if "index2M" in expected_labels else "deferred by recorded deadline estimate"
    result["retained_frames_valid"]=True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stdout",type=Path)
    parser.add_argument("index",type=Path)
    parser.add_argument("--revision",required=True)
    args = parser.parse_args()
    result = dict(retained_frames_valid=False,scope="Offline worker JSONL, wire hashes, retained Linux IN_ACCESS sets and workspace cleanup events.")
    try:
        replay(args.stdout.read_bytes(),load(args.index.read_bytes()),args.revision,result)
    except (OSError,KeyError,IndexError,ValueError,AttributeError,TypeError) as error:
        result["replay_error"]=str(error)
    print(json.dumps(result,sort_keys=True))
    return 0 if result["retained_frames_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
