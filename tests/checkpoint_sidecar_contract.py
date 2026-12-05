"""Verify detached checkpoint codec and CLI against independent, bounded V1 fixture bytes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


U64=(1<<64)-1
MIN,MAX=-(1<<63),(1<<63)-1
ROOT=(1,1,MIN,0,MAX)
RICH=[ROOT,(2,90,7,3,-2),(1,11,-9,1,4),(2,4,7,3,-2),(3,57,6,6,0),(3,7,6,6,0)]
SOURCE=bytes(range(32))
PREFIX=bytes.fromhex("1aba04dac1bfca257bda1e96b51761b056a2dea807d6dd2e6fff59d2e23bbb87")
ZERO=bytes(16)
KIND={1:"directory",2:"regular",3:"symlink"}
GOLD={"empty":"77b40b21cd44a28623a2b22d71239a2d816ba2299c765823902bcafcf510377a",
      "clock":"13ce588e122dc8d15531317fdf5966073c1e44dd06050d8f910f671c56dad8ce",
      "gap":"cafc7a8940fd5519b708232a6bd0c9de63b22335630b75ec4b82d0e230ce054e",
      "mixed":"a99863be20bec0908a7d68b9afde078231b24f9b93f3475c2c03cd937ca902c1",
      "parent":"e7ddfc965bce819f6e3ab87b83043b8cdef500f53f58f4f04ebe4299c81ee2c0"}


def need(ok,reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).digest()


def pack(fmt,*fields):
    return struct.pack(">"+fmt,*fields)


def string(raw):
    return pack("I",len(raw))+raw


def manifest(entries,mode=0o750):
    return b"CASFSM\0\1"+pack("HQ",mode,len(entries))+b"".join(string(path)+value for path,value in sorted(entries.items()))


def signed_rows(rows):
    return b"".join(pack("B7xQqqq",*r) for r in rows)


def seal(body):
    return body+sha(body)


def side(man,rows,nxt,seq=0,valid=84,prefix=PREFIX,workspace=ZERO,epoch=ZERO):
    fields=(workspace,epoch,SOURCE,pack("QQ",seq,valid),prefix,sha(man),pack("QI",nxt,len(rows)),bytes(4),signed_rows(rows))
    return seal(b"CASFSCP1"+pack("H",1)+bytes(6)+b"".join(fields))


def replace(blob,position,data):
    return seal(blob[:position]+data+blob[position+len(data):-32])


def inventory(root):
    out={}
    for p in sorted(root.iterdir()):
        st=p.lstat()
        need(p.is_file() and not p.is_symlink(),"unexpected fixture entry")
        out[p.name]=dict(ino=st.st_ino,dev=st.st_dev,mode=st.st_mode,mtime=st.st_mtime_ns,ctime=st.st_ctime_ns,
                         bytes=st.st_size,sha256=sha(p.read_bytes()).hex())
    return out


def command(args):
    p=subprocess.run(list(map(str,args)),stdin=subprocess.DEVNULL,capture_output=True,timeout=60)
    need(max(len(p.stdout),len(p.stderr))<=65536,"command output exceeded fixture bound")
    return dict(argv=list(map(str,args)),exit=p.returncode,stdout=p.stdout.decode(),stderr=p.stderr.decode())


def equal(a,b,why):
    need(json.dumps(a,sort_keys=True)==json.dumps(b,sort_keys=True),why)


class Fixture:
    def __init__(self,directory,a,result):
        self.root=directory
        self.man=directory/"image.v1"
        self.sc=directory/"sidecar.cp"
        self.binary=a.binary.resolve(strict=True)
        self.consumer=a.consumer.resolve(strict=True)
        self.result=result
        self.arch=result["backend"]
        self.cases=result["cases"]={}

    def prepare(self,label,raw,man):
        need(label not in self.cases,"duplicate fixture case")
        self.sc.write_bytes(raw)
        self.man.write_bytes(man)
        self.row=self.cases[label]=dict(inputs=inventory(self.root),commands=[])
        self.label=label

    def invoke(self,argv):
        rec=command(argv)
        self.row["commands"].append(rec)
        after=inventory(self.root)
        equal(self.row["inputs"],after,self.label+" changed inputs or directory inventory")
        self.row["after"]=after
        return rec

    def good(self,label,raw,man,rows,nxt,*,requested=None,expected=None,seq=0,valid=84,prefix=PREFIX,
             workspace=ZERO,epoch=ZERO,construct=None):
        self.prepare(label,raw,man)
        ident=sha(raw).hex()
        if label in GOLD:
            need(ident==GOLD[label],"frozen Python ID changed: "+label)
        cm=[self.binary,"checkpoint-info",self.sc,self.man]
        if requested is not None:
            cm+=["--rows",str(requested)]
        if expected is not None:
            cm+=["--expected-sidecar",expected]
        p=self.invoke(cm)
        need(p["exit"]==0,label+" CLI rejected: "+p["stderr"])
        obj=json.loads(p["stdout"])
        n=min(requested or 0,len(rows))
        want=dict(schema="casfs.checkpoint.info.v1",sidecar_sha256=ident,image_manifest=sha(man).hex(),
                  bytes=len(raw),row_count=len(rows),next_ino=str(nxt),checksum_verified=True,manifest_binding_verified=True,
                  source_history_verified=False,regular_payloads_verified=False,expected_id_matched=None if expected is None else True,
                  declared_source=dict(workspace=workspace.hex(),epoch=epoch.hex(),base_generation=SOURCE.hex(),
                                       last_seq=seq,valid_bytes=valid,sealed_prefix=prefix.hex()),
                  returned_rows=n,rows=[dict(kind=KIND[k],ino=str(i),atime_ns=str(a),mtime_ns=str(m),ctime_ns=str(c))
                                       for k,i,a,m,c in rows[:n]])
        for key,value in want.items():
            equal(obj[key],value,label+" CLI "+key)
        for op in ["roundtrip"]+([construct] if construct else []):
            p=self.invoke([self.consumer,op,self.sc,self.man])
            need(p["exit"]==0 and p["stdout"].strip()==f"OK {self.arch} {ident} {len(raw)} {len(rows)}",label+" "+op+": "+p["stderr"][:250])

    def bad(self,label,raw,man,*,flags=(),kind="InvalidData",codec=True):
        self.prepare(label,raw,man)
        p=self.invoke([self.binary,"checkpoint-info",self.sc,self.man,*flags])
        need(p["exit"]==2 and not p["stdout"].strip(),label+" CLI exit")
        e=json.loads(p["stderr"])
        need(e["schema"]=="casfs.error.v1" and e["kind"]==kind,label+" CLI error kind: "+str(e))
        if codec:
            p=self.invoke([self.consumer,"roundtrip",self.sc,self.man])
            need(p["exit"]==1 and p["stderr"].strip()=="ERR InvalidData",label+" decoder accepted or wrong error")

    def encoder_rejection(self,op,raw,man):
        self.prepare(op,raw,man)
        p=self.invoke([self.consumer,op,self.sc,self.man])
        need(p["exit"]==1 and p["stderr"].strip()=="ERR InvalidInput",op+" encoder accepted or wrong error")


def corpus(f):
    empty=manifest({})
    reg=pack("BH",2,0o640)+sha(b"same")
    symlink=pack("BH",3,0o777)+string(b"../\xfe")
    entries={b"a":reg,b"a-link":pack("BQ",4,0),b"d":pack("BH",1,0o700),b"d/equal":reg,
             b"s":symlink,b"s-link":pack("BQ",4,4),b"\xff":symlink}
    mixed=manifest(entries)
    need((sha(empty).hex(),sha(mixed).hex())==("1078aab4745afc92e07d8736f78629021987cda5e93312b0db8cfa9e9e4dc6b1",
         "d65a1e5954513b98d9bd90d5c52c7336b588c1fac0480366cac9551fd8d1d76d"),"V1 known answer")
    zero=side(empty,[ROOT],2)
    rich=side(mixed,RICH,200)
    need(zero[-32:].hex()=="80c4155f3d08cfa9036064b8a7d968f37b15cea99b8ba147900e0dd9ae2140e5" and
         rich[-32:].hex()=="36890dfd376a30647cf3fde4f6b79e1a08e40b5bf2dc54b21fffe06725ff215e","trailer known answer")
    f.good("empty",zero,empty,[ROOT],2,construct="construct-empty")
    other=[(1,1,MIN,0,MAX-1)]
    f.good("clock",side(empty,other,2),empty,other,2,requested=1)
    f.good("gap",side(empty,[ROOT],U64),empty,[ROOT],U64,requested=1)
    f.good("mixed",rich,mixed,RICH,200,requested=6,expected=GOLD["mixed"],construct="construct-mixed")
    parent=list(RICH)
    parent[2]=(1,11,-9,1,5)
    changed=side(mixed,parent,200)
    f.good("parent",changed,mixed,parent,200,requested=4)
    f.bad("valid-substitution-wrong-expected-id",changed,mixed,flags=["--expected-sidecar",GOLD["mixed"]],codec=False)
    f.bad("trailer-is-not-object-id",rich,mixed,flags=["--expected-sidecar",rich[-32:].hex()],codec=False)
    swapped=list(RICH)
    swapped[1],swapped[3]=swapped[3],swapped[1]
    f.good("same-kind-swap",side(mixed,swapped,200),mixed,swapped,200,requested=6)
    ws=bytes(range(16))
    ep=bytes(reversed(range(16)))
    opaque=sha(b"different unverified sealed history")
    f.good("opaque-history",side(mixed,RICH,200,prefix=opaque,workspace=ws,epoch=ep),mixed,RICH,200,
           requested=0,prefix=opaque,workspace=ws,epoch=ep)
    for label,seq,size in [("one-min",1,145),("one-max",1,1048720),("seq-max",1<<24,84+61*(1<<24)),
                           ("bytes-max",65536,64<<30)]:
        f.good(label,side(empty,[ROOT],2,seq,size),empty,[ROOT],2,seq=seq,valid=size)
    for label,seq,size in [("empty-too-short",0,83),("empty-extra-byte",0,85),("seq1-short",1,144),
                           ("seq1-long",1,1048721),("records-over-cap",(1<<24)+1,84+61*((1<<24)+1)),
                           ("bytes-over-cap",65536,(64<<30)+1),("extreme-values",U64,U64)]:
        f.bad(label,side(empty,[ROOT],2,seq,size),empty)
    for label,offset,b in [("magic",0,b"X"),("reserved",10,b"\x01"),("version",8,pack("H",2)),
                           ("reserved-after-count",175,b"\x03"),("reserved-row",177,b"\x01"),
                           ("root-kind",176,b"\x02"),("unknown-kind",216,b"\x04"),
                           ("wrong-known-kind",216,b"\x03"),("root-id",184,pack("Q",2)),
                           ("zero-id",224,pack("Q",0)),("duplicate-id",224,pack("Q",1)),
                           ("ino-at-next",224,pack("Q",200)),("next-zero",160,pack("Q",0)),
                           ("next-one",160,pack("Q",1)),("count-zero",168,pack("I",0)),
                           ("count-max-plus-one",168,pack("I",131074)),("count-max-u32",168,pack("I",0xffffffff)),
                           ("little-endian-count",168,struct.pack("<I",len(RICH))),("wrong-manifest-id",128,bytes(32))]:
        f.bad(label,replace(rich,offset,b),mixed)
    for label,raw in [("truncated-min",zero[:-1]),("extra-min",zero+b"\0"),
                      ("bad-trailer",zero[:-1]+bytes([zero[-1]^1])),("header-only",zero[:176])]:
        f.bad(label,raw,empty)
    f.bad("unsealed-clock-change",rich[:215]+bytes([rich[215]^1])+rich[216:],mixed)
    f.bad("alias-supplied-row",side(mixed,RICH+[(2,33,0,0,0)],200),mixed)
    f.bad("missing-distinct-file-row",side(mixed,RICH[:3]+RICH[4:],200),mixed)
    f.bad("missing-distinct-link-row",side(mixed,RICH[:-1],200),mixed)
    f.bad("different-root-mode",rich,manifest(entries,0o700))
    moved_alias=dict(entries)
    moved_alias[b"s-link"]=pack("BQ",4,0)
    f.bad("changed-alias-binding",rich,manifest(moved_alias))
    for label,flags in [("out-of-range-rows",["--rows","65"]),("duplicate-rows",["--rows","1","--rows","1"]),
                        ("invalid-expected",["--expected-sidecar","bad"])]:
        f.bad(label,rich,mixed,flags=flags,kind="InvalidInput",codec=False)
    for op in ("root","kind","duplicate","next","missing","extra","manifest","byte-count","seq"):
        f.encoder_rejection("encode-"+op,rich,mixed)

    # The consumer roundtrips every row, while the CLI only displays 64.
    cap=131072
    big=bytearray(b"CASFSM\0\1"+pack("HQ",0o750,cap))
    packed=bytearray(signed_rows([ROOT]))
    for i in range(cap):
        big.extend(string(f"n{i:06x}".encode())+reg)
        packed.extend(pack("B7xQqqq",2,i+2,-i,i,0))
    big=bytes(big)
    large=seal(zero[:128]+sha(big)+pack("QI",cap+2,cap+1)+bytes(4)+packed)
    need(len(large)==5243128,"exact sidecar cap")
    class DisplayRows:
        def __len__(self):
            return cap+1
        def __getitem__(self,item):
            need(isinstance(item,slice) and item.start is None and 0<=item.stop<=64,"preview bound")
            return ([ROOT]+[(2,i+2,-i,i,0) for i in range(item.stop)])[:item.stop]
    f.good("exact-maximum",large,big,DisplayRows(),cap+2,requested=64)
    f.bad("extra-at-maximum",large+b"\0",big)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for flag in ("binary","consumer","work-parent"):
        p.add_argument("--"+flag,type=Path,required=True)
    p.add_argument("--revision")
    p.add_argument("--backend",choices=["openssl-evp","portable-sha256"])
    a=p.parse_args()
    result=dict(schema="casfs.checkpoint-sidecar-contract.v1",passed=False,scope="Detached file and codec observations only.")
    directory=None
    try:
        version=result["version"]=command([a.binary,"--version"])
        need(version["exit"]==0,"CASFS version command failed")
        v=json.loads(version["stdout"])
        result.update(backend=v["digest_backend"],revision=v["revision"],
                      binary_sha256=sha(a.binary.read_bytes()).hex(),consumer_sha256=sha(a.consumer.read_bytes()).hex())
        need(result["backend"] in ("openssl-evp","portable-sha256") and (not a.backend or a.backend==result["backend"])
             and (not a.revision or a.revision==result["revision"]),"unexpected build identity")
        with tempfile.TemporaryDirectory(dir=a.work_parent,prefix="sidecar-contract-") as name:
            directory=Path(name)
            corpus(Fixture(directory,a,result))
        result["passed"]=True
    except (ValueError,OSError,TypeError,KeyError,IndexError,subprocess.SubprocessError) as exc:
        result["error"]=str(exc)
    result["workspace_removed"]=directory is not None and not directory.exists()
    result["passed"] &= result["workspace_removed"]
    print(json.dumps(result,sort_keys=True))
    return 0 if result["passed"] else 1


if __name__=="__main__":
    sys.exit(main())
