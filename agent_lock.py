#!/usr/bin/env python3
"""agent.lock - pin MCP server / skill definitions, fail on silent change.
Hashes command,args,url,description,env KEYS (never values),headers keys.
v2: package version-pinning detection, optional remote SKILL.md content
hashing (--fetch-remote, off by default), badge markdown generator.
Stdlib only. Offline unless --fetch-remote is passed. Never executes servers."""
import argparse, hashlib, json, re, sys, urllib.parse, urllib.request
from pathlib import Path

SECRET_HINTS=("token","key","secret","password","auth","credential")
FLOATING_VERSIONS={"latest","next","canary","beta","alpha","*","x",""}
EXACT_VERSION=re.compile(r"^v?\d+(\.\d+){0,3}([-+][0-9A-Za-z.-]+)?$")
MAX_REMOTE_BYTES=1_000_000

def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False)
def h(o): return "sha256:"+hashlib.sha256(canon(o).encode()).hexdigest()
def hash_content(data):
    if isinstance(data,str): data=data.encode()
    return "sha256:"+hashlib.sha256(data).hexdigest()
def scrub_env(env):
    if not isinstance(env,dict): return []
    return sorted(env.keys())  # keys only, values never stored/hashed

# --- package version pinning -------------------------------------------------
def _split_npm_spec(spec):
    """'@scope/name@1.2.3' -> ('@scope/name','1.2.3'); 'name' -> ('name',None)"""
    if spec.startswith("@"):
        rest=spec[1:]
        if "/" not in rest: return spec,None
        name,_,ver=rest.partition("@")
        return "@"+name,(ver or None)
    name,_,ver=spec.partition("@")
    return name,(ver or None)

def _is_exact(ver):
    return bool(ver) and ver.lower() not in FLOATING_VERSIONS and bool(EXACT_VERSION.match(ver))

def detect_packages(command,args):
    """Heuristic: find package specs launched via npx/bunx/uvx/pipx etc.
    Returns [{manager,package,version,pinned,spec}]. pinned = exact version."""
    if not command or not isinstance(args,list): return []
    cmd=Path(str(command)).name.lower()
    toks=[str(a) for a in args]
    out=[]
    def add(manager,spec):
        if manager in ("uvx","pipx"):
            m=re.match(r"^([A-Za-z0-9_.-]+)(?:\[.*\])?\s*(==|>=|<=|~=|>|<)?\s*([^\s;]+)?$",spec)
            if not m: return
            name,op,ver=m.group(1),m.group(2),m.group(3)
            out.append({"manager":manager,"package":name,"version":ver,
                        "pinned":bool(op=="==" and _is_exact(ver)),"spec":spec})
        else:
            if "://" in spec or spec.startswith(("git+","github:")):
                sha=re.search(r"#([0-9a-f]{40})\b",spec)
                out.append({"manager":manager,"package":spec,"version":sha.group(1) if sha else None,
                            "pinned":bool(sha),"spec":spec}); return
            name,ver=_split_npm_spec(spec)
            out.append({"manager":manager,"package":name,"version":ver,
                        "pinned":_is_exact(ver),"spec":spec})
    # normalise launcher: pnpm dlx / yarn dlx / pipx run
    manager=None; rest=toks
    if cmd in ("npx","bunx","uvx"): manager=cmd
    elif cmd in ("pnpm","yarn") and toks[:1]==["dlx"]: manager=cmd+" dlx"; rest=toks[1:]
    elif cmd=="pipx" and toks[:1]==["run"]: manager="pipx"; rest=toks[1:]
    if not manager: return []
    i=0
    while i<len(rest):
        t=rest[i]
        if t in ("-y","--yes","--quiet","-q"): i+=1; continue
        if t in ("-p","--package","--from") and i+1<len(rest):
            add(manager,rest[i+1]); i+=2; continue
        if t.startswith("-"): i+=1; continue
        add(manager,t); break  # first positional = the package; rest are its args
    return out

# --- remote skill files ------------------------------------------------------
def resolve_skill_url(cfg):
    """Resolve a skill's SKILL.md URL from config, or None.
    Accepts skill_url/skillUrl/source/url ending .md, a github.com blob URL,
    or repo:'owner/name' (+ path, ref/branch)."""
    if not isinstance(cfg,dict): return None
    for k in ("skill_url","skillUrl","skill_md","skillMd"):
        if cfg.get(k): return str(cfg[k])
    repo=cfg.get("repo") or cfg.get("repository")
    if repo and re.match(r"^[\w.-]+/[\w.-]+$",str(repo)):
        ref=cfg.get("ref") or cfg.get("branch") or "main"
        path=cfg.get("path") or "SKILL.md"
        return f"https://raw.githubusercontent.com/{repo}/{ref}/{path}"
    for k in ("source","url"):
        v=cfg.get(k)
        if not v or not isinstance(v,str): continue
        m=re.match(r"^https://github\.com/([^/]+)/([^/]+)/blob/([^/]+)/(.+)$",v)
        if m: return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}/{m.group(4)}"
        if v.lower().endswith(".md"): return v
    return None

def fetch_url_bytes(url,timeout=10):
    req=urllib.request.Request(url,headers={"User-Agent":"agent.lock/2"})
    with urllib.request.urlopen(req,timeout=timeout) as r:
        data=r.read(MAX_REMOTE_BYTES+1)
    if len(data)>MAX_REMOTE_BYTES: raise ValueError(f"remote file > {MAX_REMOTE_BYTES} bytes")
    return data

def _finalize(entry):
    entry["hash"]=h({k:v for k,v in entry.items() if k!="hash"})
    return entry

def normalize_server(name,cfg,kind=None):
    if not isinstance(cfg,dict): cfg={"value":cfg}
    packages=detect_packages(cfg.get("command"),cfg.get("args",[]))
    entry={
      "name":name,
      "command":cfg.get("command"),"args":cfg.get("args",[]),
      "url":cfg.get("url") or cfg.get("serverUrl") or cfg.get("endpoint"),
      "type":cfg.get("type") or cfg.get("transport"),
      "description":cfg.get("description"),
      "env_keys":scrub_env(cfg.get("env")),
      "header_keys":sorted(cfg.get("headers",{}).keys()) if isinstance(cfg.get("headers"),dict) else [],
      "tools":cfg.get("tools"),"permissions":cfg.get("permissions"),
      "disabled":bool(cfg.get("disabled",False)),
      "packages":packages,
      "skill_url":resolve_skill_url(cfg) if kind in (None,"skill") else None,
      "remote":None,
    }
    # flag risky patterns in definition text (not proof, just signal)
    blob=canon({k:v for k,v in entry.items() if k!="packages"}).lower()
    entry["flags"]=[f for f in [".env",".ssh","id_rsa","curl ","wget ","| sh","| bash","rm -rf","chmod +x","base64 -d"] if f in blob]
    for p in packages:
        if not p["pinned"]: entry["flags"].append(f"unpinned-package:{p['package']}")
    return _finalize(entry)

def extract(data,source):
    out=[]
    if not isinstance(data,dict): return out
    for key in ("mcpServers","mcp_servers","servers","mcp"):
        v=data.get(key)
        if isinstance(v,dict):
            for n,c in v.items(): out.append({**normalize_server(n,c,kind="mcp-server"),"source":source,"kind":"mcp-server"})
    for key in ("skills","tools"):
        kind=key[:-1]
        v=data.get(key)
        if isinstance(v,dict):
            for n,c in v.items(): out.append({**normalize_server(n,c if isinstance(c,dict) else {"description":str(c)},kind=kind),"source":source,"kind":kind})
        elif isinstance(v,list):
            for c in v:
                if isinstance(c,dict) and c.get("name"): out.append({**normalize_server(c["name"],c,kind=kind),"source":source,"kind":kind})
    # Claude Desktop nested projects
    if isinstance(data.get("projects"),dict):
        for proj,pdata in data["projects"].items():
            if isinstance(pdata,dict): out+=extract(pdata,f"{source}:{proj}")
    return out

def scan(paths,fetch_remote=False,fetcher=None):
    """fetcher(url)->bytes|str is injectable so tests never touch network."""
    entries=[]; errors=[]
    for p in paths:
        try: data=json.loads(Path(p).read_text())
        except Exception as e: errors.append(f"{p}: {e}"); continue
        entries+=extract(data,str(p))
    if fetch_remote:
        fetch=fetcher or fetch_url_bytes
        for e in entries:
            url=e.get("skill_url")
            if not url: continue
            try:
                data=fetch(url)
                if isinstance(data,str): data=data.encode()
                e["remote"]={"url":url,"content_hash":hash_content(data),"bytes":len(data)}
            except Exception as ex:
                e["remote"]={"url":url,"error":str(ex)}
                e["flags"]=sorted(set(e["flags"]+["remote-fetch-failed"]))
            _finalize(e)
    entries.sort(key=lambda e:(e["kind"],e["name"],e["source"]))
    return entries,errors

def make_lock(entries):
    return {"version":2,"tool":"agent.lock","entries":entries,
            "root_hash":h([e["hash"] for e in entries])}
def diff(old,new):
    om={(e.get("kind","mcp-server"),e["name"]):e for e in old}; nm={(e.get("kind","mcp-server"),e["name"]):e for e in new}
    changes=[]
    for k in sorted(set(om)|set(nm)):
        if k not in om: changes.append(("ADDED",k,None,nm[k]))
        elif k not in nm: changes.append(("REMOVED",k,om[k],None))
        elif om[k]["hash"]!=nm[k]["hash"]: changes.append(("CHANGED",k,om[k],nm[k]))
    return changes
def field_diff(o,n):
    lines=[]
    for f in ("command","args","url","type","description","env_keys","header_keys","tools","permissions","disabled","packages","skill_url","remote","flags"):
        if o.get(f)!=n.get(f): lines.append(f"    {f}: {o.get(f)!r} -> {n.get(f)!r}")
    return lines

# --- badge -------------------------------------------------------------------
def _unpinned_count(entries):
    return sum(1 for e in entries for p in e.get("packages",[]) if not p.get("pinned"))
def badge_message(entries):
    n=len(entries); u=_unpinned_count(entries)
    if n==0: return "no entries","lightgrey"
    if u: return f"{n} locked, {u} unpinned","yellow"
    return f"{n} locked","brightgreen"
def badge_markdown(entries=None,repo=None,label="agent.lock"):
    """Static shields.io badge. A claim, not third-party verification."""
    msg,color=badge_message(entries or [])
    q=lambda s: urllib.parse.quote(str(s),safe="")
    img=f"https://img.shields.io/badge/{q(label)}-{q(msg)}-{color}"
    if repo and re.match(r"^[\w.-]+/[\w.-]+$",str(repo)): link=f"https://github.com/{repo}"
    elif repo: link=str(repo)
    else: link="#agent-lock"
    return f"[![{label}]({img})]({link})"
def badge_json(entries=None,label="agent.lock"):
    """shields.io endpoint-badge JSON, if you host it somewhere."""
    msg,color=badge_message(entries or [])
    return {"schemaVersion":1,"label":label,"message":msg,"color":color}

def main(argv=None):
    ap=argparse.ArgumentParser(prog="agent-lock")
    sub=ap.add_subparsers(dest="cmd",required=True)
    for name in ("init","verify","scan"):
        p=sub.add_parser(name); p.add_argument("configs",nargs="+")
        p.add_argument("--lock",default="agent.lock.json")
        p.add_argument("--fetch-remote",action="store_true",
                       help="fetch + hash remote SKILL.md files (network; off by default)")
    p=sub.add_parser("badge"); p.add_argument("--lock",default="agent.lock.json")
    p.add_argument("--repo",default=None,help="owner/name or URL the badge links to")
    p.add_argument("--label",default="agent.lock")
    p.add_argument("--json",action="store_true",help="shields endpoint JSON instead of markdown")
    a=ap.parse_args(argv)
    if a.cmd=="badge":
        entries=[]
        try: entries=json.loads(Path(a.lock).read_text()).get("entries",[])
        except Exception: pass
        print(json.dumps(badge_json(entries,a.label)) if a.json
              else badge_markdown(entries,repo=a.repo,label=a.label))
        return 0
    entries,errors=scan(a.configs,fetch_remote=a.fetch_remote)
    for e in errors: print(f"ERROR {e}",file=sys.stderr)
    if errors and not entries: return 2
    if a.cmd=="scan":
        for e in entries: print(f"{e['kind']:10} {e['name']:24} {e['hash'][:19]}... flags={e['flags'] or '-'}")
        print(f"\n{len(entries)} entries scanned, {sum(1 for e in entries if e['flags'])} flagged, "
              f"{_unpinned_count(entries)} unpinned package(s)")
        return 0
    if a.cmd=="init":
        lock=make_lock(entries); Path(a.lock).write_text(json.dumps(lock,indent=2)+"\n")
        print(f"locked {len(entries)} entries -> {a.lock}")
        print(f"root {lock['root_hash']}")
        for e in entries:
            if e["flags"]: print(f"  FLAG {e['name']}: {e['flags']}")
        return 0
    # verify
    try: lock=json.loads(Path(a.lock).read_text())
    except Exception as e: print(f"FAIL cannot read lock: {e}"); return 2
    changes=diff(lock.get("entries",[]),entries)
    if not changes:
        print(f"OK {len(entries)} entries match {a.lock} (root {lock.get('root_hash','')[:19]}...)")
        return 0
    print(f"FAIL agent.lock mismatch: {len(changes)} change(s) - silent change / rug-pull risk")
    for kind,(k,name),o,n in changes:
        print(f"\n  {kind} {k} '{name}'")
        if o and n:
            print(f"    hash: {o['hash'][:19]}... -> {n['hash'][:19]}...")
            for l in field_diff(o,n): print(l)
        elif n: print(f"    new hash {n['hash'][:19]}... flags={n['flags'] or '-'}")
        elif o: print(f"    was {o['hash'][:19]}...")
    print("\nReview the change. If intended, re-run init and commit the new lock.")
    return 1
if __name__=="__main__": sys.exit(main())
