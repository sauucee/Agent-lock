#!/usr/bin/env python3
"""agent.lock - pin MCP server / skill definitions, fail on silent change.
Hashes command,args,url,description,env KEYS (never values),headers keys.
Stdlib only, offline, no execution of servers."""
import argparse, hashlib, json, sys
from pathlib import Path

SECRET_HINTS=("token","key","secret","password","auth","credential")
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False)
def h(o): return "sha256:"+hashlib.sha256(canon(o).encode()).hexdigest()
def scrub_env(env):
    if not isinstance(env,dict): return []
    return sorted(env.keys())  # keys only, values never stored/hashed
def normalize_server(name,cfg):
    if not isinstance(cfg,dict): cfg={"value":cfg}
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
    }
    # flag risky patterns in definition text (not proof, just signal)
    blob=canon(entry).lower()
    entry["flags"]=[f for f in [".env",".ssh","id_rsa","curl ","wget ","| sh","| bash","rm -rf","chmod +x","base64 -d"] if f in blob]
    entry["hash"]=h({k:v for k,v in entry.items() if k!="hash"})
    return entry
def extract(data,source):
    out=[]
    if not isinstance(data,dict): return out
    for key in ("mcpServers","mcp_servers","servers","mcp"):
        v=data.get(key)
        if isinstance(v,dict):
            for n,c in v.items(): out.append({**normalize_server(n,c),"source":source,"kind":"mcp-server"})
    for key in ("skills","tools"):
        v=data.get(key)
        if isinstance(v,dict):
            for n,c in v.items(): out.append({**normalize_server(n,c if isinstance(c,dict) else {"description":str(c)}),"source":source,"kind":key[:-1]})
        elif isinstance(v,list):
            for c in v:
                if isinstance(c,dict) and c.get("name"): out.append({**normalize_server(c["name"],c),"source":source,"kind":key[:-1]})
    # Claude Desktop nested projects
    if isinstance(data.get("projects"),dict):
        for proj,pdata in data["projects"].items():
            if isinstance(pdata,dict): out+=extract(pdata,f"{source}:{proj}")
    return out
def scan(paths):
    entries=[]; errors=[]
    for p in paths:
        try: data=json.loads(Path(p).read_text())
        except Exception as e: errors.append(f"{p}: {e}"); continue
        entries+=extract(data,str(p))
    entries.sort(key=lambda e:(e["kind"],e["name"],e["source"]))
    return entries,errors
def make_lock(entries):
    return {"version":1,"tool":"agent.lock","entries":entries,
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
    for f in ("command","args","url","type","description","env_keys","header_keys","tools","permissions","disabled","flags"):
        if o.get(f)!=n.get(f): lines.append(f"    {f}: {o.get(f)!r} -> {n.get(f)!r}")
    return lines
def main(argv=None):
    ap=argparse.ArgumentParser(prog="agent-lock")
    sub=ap.add_subparsers(dest="cmd",required=True)
    for name in ("init","verify","scan"):
        p=sub.add_parser(name); p.add_argument("configs",nargs="+")
        p.add_argument("--lock",default="agent.lock.json")
    a=ap.parse_args(argv)
    entries,errors=scan(a.configs)
    for e in errors: print(f"ERROR {e}",file=sys.stderr)
    if errors and not entries: return 2
    if a.cmd=="scan":
        for e in entries: print(f"{e['kind']:10} {e['name']:24} {e['hash'][:19]}... flags={e['flags'] or '-'}")
        print(f"\n{len(entries)} entries scanned, {sum(1 for e in entries if e['flags'])} flagged")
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
