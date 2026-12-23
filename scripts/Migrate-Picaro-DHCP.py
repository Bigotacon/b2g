#!/usr/bin/env python3
"""One-time Picaro migration. Run as sudo from an interactive console on Ops.
No network changes on either host; no router writes; no embedded credentials.
"""
import base64, copy, datetime as dt, fcntl, getpass, hashlib, http.client
import ipaddress as ip, json, os, pathlib as P, re, secrets, shlex, shutil
import socket, ssl, struct, subprocess as sp, sys, time, urllib.request
import urllib.parse

OPS, G3, GW = "192.168.1.172", "192.168.1.187", "192.168.1.254"
OH, GH, AH = ("adguard.ops-picaro-house.duckdns.org",
              "adguard.picaro-house.duckdns.org", "arcane.picaro-house.duckdns.org")
IFACE, MAC = "eth0", "dc:a6:32:68:d5:dc"
PROJECT, SYNC = "adguard-home-ops", "adguardhome-sync"
OLD, NEW = "docker/adguard-home/docker-compose.yml", "docker/adguard-home-ops/docker-compose.yml"
BLOB = "a9f587f8813b38ad00a1db423f4ffd2c4f9fd2dd"
IMAGE = "adguard/adguardhome:v1.0.0@sha256:f00a586f0d1caa74f149340bfb225014960310488ffa838406b89256900a96c2"
FIRST, LAST = "192.168.1.64", "192.168.1.171"
STAGE_FIRST, STAGE_LAST = "192.168.1.188", "192.168.1.248"
# Historical allocation-table evidence only; not asserted to be current leases/reservations.
HISTORICAL = [("TABLET-IQDI5G7K","192.168.1.68"),("Android Device","192.168.1.74"),("Epson printer","192.168.1.101"),("iPad","192.168.1.132"),("Gail A52","192.168.1.141"),("Sony BDP","192.168.1.144"),("Galaxy XCover6 Pro","192.168.1.146"),("WC-GWALKER-LPT","192.168.1.149"),("Nintendo Switch","192.168.1.163"),("Amazon","192.168.1.176"),("Android Device","192.168.1.186"),("Ring","192.168.1.249")]
OPTION = "6 ips 192.168.1.172,192.168.1.187"
ROOT = P.Path("/var/backups/picaro-dhcp-migration")
STATE = ROOT / "state.json"
REPORT = ROOT / "report.txt"
USER = os.environ.get("SUDO_USER", "bigotacon")
AG = None
S = {}
os.umask(0o077)

class Stop(Exception): pass

def check(ok, msg):
    if not ok: raise Stop(msg)

def say(level, msg):
    line = f"{dt.datetime.now().astimezone().isoformat(timespec='seconds')} {level}: {msg}"
    print(line, flush=True)
    if ROOT.is_dir():
        with REPORT.open("a") as f: f.write(line + "\n")

def ask(msg):
    print(msg, flush=True)
    with open("/dev/tty") as f: return f.readline().strip()

def gate(msg, phrase):
    check(ask(msg + f"\nType {phrase} to continue:") == phrase, "Stopped at a confirmation gate; no further actions.")

def save(**kwargs):
    S.update(kwargs)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(S, indent=2) + "\n")
    os.replace(tmp, STATE)

def run(*args, timeout=30, ok=True, data=None):
    # Do not echo commands, stderr, HTTP bodies or Docker inspect data.
    p = sp.run([str(a) for a in args], input=data, capture_output=True,
               timeout=timeout, text=True)
    if ok and p.returncode:
        raise Stop(f"{P.Path(str(args[0])).name} failed (exit {p.returncode}); inspect locally.")
    return p.stdout.strip() if ok else p

def docker(*args, **kw): return run("docker", *args, **kw)

def inspect(name):
    return json.loads(docker("inspect", name))[0]

def remote(cmd, timeout=30):
    return run("sudo", "-u", USER, "ssh", "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8",
               f"{USER}@{G3}", cmd, timeout=timeout)

def healthy(name):
    try:
        x = inspect(name)["State"]
        return x["Running"] and x.get("Health", {}).get("Status", "healthy") == "healthy"
    except (Stop, KeyError): return False

def waitfor(fn, seconds, label):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if fn():
                say("PASS", label)
                return
        except (Stop, OSError, ValueError, KeyError, http.client.HTTPException): pass
        print(f"Waiting for {label}...", flush=True)
        time.sleep(5)
    raise Stop(f"Timed out: {label}")

def https(host, addr, path, method="GET", body=None, headers=None, timeout=20, raw=False):
    c = http.client.HTTPSConnection(host, timeout=timeout, context=ssl.create_default_context())
    c._create_connection = lambda _, timeout, source_address=None: socket.create_connection((addr,443), timeout, source_address)
    try:
        h = {"Accept": "application/json", **(headers or {})}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, body=payload, headers=h)
        r = c.getresponse()
        if not 200 <= r.status < 300:
            raise Stop(f"{host}: {method} {path.split('?')[0]} HTTP {r.status}")
        if raw == "stream":
            for line in r:
                try: item = json.loads(line)
                except (ValueError, TypeError): continue
                if item.get("error"): raise Stop("Arcane deployment reported an error")
                if item.get("done"): return True
            raise Stop("Arcane deployment did not report completion")
        b = r.read(8*1024*1024)
        if raw: return b
        return json.loads(b) if b.strip() else None
    finally: c.close()

def ag_auth():
    # Existing sync container already has credentials. Never print them.
    e = dict(x.split("=",1) for x in inspect(SYNC)["Config"]["Env"] if "=" in x)
    check(e.get("ORIGIN_URL") == "https://"+OH and e.get("REPLICA1_URL") == "https://"+GH,
          "Sync endpoints do not match the intended topology")
    for key in ("FEATURES_DHCP_SERVER_CONFIG", "FEATURES_DHCP_STATIC_LEASES"):
        check(e.get(key,"").lower()=="false", "DHCP sync exclusions not confirmed")
    auth = {}
    for host, prefix in ((OH,"ORIGIN"),(GH,"REPLICA1")):
        u,p = e.get(prefix+"_USERNAME"),e.get(prefix+"_PASSWORD")
        if not u or not p:
            u=ask(f"AdGuard username for {host}:")
            p=getpass.getpass("AdGuard password: ")
        auth[host] = {"Authorization":"Basic "+base64.b64encode(f"{u}:{p}".encode()).decode()}
    return auth

AUTH = {}
def api(host, path, method="GET", body=None, timeout=20):
    return https(host, OPS if host==OH else G3, "/control/"+path,
                 method, body, AUTH[host], timeout)

def dhcp(host=OH):
    d=api(host,"dhcp/status")
    check(isinstance(d,dict) and isinstance(d.get("enabled"),bool), "Unexpected AdGuard DHCP response")
    return d

def files():
    a=inspect("adguard-home")
    labels=a["Config"]["Labels"]
    check(labels.get("com.docker.compose.project")==PROJECT, "Wrong Ops Compose project")
    mounts={m["Destination"]:P.Path(m["Source"]) for m in a["Mounts"]}
    conf, work = (mounts.get("/opt/adguardhome/conf"),mounts.get("/opt/adguardhome/work"))
    for p in (conf,work):
        check(p is not None and p.is_dir() and p.resolve().is_relative_to("/docker"),
              "AdGuard data not under verified /docker; refusing to guess")
    agent=inspect("arcane-agent")
    vol=next((P.Path(m["Source"]) for m in agent["Mounts"] if m["Destination"]=="/app/data"),None)
    config=labels.get("com.docker.compose.project.config_files","")
    check(vol and config.startswith("/app/data/") and "," not in config, "Unknown Arcane workspace layout")
    compose=vol / config.removeprefix("/app/data/")
    check(compose.is_file() and compose.parent.name==PROJECT, "Arcane project file not found")
    return a, conf, work, compose

def load_yaml(path):
    import yaml
    return yaml.safe_load(path.read_text())

def write_yaml(path, cfg):
    import yaml
    st=path.stat()
    t=path.with_name(path.name+".migration-tmp")
    t.write_text(yaml.safe_dump(cfg,sort_keys=False,allow_unicode=True))
    os.chmod(t,st.st_mode & 0o777)
    os.chown(t,st.st_uid,st.st_gid)
    os.replace(t,path)

def render(cfg, enabled=False):
    cfg=copy.deepcopy(cfg)
    cfg["http"]["address"]=OPS+":3380"
    cfg["dns"]["bind_hosts"]=[OPS]
    cfg["dns"]["port"]=53
    check(not cfg.get("tls",{}).get("enabled"),"Native AdGuard TLS is enabled; review conflicting listeners")
    check(not cfg.get("dns",{}).get("serve_plain_dns") is False,"Plain DNS disabled; review config")
    d=cfg["dhcp"]
    v=d.setdefault("dhcpv4",{})
    options=v.get("options") or []
    check(isinstance(options,list) and all(isinstance(o,str) for o in options),"Unexpected DHCP option schema")
    # Don't silently discard custom options that can override the selected network.
    check(not any(o.split() and o.split()[0] in {"1","3","51","54"} for o in options),
          "Existing custom subnet/router/lease/server-ID option needs review")
    v.update(gateway_ip=GW,subnet_mask="255.255.255.0",range_start=FIRST,
             range_end=LAST,lease_duration=86400,
             options=[o for o in options if not (o.split() and o.split()[0]=="6")]+[OPTION])
    d.update(enabled=enabled,interface_name=IFACE)
    d.setdefault("dhcpv6",{}).update(range_start="",ra_slaac_only=False,ra_allow_slaac=False)
    return cfg

def config_ok(path, enabled):
    c=load_yaml(path)
    check(c["http"]["address"]==OPS+":3380" and c["dns"]["bind_hosts"]==[OPS], "Ops listener settings differ")
    check(c["dns"]["port"]==53 and c["dhcp"]["enabled"] is enabled, "Unexpected DNS/DHCP state")
    d=c["dhcp"]; v=d["dhcpv4"]
    check(d["interface_name"]==IFACE and v["range_start"]==FIRST and v["range_end"]==LAST and
          v["gateway_ip"]==GW and v["subnet_mask"]=="255.255.255.0" and v["lease_duration"]==86400,
          "DHCP network settings differ")
    check([o for o in v.get("options",[]) if o.split() and o.split()[0]=="6"]==[OPTION],
          "DHCP option 6 not exactly the intended two resolvers")
    check(not d.get("dhcpv6",{}).get("range_start") and not d.get("dhcpv6",{}).get("ra_slaac_only") and
          not d.get("dhcpv6",{}).get("ra_allow_slaac"), "Unexpected DHCPv6/RA configuration")

def dns_checks():
    for server in (OPS,G3):
        for tcp in (False,True):
            for host,expected in (("example.org",None),(OH,OPS),(GH,G3)):
                args=["dig",f"@{server}",host,"A","+short","+time=3","+tries=1"]
                if tcp: args.append("+tcp")
                result=run(*args).splitlines()
                check(expected in result if expected else any(isv4(x) for x in result),
                      f"{server} DNS {'TCP' if tcp else 'UDP'} failed for {host}")
        f=api(OH if server==OPS else GH,"filtering/check_host?name=doubleclick.net")
        check(f.get("reason")=="FilteredBlackList",f"{server} filter probe did not block")
    check(not dhcp(GH)["enabled"], "G3 DHCP is enabled")
    say("PASS","Both resolvers: public and friendly DNS TCP/UDP, authenticated HTTPS, filtering; G3 DHCP off")

def isv4(x):
    try: return ip.ip_address(x).version==4
    except ValueError: return False

# Minimal wire-level DHCP DISCOVER (no REQUEST or ACK; no client network configuration).
def checksum(b):
    if len(b)%2: b+=b"\0"
    s=sum(struct.unpack("!%dH"%(len(b)//2),b))
    while s>>16: s=(s&65535)+(s>>16)
    return (~s)&65535

def parse_offer(frame, xid, mac):
    if len(frame)<14+20+8+240 or frame[12:14]!=b"\x08\x00": return None
    off=14+(frame[14]&15)*4
    if frame[23]!=17 or len(frame)<off+8+240: return None
    if struct.unpack("!HH",frame[off:off+4])!=(67,68): return None
    b=frame[off+8:]
    if b[0]!=2 or struct.unpack("!I",b[4:8])[0]!=xid or b[28:34]!=mac or b[236:240]!=b"\x63\x82\x53\x63": return None
    values={}; i=240
    while i<len(b):
        n=b[i]; i+=1
        if n==0: continue
        if n==255: break
        if i>=len(b): return None
        k=b[i]; i+=1
        if i+k>len(b): return None
        values.setdefault(n,[]).append(b[i:i+k]); i+=k
    if values.get(53)!=[b"\x02"]: return None
    def ips(n):
        chunks=values.get(n,[])
        return [socket.inet_ntoa(v[i:i+4]) for v in chunks for i in range(0,len(v),4)] if all(len(v)%4==0 for v in chunks) else []
    l=values.get(51,[])
    return dict(server=ips(54),address=socket.inet_ntoa(b[16:20]),dns=ips(6),
                dns_options=len(values.get(6,[])),router=ips(3),mask=ips(1),
                lease=struct.unpack("!I",l[0])[0] if len(l)==1 and len(l[0])==4 else None)

def probe(iface, seconds=6):
    xid=secrets.randbits(32)
    mac=b"\x02"+secrets.token_bytes(5)
    boot=struct.pack("!BBBBIHH4s4s4s4s16s64s128s",1,1,6,0,xid,0,0x8000,
                     b"\0"*4,b"\0"*4,b"\0"*4,b"\0"*4,mac+b"\0"*10,b"\0"*64,b"\0"*128)
    data=(boot+b"\x63\x82\x53\x63"+bytes([53,1,1,61,7,1])+mac+bytes([55,6,1,3,6,51,54,58,255])).ljust(300,b"\0")
    udp=struct.pack("!HHHH",68,67,8+len(data),0)+data
    hdr=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),0,0,64,17,0,b"\0"*4,b"\xff"*4)
    hdr=hdr[:10]+struct.pack("!H",checksum(hdr))+hdr[12:]
    frame=b"\xff"*6+mac+b"\x08\x00"+hdr+udp
    out=[]
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as s:
        s.bind((iface,0))
        idx=socket.if_nametoindex(iface)
        # Receive broadcasts and unicast offers addressed to the transient test MAC.
        s.setsockopt(263,1,struct.pack("IHH8s",idx,1,0,b""))
        s.send(frame)
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            s.settimeout(max(.05,deadline-time.monotonic()))
            try: p=s.recv(65535)
            except socket.timeout: break
            a=parse_offer(p,xid,mac)
            if a and a not in out: out.append(a)
    return out

def valid_offer(offers):
    check(offers and all(x["server"]==[OPS] and x["dns"]==[OPS,G3] and
          x["dns_options"]==1 and x["router"]==[GW] and x["mask"]==["255.255.255.0"] and
          x["lease"]==86400 and ip.ip_address(FIRST)<=ip.ip_address(x["address"])<=ip.ip_address(LAST)
          for x in offers),"DHCP offer missing or incorrect (server, pool, mask, gateway, DNS option 6, lease)")
    say("PASS","Wire DHCP offer: sole expected server, one option 6 with both DNS IPs, /24, gateway and 86400s lease")

def isolated_test(cfg, directory, work):
    # Network namespace pair; neither veth endpoint is attached to the household LAN.
    suffix=secrets.token_hex(3); name="picaro-dhcp-test-"+suffix
    ns="pd-"+suffix; va="pda"+suffix; vb="pdb"+suffix
    t=directory/("isolated-"+suffix); t.mkdir(mode=0o700)
    (t/"conf").mkdir(); (t/"work").mkdir()
    if (work/"data/filters").is_dir():
        (t/"work/data").mkdir()
        shutil.copytree(work/"data/filters",t/"work/data/filters")
    y=t/"conf/AdGuardHome.yaml"
    import yaml
    y.write_text(yaml.safe_dump(render(cfg,True),sort_keys=False)); y.chmod(0o600)
    try:
        docker("run","-d","--name",name,"--network","none","--restart","no",
               "-v",str(t/"conf")+":/opt/adguardhome/conf",
               "-v",str(t/"work")+":/opt/adguardhome/work",
               "--entrypoint","/bin/sh",IMAGE,"-c",
               'while [ ! -e /opt/adguardhome/conf/start ]; do sleep 1; done; exec /opt/adguardhome/AdGuardHome -c /opt/adguardhome/conf/AdGuardHome.yaml -w /opt/adguardhome/work',timeout=45)
        pid=str(inspect(name)["State"]["Pid"])
        check(int(pid)>0,"Isolated test container not running")
        run("ip","netns","add",ns); run("ip","link","add",va,"type","veth","peer","name",vb)
        run("ip","link","set",va,"netns",pid)
        run("ip","link","set",vb,"netns",ns)
        def server(*args): return run("nsenter","-t",pid,"-n","ip",*args)
        server("link","set",va,"name",IFACE)
        server("addr","add",OPS+"/24","dev",IFACE); server("link","set",IFACE,"up")
        run("ip","-n",ns,"link","set","lo","up"); run("ip","-n",ns,"link","set",vb,"up")
        (t/"conf/start").touch()
        # Raw DHCP implementations may not expose UDP 67; rely on actual offer.
        offers=[]
        for attempt in range(5):
            time.sleep(5)
            check(inspect(name)["State"]["Running"],"Isolated AdGuard failed to start")
            offers=json.loads(run("ip","netns","exec",ns,sys.executable,str(P.Path(__file__).resolve()),"_probe",vb,timeout=15))
            if offers: break
        valid_offer(offers)
        say("PASS","Isolated same-image DHCP configuration test; no household DHCP packets")
    finally:
        docker("rm","-f",name,ok=False)
        run("ip","netns","del",ns,ok=False)
        run("ip","link","del",va,ok=False)
        shutil.rmtree(t,ignore_errors=True)

class Arcane:
    """Use only routes and PATCH properties present in the live OpenAPI schema."""
    def __init__(self,key):
        self.h={"X-Api-Key":key}
        self.spec=self.call("/api/openapi.json")
        check(isinstance(self.spec.get("paths"),dict),"Arcane OpenAPI not available")
        self.paths=self.spec["paths"]
        self.agent=None; self.syncs={}; self.projectid=None
        agents=self.records(self.call(self.route("get","/api/agents")[0]))
        candidates=[x for x in agents if str(x.get("name","")).lower() in ("homelab-ops","homelab-pi") and x.get("id")]
        check(len(candidates)==1,"Could not uniquely identify Ops agent from Arcane API")
        self.agent=str(candidates[0]["id"])
        self.base="/api/agents/"+urllib.parse.quote(self.agent,safe="")
        t="/api/agents/{id}/gitops/syncs"
        p,_=self.route("get",t)
        rows=self.records(self.call(self.expand(p)))
        for name in (PROJECT,SYNC):
            a=[x for x in rows if x.get("projectName")==name or x.get("name")==name or x.get("syncName")==name]
            check(len(a)==1 and a[0].get("id"),f"Could not uniquely identify Git Sync for {name}")
            self.syncs[name]=str(a[0]["id"])
        p,_=self.route("get","/api/agents/{id}/projects")
        projects=self.records(self.call(self.expand(p)))
        pp=[x for x in projects if x.get("name")==PROJECT and x.get("id")]
        check(len(pp)==1,"Arcane project could not be uniquely identified")
        self.projectid=str(pp[0]["id"])
    def call(self,p,method="GET",body=None,timeout=30,raw=False):
        return https(AH,G3,p,method,body,self.h,timeout,raw)
    @staticmethod
    def records(x):
        # Arcane list responses may be paginated or wrapped in data/items.
        if isinstance(x,list): return [a for a in x if isinstance(a,dict)]
        if isinstance(x,dict):
            for k in ("data","items","results","agents","projects","syncs"):
                if k in x:
                    r=Arcane.records(x[k])
                    if r: return r
        return []
    @staticmethod
    def obj(x):
        if isinstance(x,dict) and isinstance(x.get("data"),dict): return x["data"]
        return x
    def route(self,m,template):
        normalized=re.sub(r"\{[^}]+\}","{}",template)
        for k,v in self.paths.items():
            if re.sub(r"\{[^}]+\}","{}",k)==normalized and m in v: return k,v[m]
        raise Stop("Installed Arcane API does not advertise required operation")
    def expand(self,p,*ids):
        vals=iter([self.agent,*ids])
        return re.sub(r"\{[^}]+\}",lambda _:urllib.parse.quote(next(vals),safe=""),p)
    def props(self,s):
        if "$ref" in s:
            t=self.spec
            for part in s["$ref"].removeprefix("#/").split("/"): t=t[part]
            return self.props(t)
        out=dict(s.get("properties",{}))
        for sub in s.get("allOf",[]): out.update(self.props(sub))
        return out
    def settings(self,name):
        p,_=self.route("get","/api/agents/{id}/gitops/syncs/{syncId}")
        return self.obj(self.call(self.expand(p,self.syncs[name])))
    def patch(self,name,values):
        p,o=self.route("patch","/api/agents/{id}/gitops/syncs/{syncId}")
        schema=o.get("requestBody",{}).get("content",{}).get("application/json",{}).get("schema",{})
        check(set(values)<=set(self.props(schema)),"Arcane PATCH fields not confirmed by installed schema")
        self.call(self.expand(p,self.syncs[name]),"PATCH",values)
        actual=self.settings(name)
        check(all(actual.get(k)==v for k,v in values.items()),"Arcane did not confirm requested settings")
    def sync_now(self):
        p,o=self.route("post","/api/agents/{id}/gitops/syncs/{syncId}")
        check(any(x.get("name")=="action" for x in o.get("parameters",[])),"Arcane Sync Now query not confirmed")
        self.call(self.expand(p,self.syncs[PROJECT])+"?action=sync","POST",timeout=120)
    def deploy(self):
        p,o=self.route("post","/api/agents/{id}/projects/{projectId}/deploy")
        check(any(x.get("name")=="action" for x in o.get("parameters",[])),"Arcane deploy query not confirmed")
        self.call(self.expand(p,self.projectid)+"?action=up","POST",timeout=180,raw="stream")
    def snapshot(self):
        snap={}
        for n in (PROJECT,SYNC):
            x=self.settings(n)
            check(x.get("branch")=="main" and x.get("mode","deploy")=="deploy", "Unexpected Git Sync branch or mode")
            check(isinstance(x.get("autoSync"),bool),"Arcane auto-sync state unknown")
            check(x.get("redeployPolicy") in ("never","always","running"),"Arcane redeploy policy unknown")
            snap[n]={k:x[k] for k in ("autoSync","redeployPolicy","composePath") if k in x}
        check(snap[PROJECT].get("composePath") in (OLD,NEW),"Unexpected existing compose path")
        return snap

def arcane_login():
    global AG
    key=getpass.getpass("Arcane API key (Enter for UI fallback): ")
    if key:
        try:
            AG=Arcane(key)
            say("PASS","Installed Arcane API and Ops project/sync identities discovered")
        except Exception:
            AG=None
            say("WARN","Arcane API discovery unavailable; using supported UI, not database edits")
    else: say("WARN","UI fallback selected for Arcane")

def pause():
    if AG:
        try:
            if not S.get("arcane_original"):
                save(arcane_original=AG.snapshot())
            for n in (PROJECT,SYNC):
                AG.patch(n,{"autoSync":False,"redeployPolicy":"never"})
            say("PASS","Both relevant Git Syncs set to files-only and auto-sync off")
        except Exception:
            say("WARN","Arcane automatic pause incomplete; verify both Git Sync settings manually")
            gate("Arcane → Git Syncs → homelab-ops: record original settings; disable Auto Sync and set Redeploy Policy Never for adguard-home-ops and adguardhome-sync.","PAUSED")
    else:
        gate("Arcane → Git Syncs → homelab-ops: record original settings; disable Auto Sync and set Redeploy Policy Never for adguard-home-ops and adguardhome-sync.","PAUSED")
    gate("Ensure no Git Sync is in progress; pause any auto-update/auto-heal or webhook that could recreate either container. Leave Traefik, agent and G3 running.","READY")

def resume_arcane(new=True):
    original=S.get("arcane_original",{})
    if AG and original:
        try:
            for n,x in original.items():
                v={k:x[k] for k in ("autoSync","redeployPolicy")}
                if n==PROJECT and not new: v["composePath"]=OLD
                AG.patch(n,v)
            say("PASS","Original Git Sync automation policies restored")
            return
        except Exception: pass
    gate("Restore the two Git Sync automation settings you recorded; keep Ops path "+(NEW if new else OLD)+". Restore only the paused auto-heal/update/webhook settings.","RESTORED")

def update_web_variable(compose):
    # The existing variable is globally agent-scoped. Avoid overwriting its
    # scope or unrelated project env content through an unverified API shape.
    glob=compose.parent.parent/".env.global"
    local=compose.parent/".env"
    def value(path):
        if not path.is_file(): return None
        for line in path.read_text().splitlines():
            if line.startswith("ADGUARD_WEB_BIND_IP="): return line.split("=",1)[1].strip().strip("'").strip('"')
        return None
    if (value(local) or value(glob))==OPS: return
    # Try a proven, narrowly scoped variable edit only if the live object
    # explicitly names exactly this agent and has no secret/provider semantics.
    if AG:
        try:
            p,_=AG.route("get","/api/variables")
            rows=AG.records(AG.call(p))
            matches=[r for r in rows if (r.get("key") or r.get("name"))=="ADGUARD_WEB_BIND_IP"
                     and r.get("agentIds")==[AG.agent] and r.get("secret") is False
                     and r.get("value")=="127.0.0.1" and r.get("id")
                     and not r.get("providerId")]
            check(len(matches)==1 and value(local) is None,"Variable scope not confirmed")
            p,o=AG.route("patch","/api/variables/{id}")
            props=AG.props(o.get("requestBody",{}).get("content",{}).get("application/json",{}).get("schema",{}))
            check("value" in props,"Variable update schema not confirmed")
            save(web_variable_id=str(matches[0]["id"]),web_variable_old="127.0.0.1")
            path=re.sub(r"\{[^}]+\}",urllib.parse.quote(str(matches[0]["id"]),safe=""),p)
            AG.call(path,"PATCH",{"value":OPS})
            waitfor(lambda:(value(local) or value(glob))==OPS,45,"Ops bind variable received")
            return
        except Exception:
            say("WARN","Automatic variable change not confirmed; check the existing variable in Arcane")
    gate("Arcane → Variables: edit only the existing Ops-scoped ADGUARD_WEB_BIND_IP to 192.168.1.172 (not G3; injection remains off). If a project .env overrides it, update that same key there.","VARIABLE")
    waitfor(lambda:(value(local) or value(glob))==OPS,45,"Ops web bind variable received")

def sync_path(compose,new=True):
    target=NEW if new else OLD
    if AG:
        try:
            AG.patch(PROJECT,{"composePath":target,"autoSync":False,"redeployPolicy":"never"})
            AG.sync_now()
        except Exception:
            say("WARN","API path/sync not confirmed; use Arcane UI")
            gate(f"Edit the existing Ops Git Sync path to {target}, keep main / current project, files-only; click Sync Now.","SYNCED")
    else:
        gate(f"Edit the existing Ops Git Sync path to {target}, keep main / current project, files-only; click Sync Now.","SYNCED")
    def matches():
        c=load_yaml(compose)
        return (c["services"]["adguard-home"].get("network_mode")=="host")==new
    waitfor(matches,90,"Correct Compose definition pulled to existing Arcane project")
    if new:
        check(not any((compose.parent/x).exists() for x in ("compose.override.yaml","compose.override.yml","docker-compose.override.yml","docker-compose.override.yaml")), "Unexpected Compose override; review before deployment")
        raw=compose.read_bytes()
        # Git's blob hash also covers line endings. Semantic differences are not accepted.
        check(hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==BLOB,
              "Pulled Compose differs from reviewed main blob; review before deploying")

def deploy():
    if AG:
        try: AG.deploy(); return
        except Exception: say("WARN","Arcane deployment not confirmed; inspect project before retrying")
    gate("In Arcane homelab-ops → Projects → adguard-home-ops, Deploy the EXISTING project. Do not create a second project. Wait for completion.","DEPLOYED")

def bridge_ok(a):
    return a["HostConfig"]["NetworkMode"]!="host"

def port_check():
    check(not run("ss","-lunH","sport = :67"), "UDP 67 already occupied on Ops")
    check(not remote("ss -lunH 'sport = :67'"), "UDP 67 already occupied on G3")
    check(not docker("ps","--filter","name=kea","--format","{{.Names}}"),"Kea running on Ops")
    check(not remote("docker ps --filter name=kea --format '{{.Names}}'"),"Kea running on G3")

def firewall():
    # Only protect new host listeners; never flush or reload other rules.
    inc=P.Path("/etc/nftables.d/picaro-adguard.nft")
    main=P.Path("/etc/nftables.conf")
    check(run("systemctl","is-active","nftables")=="active" and run("systemctl","is-enabled","nftables")=="enabled",
          "Persistent nftables service not confirmed")
    check(not re.search(r"(?m)^\s*flush\s+ruleset",main.read_text()),"Existing nftables config globally flushes rules; review manually")
    check(not run("systemctl","show","nftables","-p","ExecStop","--value").strip(),
          "nftables ExecStop is not empty; cannot safely modify persistence")
    n=json.loads(docker("network","inspect","proxynet"))[0]
    b=n["Options"].get("com.docker.network.bridge.name","br-"+n["Id"][:12])
    nets=[x["Subnet"] for x in n["IPAM"]["Config"] if ip.ip_network(x["Subnet"]).version==4]
    check(len(nets)==1 and re.fullmatch(r"[a-zA-Z0-9_.-]+",b) and P.Path("/sys/class/net",b).exists(),"Unexpected Traefik bridge")
    line='include "/etc/nftables.d/picaro-adguard.nft"'
    content=f"""table inet picaro_adguard {{
 chain input {{
  type filter hook input priority -15; policy accept;
  iifname "lo" ip daddr {OPS} accept
  iifname "{IFACE}" ip saddr 192.168.1.0/24 ip daddr {OPS} tcp dport {{ 53, 3380 }} accept
  iifname "{IFACE}" ip saddr 192.168.1.0/24 ip daddr {OPS} udp dport 53 accept
  iifname "{b}" ip saddr {nets[0]} ip daddr {OPS} tcp dport {{ 53, 3380 }} accept
  iifname "{b}" ip saddr {nets[0]} ip daddr {OPS} udp dport 53 accept
  iifname "tailscale0" ip daddr {OPS} tcp dport 53 accept
  iifname "tailscale0" ip daddr {OPS} udp dport 53 accept
  ip daddr {OPS} tcp dport {{ 53, 3380 }} drop
  ip daddr {OPS} udp dport 53 drop
  meta nfproto ipv4 iifname != "{IFACE}" udp dport 67 drop
 }}
}}
"""
    check(not inc.exists() and run("nft","list","table","inet","picaro_adguard",ok=False).returncode!=0,
          "Dedicated firewall table or config exists; inspect before proceeding")
    shutil.copy2(main,P.Path(S["backup"])/"nftables.conf.before")
    inc.parent.mkdir(exist_ok=True)
    inc.write_text(content)
    try:
        run("nft","-c","-f",inc)
        save(firewall_created=True)
        run("nft","-f",inc)
        if line not in main.read_text():
            with main.open("a") as f: f.write("\n"+line+"\n")
        # The included file was syntax-checked and loaded above. Do not
        # re-apply the whole nftables.conf while the table is live: that can
        # attempt to recreate its chains. The include is loaded on next boot.
        check(line in main.read_text(),"nftables include was not persisted")
    except Exception:
        firewall_remove()
        raise
    say("PASS","Dedicated LAN/Traefik/Tailscale DNS/admin listener firewall installed; no global flush")

def firewall_remove():
    if not S.get("firewall_created"): return
    inc=P.Path("/etc/nftables.d/picaro-adguard.nft"); main=P.Path("/etc/nftables.conf")
    line='include "/etc/nftables.d/picaro-adguard.nft"'
    content=main.read_text()
    main.write_text("\n".join(x for x in content.splitlines() if x.strip()!=line)+"\n")
    run("nft","delete","table","inet","picaro_adguard",ok=False)
    inc.unlink(missing_ok=True)
    save(firewall_created=False)

def check_config(conf,work):
    # Config check only (no server listener) with the exact image; use a private copy
    # of config and empty work dir to avoid writing to production data.
    stage=P.Path(S["backup"])/"check-config"
    stage.mkdir(exist_ok=True)
    shutil.copy2(conf/"AdGuardHome.yaml",stage/"AdGuardHome.yaml")
    try:
        docker("run","--rm","--network","host","-v",str(stage)+":/opt/adguardhome/conf",
               "--entrypoint","/opt/adguardhome/AdGuardHome",IMAGE,
               "--check-config","-c","/opt/adguardhome/conf/AdGuardHome.yaml",
               "-w","/opt/adguardhome/work",timeout=60)
    finally: shutil.rmtree(stage,ignore_errors=True)

def restore_rollback():
    # Use the current configuration, preserving work data acquired in the interim.
    check(S.get("backup"),"No migration backup exists")
    check(not S.get("cutover_started"),"DHCP cutover was attempted. Use disable first; do not restore old host mode during active DHCP.")
    b=P.Path(S["backup"])
    conf,work,compose=(P.Path(S[k]) for k in ("conf","work","compose"))
    check(conf.is_dir() and work.is_dir() and compose.parent.name==PROJECT,"Saved recovery paths do not exist")
    pause()
    docker("stop",SYNC,ok=False)
    docker("stop","adguard-home",timeout=45,ok=False)
    state=docker("inspect","--format","{{.State.Running}}","adguard-home",ok=False)
    check(state.returncode!=0 or state.stdout.strip()=="false","Ops AdGuard failed to stop")
    shutil.copy2(b/"original.yaml",conf/"AdGuardHome.yaml")
    if S.get("web_variable_id") and AG:
        try:
            p,o=AG.route("patch","/api/variables/{id}")
            AG.call(re.sub(r"\{[^}]+\}",urllib.parse.quote(S["web_variable_id"],safe=""),p),"PATCH",{"value":S["web_variable_old"]})
        except Exception: say("WARN","Restore bind variable in Arcane manually")
    gate("Restore Ops ADGUARD_WEB_BIND_IP to its previous value (127.0.0.1 in recorded configuration), remove only any migration-created override; leave G3 unchanged.","VARIABLE")
    sync_path(compose,False)
    deploy()
    waitfor(lambda:healthy("adguard-home") and bridge_ok(inspect("adguard-home")),180,"Original Ops bridge container healthy")
    dns_checks()
    firewall_remove()
    docker("start",SYNC,timeout=30)
    resume_arcane(False)
    save(phase="rolled_back")
    say("PASS","Host migration rolled back. Router DHCP must remain enabled.")

def preflight():
    check(socket.gethostname() in ("homelab-pi","homelab-ops"),"Run on Raspberry Pi Ops only")
    check(P.Path("/sys/class/net/eth0/address").read_text().strip()==MAC,"Wrong Ethernet MAC")
    data=json.loads(run("ip","-j","-4","addr","show","dev",IFACE))
    check(any(x["local"]==OPS and x["prefixlen"]==24 and not x.get("dynamic") for x in data[0]["addr_info"]),"Ops static Ethernet IP not confirmed")
    check(GW in run("ip","-4","route","show","default","dev",IFACE),"Ops gateway mismatch")
    check("192.168.1.172" not in run("ip","-4","addr","show","dev","wlan0"),"Wi-Fi still owns .172")
    check("192.168.1.187/24" in remote("ip -br -4 a show dev enp3s0"),"G3 LAN address mismatch")
    check(not dhcp(GH)["enabled"],"G3 DHCP enabled")
    check(healthy("traefik") and healthy("arcane-agent"),"Traefik or Arcane agent not healthy")
    if shutil.which("tailscale"):
        local_ts=run("tailscale","ip","-4",ok=False)
        g3_ts=remote("tailscale ip -4")
        check(local_ts.returncode==0 and local_ts.stdout.strip()=="100.93.19.23" and g3_ts=="100.67.163.31","Tailscale host identities changed")
        pong=run("ping","-c","1","-W","3","100.67.163.31",ok=False)
        say("PASS" if pong.returncode==0 else "WARN","Tailscale host identities verified; Ops-to-G3 ICMP "+("reachable" if pong.returncode==0 else "not verified"))
    say("PASS","Targeted Ethernet/SSH/Arcane/G3 preflight")
    check(inspect("adguard-home")["Config"]["Image"] in (IMAGE,"adguard/adguardhome:v1.0.0"),"Unexpected AdGuard image version")
    check(api(OH,"status").get("version")=="v1.0.0","Installed AdGuard version has changed; review before using")
    
def prepare():
    check(S.get("phase") in (None,"rolled_back","testing"),"Existing migration state; run status, stage, cutover or rollback-host instead")
    a,conf,work,compose=files()
    check(bridge_ok(a),"Ops already host-networked; this script will not adopt unknown state")
    check(not dhcp()["enabled"],"Ops DHCP already enabled")
    check(not dhcp().get("static_leases") and not dhcp().get("leases"),"Existing AdGuard DHCP records found; review before migration")
    port_check()
    dns_checks()
    gate("Confirm no new fixed allocations since the previous router table, no manually configured/static devices in .64–.171, no router port-forwards for 53/67/3380, and a working local console/browser for recovery. AT&T DHCP stays ON.","PREPARE")
    # Positive control: discover AT&T before making changes.
    offers=probe(IFACE)
    check(offers and all(o["server"]==[GW] for o in offers),"Cannot positively identify AT&T as sole household DHCP responder")
    say("PASS","AT&T responded to DHCP DISCOVER before migration")
    path=conf/"AdGuardHome.yaml"
    cfg=load_yaml(path)
    candidate=render(cfg)
    docker("image","inspect",IMAGE)  # exact reviewed digest must be available
    b=ROOT/dt.datetime.now().strftime("backup-%Y%m%d-%H%M%S")
    b.mkdir(mode=0o700)
    shutil.copy2(path,b/"original.yaml")
    shutil.copytree(compose.parent,b/"arcane-project",symlinks=True)
    save(backup=str(b),phase="testing",cutover_started=False,arcane_original={},
         conf=str(conf),work=str(work),compose=str(compose),firewall_created=False,web_variable_id=None)
    say("PASS","Existing project files and YAML backed up privately")
    # G3 stays online; only capture its config, not an inconsistent live work archive.
    remote('umask 077; d=$(mktemp -d "$HOME/.adguard-migration-XXXXXXXX"); docker cp adguard-home:/opt/adguardhome/conf/AdGuardHome.yaml "$d/AdGuardHome.yaml" && chmod 600 "$d/AdGuardHome.yaml"',timeout=45)
    say("PASS","Protected G3 live configuration snapshot created; G3 DNS not stopped")
    isolated_test(candidate,b,work)
    arcane_login()
    pause()
    save(phase="migrating")
    try:
        update_web_variable(compose)
        # Pause only sync and Ops AdGuard; G3 continues serving DNS.
        docker("stop",SYNC,timeout=45)
        docker("stop","adguard-home",timeout=45)
        check(not inspect("adguard-home")["State"]["Running"],"Ops AdGuard still running")
        # Application-consistent data backup (no media files touched).
        run("tar","-czf",b/"adguard-conf-work.tar.gz","-C",conf.parent,conf.name,
            "-C",work.parent,work.name,timeout=300)
        shutil.copy2(path,b/"original.yaml") # final stopped copy
        write_yaml(path,render(load_yaml(path)))
        config_ok(path,False)
        check_config(conf,work)
        firewall()
        sync_path(compose)
        deploy()
        waitfor(lambda:healthy("adguard-home") and inspect("adguard-home")["HostConfig"]["NetworkMode"]=="host",360,"Ops host-network container healthy")
        a2,conf2,work2,c2=files()
        check((conf2,work2)==(conf,work) and a2["Config"]["Labels"].get("traefik.http.services.adguard-home.loadbalancer.server.url")==f"http://{OPS}:3380","New deployment mounts or Traefik target differ")
        config_ok(path,False)
        check(not dhcp()["enabled"],"Unexpected DHCP enabled after deployment")
        dns_checks()
        docker("start",SYNC,timeout=45)
        sync_check()
        config_ok(path,False)
        dns_checks()
        resume_arcane()
        save(phase="prepared")
        say("PASS","Host networking migrated; DHCP configured but OFF; router unchanged")
    except BaseException:
        say("FAIL","Preparation incomplete. G3 unchanged. Run rollback-host to restore Ops (router DHCP must remain ON).")
        raise

def sync_check():
    started=inspect(SYNC)["State"]["StartedAt"]
    def done():
        if not healthy(SYNC): return False
        # Docker logs INFO is often stderr, capture both without displaying it.
        p=run("docker","logs","--since",started,SYNC,ok=False)
        events=[x for x in (p.stdout+"\n"+p.stderr).splitlines() if "Sync done" in x or "ERROR" in x]
        if not events: return False
        # Last success must follow the latest error regardless of stream ordering;
        # log timestamps in this version sort lexically.
        return "Sync done" in sorted(events)[-1]
    try:
        waitfor(done,60,"AdGuard Home Sync successful after start")
    except Stop:
        # A route may not yet have registered when the origin restarted.
        dns_checks()
        docker("restart",SYNC,timeout=45)
        started=inspect(SYNC)["State"]["StartedAt"]
        waitfor(done,90,"AdGuard Home Sync retry successful")
    say("PASS","Sync excludes DHCP and static leases")

def stage():
    check(S.get("phase") in ("prepared","staged"),"Complete prepare first")
    check(not dhcp()["enabled"] and not dhcp(GH)["enabled"],"AdGuard DHCP not disabled")
    if S.get("phase")=="staged":
        remaining=max(0, S["not_before"]-time.time())
        say("INFO",f"Existing lease drain time remaining: {remaining/3600:.1f} hours. Router still on.")
        return
    gate("Temporary router pool .188–.248 has 61 slots. The recovered Ring entry at .249 is deliberately excluded. Proceed only if peak simultaneous DHCP clients plus a 20-address buffer fit and no other static devices/reservations exist in .188–.248. Otherwise stop.","CAPACITY")
    gate("AT&T http://192.168.1.254/cgi-bin/dhcpserver.ha → Home Network → Subnets & DHCP. Leave DHCP Server Enable ON. Change start to 192.168.1.188, end 192.168.1.248, lease 10 minutes. Keep gateway/subnet/Wi-Fi unchanged. Save. Verify new pool in router UI, and that no .64–.171 leases can be renewed under the new range. If firmware does not guarantee this, wait for an authoritative lease audit.","STAGED")
    offers=probe(IFACE)
    check(offers and all(x["server"]==[GW] and ip.ip_address(STAGE_FIRST)<=ip.ip_address(x["address"])<=ip.ip_address(STAGE_LAST) for x in offers),"Router did not offer an address in the staging pool")
    save(phase="staged",not_before=time.time()+24*3600+600)
    say("PASS","Router positive-control offer in staging range. Recorded conservative 24h 10m drain deadline.")
    say("WARN","Do not cut over until deadline AND confirm no unexpired old leases/reservations in .64–.171. Offline entries alone do not establish expiry.")

def stop_dhcp():
    # File-based disable preserves custom option 6 and DHCP lease database.
    a,conf,work,compose=files()
    path=conf/"AdGuardHome.yaml"
    docker("stop","adguard-home",timeout=40,ok=False)
    check(not inspect("adguard-home")["State"]["Running"],"Cannot confirm AdGuard stopped; do NOT enable router DHCP")
    c=load_yaml(path); c["dhcp"]["enabled"]=False
    write_yaml(path,c)
    docker("start","adguard-home",timeout=40)
    waitfor(lambda:healthy("adguard-home") and not dhcp()["enabled"],360,"Ops DNS restored; DHCP OFF")
    check(not run("ss","-lunH","sport = :67"),"Port 67 still occupied; do not reenable router")
    save(phase="dhcp_disabled")
    say("PASS","Pi DHCP disabled; secure rollback point reached. AdGuard data/leases preserved.")
    say("WARN","For rollback enable ONLY router DHCP using disjoint staging pool .188–.248; do NOT immediately expand into Pi-issued .64–.171 leases. If 61 slots cannot serve household, stop for reviewed reconciliation.")

def cutover():
    check(S.get("phase")=="staged","Run prepare, then stage, and wait for lease reconciliation")
    check(time.time()>=S["not_before"],"Conservative old-lease drain interval has not elapsed")
    a,conf,work,compose=files()
    path=conf/"AdGuardHome.yaml"
    config_ok(path,False)
    check(a["HostConfig"]["NetworkMode"]=="host","Ops not in host network")
    check(not dhcp()["enabled"] and not dhcp(GH)["enabled"],"DHCP already enabled")
    dns_checks(); port_check()
    gate("Verify AT&T still has staged pool .188–.248. Confirm authoritative evidence: no valid .64–.171 leases (including offline), no new fixed/static IPs in it, and no out-of-pool renewals since staging. A ping/ARP scan and router Status=off are NOT proof. If router cannot establish this, STOP and use a reviewed lease reconciliation plan.","LEASES_CLEAR")
    offers=probe(IFACE)
    check(offers and all(x["server"]==[GW] for x in offers),"AT&T DHCP positive control failed")
    arcane_login()
    if AG: save(arcane_original=AG.snapshot())
    pause()
    # Keep both DNS servers available while verifying router is disabled.
    try:
        gate("On AT&T http://192.168.1.254/cgi-bin/dhcpserver.ha set DHCP Server Enable OFF; Save; reload UI and confirm OFF. Do not change IPv6, Wi-Fi, gateway, or subnet.","ROUTER_OFF")
        for _ in range(3):
            check(not probe(IFACE),"Unexpected DHCP offer; Pi remains disabled. Do not continue.")
        say("PASS","Three DHCP DISCOVER probes after router disable returned no offers (not absolute proof)")
        port_check()
    except BaseException:
        say("WARN","Pi DHCP was NOT enabled. Check router UI. Restore staged router DHCP only after confirming no competing DHCP server. Restore paused automation with resume.")
        raise
    save(cutover_started=True,phase="enabling")
    try:
        # API could hide/replace custom option 6; edit stopped YAML, then restart same container.
        docker("stop",SYNC,timeout=45)
        docker("stop","adguard-home",timeout=45)
        c=load_yaml(path); c["dhcp"]["enabled"]=True; write_yaml(path,c)
        config_ok(path,True)
        docker("start","adguard-home",timeout=45)
        waitfor(lambda:healthy("adguard-home") and dhcp()["enabled"],360,"Ops DHCP and DNS running")
        valid_offer(probe(IFACE))
        dns_checks()
        # Restart persistence, while the short outage is still controlled.
        docker("restart","adguard-home",timeout=60)
        waitfor(lambda:healthy("adguard-home") and dhcp()["enabled"],360,"DHCP survived Ops AdGuard restart")
        config_ok(path,True); valid_offer(probe(IFACE))
        d=dhcp()
        check(d.get("interface_name")==IFACE and d.get("v4",{}).get("gateway_ip")==GW,"Live DHCP API disagrees with intended interface/gateway")
        docker("start",SYNC,timeout=45); sync_check()
        config_ok(path,True); dns_checks()
        resume_arcane()
        save(phase="cutover_complete")
        say("PASS","IPv4 DHCP cutover and server-side acceptance complete")
        say("WARN","Client DHCP ACK/lease, IPv6 DNS bypass, remote Tailscale and Arcane UI status require client verification")
    except BaseException:
        say("FAIL","Cutover validation failed; disabling Ops DHCP before router recovery.")
        try:
            stop_dhcp()
            docker("start",SYNC,ok=False)
            resume_arcane()
        except BaseException:
            # Fail closed if restoration cannot be verified; locally stop the DHCP container.
            docker("stop","adguard-home",timeout=45,ok=False)
            say("FAIL","Ops AdGuard stopped as a recovery precaution; verify UDP 67 absent before router ON.")
        raise

def status():
    say("INFO","Phase: "+S.get("phase","not started"))
    if S.get("not_before"):
        say("INFO","Earliest cutover: "+dt.datetime.fromtimestamp(S["not_before"]).astimezone().isoformat())
    say("INFO","Pool .64–.171: 108 addresses; two static servers .172/.187 excluded; gateway .254")
    say("INFO","Pi Ethernet identity: dc:a6:32:68:d5:dc at .172; old Wi-Fi MAC dc:a6:32:68:d5:dd is not the Ethernet identity.")
    say("INFO","Historical allocation table (collision-review evidence, NOT a live lease export):")
    for name,address in HISTORICAL: say("INFO",f"  {name}: {address}")
    say("WARN","No household reservations are imported. Confirm the live router lease/reservation table before staging; recovered entries may be stale. .249 is excluded from the temporary pool.")
    if S.get("phase") in ("prepared","staged","cutover_complete","dhcp_disabled"):
        dns_checks()
        say("INFO","Ops DHCP enabled="+str(dhcp()["enabled"]))
        say("INFO","Sync healthy="+str(healthy(SYNC)))
    say("SKIP","IPv6 RA/RDNSS, Windows ACK, iPhone, TV, remote Tailscale, Jellyfin require separate client-side tests")

def cleanup():
    check(S.get("phase")=="cutover_complete","Cleanup inventory only after successful server-side cutover")
    gate("Confirm Windows/iPhone/TV acceptance complete and you want a read-only Kea retirement inventory. No files will be removed.","ACCEPTED")
    for label,cmd in (("Ops",lambda c:run("bash","-c",c)),("G3",remote)):
        found=cmd("docker ps -a --filter name=kea --format '{{.Names}}'; "
                  "for d in /docker/kea /docker/kea-test /root/kea-ca; do test ! -e \"$d\" || printf '%s\\n' \"$d\"; done; "
                  "true")
        # Do not print private certificates or raw config.
        say("INFO",f"{label}: Kea named candidates count {len(found.splitlines())}; inspect protected directories locally")
    a,conf,work,compose=files()
    roots=compose.parent.parent
    candidates=[x.name for x in roots.iterdir() if x.is_dir() and x.name.startswith("kea")]
    say("INFO","Ops Arcane Kea project names: "+(", ".join(candidates) or "none"))
    env=roots/".env.global"
    say("INFO","Ops KEA_CONFIG_DIR present: "+str(env.exists() and any(x.startswith("KEA_CONFIG_DIR=") for x in env.read_text().splitlines())))
    say("INFO","Ops inet kea_ha table exists: "+str(run("nft","list","table","inet","kea_ha",ok=False).returncode==0))
    say("INFO","Ops root CA/archive candidate exists: "+str(P.Path("/root/kea-ca").exists()))
    say("SKIP","G3 root-only certificates/firewall/Arcane secret inventory requires local sudo; no credentials or raw configs displayed")
    say("SKIP","Kea removal, firewall changes, repository feature branch and merge are not authorized by acceptance alone; archive and review separately")

def gist():
    check(REPORT.exists(),"No report")
    gate("The report contains private LAN architecture but no passwords or tokens. GitHub secret Gists are unlisted, not private. Upload only if you accept that anyone with the link can read it.","UPLOAD")
    # stdin sends only the sanitized summary. User account needs existing gh authentication.
    p=run("sudo","-u",USER,"gh","gist","create","--filename","picaro-dhcp-report.txt","-",data=REPORT.read_text(),timeout=60)
    print(p,flush=True)

def main():
    global S,AUTH
    if len(sys.argv)>2 and sys.argv[1]=="_probe":
        print(json.dumps(probe(sys.argv[2]))); return
    check(os.geteuid()==0,"Run with sudo on the Pi")
    check(socket.gethostname() in ("homelab-pi","homelab-ops"),"Run only on the Raspberry Pi Ops host")
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    check(ROOT.stat().st_uid==0 and ROOT.stat().st_mode & 0o077==0,"Backup directory is not root-private")
    lock=(ROOT/"lock").open("w")
    try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: raise Stop("Another migration process is running")
    S=json.loads(STATE.read_text()) if STATE.exists() else {}
    action=sys.argv[1] if len(sys.argv)>1 else "prepare"
    if action=="gist": gist(); return
    if action=="report":
        check(REPORT.exists(),"No report yet")
        print(REPORT.read_text()); return
    if action=="copy-report":
        check(REPORT.exists(),"No report yet")
        with open("/dev/tty","w") as f: f.write("\033]52;c;"+base64.b64encode(REPORT.read_bytes()).decode()+"\a")
        return
    check(action in ("prepare","prepare-and-stage","stage","cutover","status","disable","rollback-host","cleanup","resume"),"Use prepare, stage, cutover, status, disable, rollback-host, cleanup, resume, report, copy-report or gist")
    for exe in ("docker","ip","dig","ss","nft","ssh","sudo","tar","nsenter"):
        check(shutil.which(exe),"Required tool not installed: "+exe)
    import yaml
    AUTH=ag_auth()
    if action in ("prepare","prepare-and-stage","stage","cutover"): preflight()
    if action=="prepare-and-stage":
        prepare(); stage()
    elif action=="rollback-host": arcane_login(); restore_rollback()
    elif action=="disable":
        gate("Disable Pi DHCP now. Do not enable router until this is verified.","DISABLE")
        stop_dhcp()
    elif action=="resume":
        check(S.get("phase") in ("prepared","staged","cutover_complete","dhcp_disabled","rolled_back"),"Cannot safely resume automation in incomplete host migration")
        arcane_login(); resume_arcane(new=S.get("phase")!="rolled_back")
    else: globals()[action]()
    say("INFO","Sanitized report: "+str(REPORT))
    # Optional OSC52 is deliberately not sent automatically; report can be copied locally.
    
if __name__=="__main__":
    try: main()
    except KeyboardInterrupt:
        say("WARN","Interrupted. Check status; if router is OFF and Pi DHCP not confirmed, use local recovery.")
        sys.exit(130)
    except Stop as exc:
        say("FAIL",str(exc))
        sys.exit(1)
    except Exception as exc:
        # Error messages from external APIs and YAML can contain secrets.
        say("FAIL",f"Unexpected {type(exc).__name__}; no raw response printed. Check status/recovery before retry.")
        sys.exit(1)