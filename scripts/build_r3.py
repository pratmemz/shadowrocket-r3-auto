#!/usr/bin/env python3
"""R3.2. Johnshall sr_cnip.conf only. Compatible with the existing R3 workflow."""
import argparse
import collections
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = "https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_cnip.conf"
SELF = "https://raw.githubusercontent.com/{}/main/sr_cnip_r3_auto.conf"
ORIGINAL_URL = "https://johnshall.github.io/Shadowrocket-ADBlock-Rules-Forever/sr_cnip.conf"
EXPECTED_DNS = "https://dns.alidns.com/dns-query, https://doh.pub/dns-query"
GENERAL_KEYS = {"ipv6", "bypass-system", "skip-proxy", "bypass-tun", "dns-server"}
DNS_TARGETS = (
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
    "223.5.5.5", "223.6.6.6", "119.29.29.29", "119.28.28.28",
    "114.114.114.114", "114.114.115.115", "180.76.76.76",
)
DNS = """# R3.2 | Strict DNS profile. Test your apps before deploying.
# Default and backup DoH use the default proxy. Direct domains and node names have separate DNS.
dns-server = https://dns.google/dns-query#proxy
fallback-dns-server = https://cloudflare-dns.com/dns-query#proxy
direct-dns-server = https://dns.alidns.com/dns-query#no-h3, https://doh.pub/dns-query#no-h3
dns-direct-system = false
proxy-dns-server = https://dns.alidns.com/dns-query#no-h3
# Strict mode can affect service discovery and non-address lookups such as TXT and SRV.
allow-dns-all = false
allow-dns-svcb = false
hijack-dns = {targets}
always-ip-address = false
udp-policy-not-supported-behaviour = REJECT""".format(
    targets=",".join(ip + ":53" for ip in DNS_TARGETS)
)
HEADER = """# R3.2 | Johnshall / Moshel | sr_cnip.conf (no ad filtering)
# https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever
# Local overlay: no pre-resolution for IP rules, Google CN exceptions, no rewriting or MITM.
# Only [General] and [Rule] are emitted. Client and provider behaviour still needs testing."""
BASE = ROOT / "tests/fixtures/original_user.conf"
TAIL = ["GEOIP,CN,DIRECT,no-resolve", "FINAL,PROXY,dns-failed"]
MAX = 1_000_000


class PatchError(ValueError):
    pass


def check(ok, detail):
    if not ok:
        raise PatchError(detail)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    """Stop before following a redirect to any other address."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_url(url):
    check(url == DEFAULT_SOURCE, "Wrong upstream")
    req = urllib.request.Request(url, headers={"User-Agent": "Shadowrocket-R3.2-sync"})
    opener = urllib.request.build_opener(RejectRedirect())
    for attempt in range(3):
        try:
            with opener.open(req, timeout=22) as resp:
                check(resp.geturl() == DEFAULT_SOURCE and resp.status == 200, "Unexpected HTTP response")
                raw = resp.read(MAX + 1)
                check(len(raw) <= MAX, "Upstream too large")
                return raw.decode("utf-8-sig")
        except urllib.error.HTTPError as exc:
            if exc.code not in (408, 429, 500, 502, 503, 504) or attempt == 2:
                raise
        except OSError:
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def split_sections(text):
    check(0 < len(text.encode("utf8")) <= MAX, "Invalid document size")
    sections = {}
    current = None
    for line in text.splitlines():
        t = line.strip()
        if not t or t.startswith(("#", ";", "//")):
            continue
        check(not any(ord(c) < 32 and c != "\t" for c in t), "Control character in config")
        if t.startswith("["):
            check(re.fullmatch(r"\[[A-Za-z ]+\]", t) and t[1:-1] not in sections, "Unexpected or duplicate section")
            current = t[1:-1]
            sections[current] = []
        else:
            check(current is not None, "Unexpected text outside a section")
            sections[current].append(t)
    return sections


def general(rows):
    result = {}
    for row in rows:
        key, sep, value = row.partition("=")
        key = key.strip()
        check(sep and key not in result and re.fullmatch("[a-z0-9-]+",key), "Unexpected or duplicate General key")
        result[key] = value.strip()
    return result


def domain_name(name):
    labels = name.split(".")
    check(len(name) <= 253 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in labels), "Invalid domain")


def parsed(row, policy):
    # Only emit known grammar. Do not pass untrusted comments through.
    fields = [v.strip() for v in re.split(r"\s+(?:#|//)",row,1)[0].split(",")]
    check(len(fields) in (3,4) and fields[2].upper()==policy, "Unexpected route policy")
    kind, name = fields[0].upper(), fields[1].lower()
    if kind == "IP-CIDR":
        check(len(fields)==3 or fields[3].lower()=="no-resolve", "Invalid IP flag")
        check("/" in name, "Expected a CIDR prefix")
        net = ipaddress.ip_network(name, strict=True)
        check(net.prefixlen >= (8 if net.version==4 else 16), "Network too broad")
        return f"IP-CIDR,{net},{policy},no-resolve"
    check(len(fields)==3 and kind in ("DOMAIN-SUFFIX","DOMAIN","DOMAIN-KEYWORD"),"Unsupported rule")
    if name!="中国" or policy!="DIRECT":
        domain_name(name)
    if kind=="DOMAIN-KEYWORD":
        check(name in ("aws","amazon"), "New broad keyword requires review")
    elif kind=="DOMAIN-SUFFIX":
        check("." in name or (policy=="DIRECT" and name in ("cn","中国","xn--fiqs8s","xn--fiqz9s")), "New top-level domain requires review")
    return f"{kind},{name},{policy}"


def upstream(text):
    sec = split_sections(text)
    check(list(sec)==["General","Rule","URL Rewrite","MITM"], "Upstream layout changed")
    g = general(sec["General"])
    check(g.pop("update-url",ORIGINAL_URL)==ORIGINAL_URL and set(g)==GENERAL_KEYS, "Upstream General changed")
    check(g["dns-server"]==EXPECTED_DNS and g["ipv6"]=="false" and g["bypass-system"]=="true", "DNS or interface policy changed")
    # Never propagate the rewrite / interception sections. Stop if the known contents change.
    pattern = r"^https?://(www.)?(g|google)\.cn"
    check(sec["URL Rewrite"] in ([pattern+" https://www.google.com 302"], ["'"+pattern+"' 'https://www.google.com' 302"]), "Review upstream rewrite")
    check(sec["MITM"]==["hostname = *.google.cn,*.googlevideo.com"],"Review upstream MITM")
    rules=sec["Rule"]
    check([r.upper() for r in rules[-2:]]==["GEOIP,CN,DIRECT","FINAL,PROXY"],"Unexpected GEOIP / FINAL")
    return g,[parsed(r,"PROXY") for r in rules[:-2]]


def local_rules(name,policy):
    path=ROOT/"patches"/name
    return [parsed(s.strip(),policy) for s in path.read_text(encoding="utf8").splitlines()
            if s.strip() and not s.lstrip().startswith(("#",";"))]


def rule_lines(text):
    return split_sections(text)["Rule"]


def match(rules, domain):
    host=domain.lower().rstrip(".")
    for row in rules:
        parts=row.split(",")
        kind,value=parts[:2]
        if kind=="FINAL":
            return value,row
        if ((kind=="DOMAIN-SUFFIX" and (host==value or host.endswith("."+value))) or
            (kind=="DOMAIN" and host==value) or (kind=="DOMAIN-KEYWORD" and value in host)):
            return parts[2],row
    raise PatchError("No actual FINAL in policy")


def domain_policy(text, domain):
    return match(rule_lines(text),domain)[0]


def check_dns(settings):
    check(settings.get("dns-server") == "https://dns.google/dns-query#proxy",
          "Unexpected default resolver")
    check(settings.get("fallback-dns-server") == "https://cloudflare-dns.com/dns-query#proxy",
          "Unexpected fallback resolver")
    check(settings.get("direct-dns-server") ==
          "https://dns.alidns.com/dns-query#no-h3, https://doh.pub/dns-query#no-h3",
          "Unexpected direct resolver")
    check(settings.get("proxy-dns-server") == "https://dns.alidns.com/dns-query#no-h3",
          "Unexpected node resolver")
    for key in ("dns-direct-system", "always-ip-address", "allow-dns-all", "allow-dns-svcb"):
        check(settings.get(key) == "false", "Review DNS setting " + key)
    check(settings.get("udp-policy-not-supported-behaviour") == "REJECT",
          "Unsafe UDP fallback")
    targets = settings.get("hijack-dns", "").split(",")
    check(len(targets) == len(set(targets)) == len(DNS_TARGETS)
          and set(targets) == {str(ipaddress.IPv4Address(ip)) + ":53" for ip in DNS_TARGETS},
          "Resolver list changed")


def validate(text,expected,settings):
    sec=split_sections(text)
    check(list(sec)==["General","Rule"] and general(sec["General"])==settings,"Output settings changed")
    check_dns(general(sec["General"]))
    rows=sec["Rule"]
    check(rows==expected and rows[-2:]==TAIL,"Upstream sequence or final policy changed")
    for r in rows[:-2]:
        if r.startswith("IP-CIDR,"):
            check(r.endswith(",no-resolve"),"IP rule triggers local resolution")
    # A match via FINAL cannot masquerade as an explicit exception.
    for suffix in ("google.cn","googleapis.cn","gstatic.cn","ggpht.cn","google.com.cn","g.cn",
                   "googlecnapps.cn","gstaticcnapps.cn","gkecnapps.cn","doubleclick.cn","googleadsserving.cn",
                   "google.com","youtube.com","openai.com","chatgpt.com","dns.google","cloudflare-dns.com",
                   "bufanche.com","dnsleaktest.com","browserleaks.com","ipleak.net"):
        want="DOMAIN-SUFFIX,"+suffix+",PROXY"
        for d in (suffix,"probe."+suffix):
            check(match(rows,d)==("PROXY",want), "Missing priority rule for "+d)
    for d in ("www.baidu.com","www.qq.com","www.jd.com","www.bilibili.com","example.cn","notgoogleapis.cn"):
        check(match(rows,d)[0]=="DIRECT","Domestic route changed for "+d)
    for d in ("services.googleapis.cn","earth.google.com","www.google.cn","raw.githubusercontent.com"):
        check(match(rows,d)[0]=="PROXY" and match(rows,d)[1]!=TAIL[1], "Lost explicit route for "+d)
    # Sample every maintained suffix and one synthetic child. Specific exceptions may still win.
    for filename,policy in (("domestic_direct.txt","DIRECT"),("priority_proxy.txt","PROXY")):
        for item in local_rules(filename,policy):
            kind,suffix,_ = item.split(",")[:3]
            if kind == "DOMAIN-SUFFIX":
                for host in (suffix, "r32-probe."+suffix):
                    decision,hit = match(rows,host)
                    check(decision == policy and hit != TAIL[1], "Review route for " + host)
    check(match(rows,"r32-probe.invalid")==("PROXY",TAIL[1]),"Check default policy")
    for addr in ("8.8.8.8","8.8.4.4","1.1.1.1","1.0.0.1"):
        check("IP-CIDR,"+addr+"/32,PROXY,no-resolve" in rows,"Missing resolver route")


def patch_upstream(source,update_url=None,previous_count=None):
    g,body=upstream(source)
    g0,base=upstream(BASE.read_text(encoding="utf8"))
    check(g==g0,"Upstream changed General or bypass lists")
    # Reject a large contraction, expansion, or equivalent-size replacement.
    a,b=collections.Counter(base),collections.Counter(body)
    retained=sum((a&b).values())
    check(retained*10 >= len(base)*9 and len(body)*10 <= len(base)*12, "Rules shifted too far from reviewed snapshot")
    if previous_count is not None:
        check(isinstance(previous_count,int) and 90*previous_count<=100*(len(body)+2)<=120*previous_count, "Review large change since last release")
    if update_url:
        check(re.fullmatch(r"https://raw\.githubusercontent\.com/[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*/main/sr_cnip_r3_auto\.conf",update_url),"Unexpected self-update URL")
    priority=local_rules("priority_proxy.txt","PROXY")
    domestic=local_rules("domestic_direct.txt","DIRECT")
    gs=[f"{k} = {g[k]}" for k in ("ipv6","bypass-system","skip-proxy","bypass-tun")]+DNS.splitlines()
    if update_url:
        gs.append("update-url = "+update_url)
    assembled=[HEADER,"","[General]",*gs,"","[Rule]","# Explicit PROXY exceptions",*priority,
               "# Johnshall sr_cnip, in original order",*body,
               "# Local DIRECT list",*domestic,*TAIL,""]
    text="\n".join(assembled)
    validate(text,priority+body+domestic+TAIL,general([x for x in gs if not x.startswith("#")]))
    return text


def atomic_write(path,text):
    path.parent.mkdir(parents=True,exist_ok=True)
    name=None
    try:
        with tempfile.NamedTemporaryFile("w",dir=path.parent,encoding="utf8",delete=False) as f:
            name=f.name
            f.write(text)
        os.replace(name,path)
    finally:
        if name:
            Path(name).unlink(missing_ok=True)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    which=cli.add_mutually_exclusive_group(required=True)
    which.add_argument("--fetch",action="store_true")
    which.add_argument("--source",type=Path)
    cli.add_argument("--repo")
    cli.add_argument("--output",type=Path,default=ROOT/"sr_cnip_r3_auto.conf")
    cli.add_argument("--metadata",type=Path)
    args=cli.parse_args()
    try:
        if args.fetch:
            check(bool(args.repo),"Use --repo OWNER/REPO for online builds")
        url=SELF.format(args.repo) if args.repo else None
        prev=None
        if args.fetch and args.metadata:
            check(args.metadata.is_file() == args.output.is_file(),
                  "Restore both the last published file and its manifest before updating")
        if args.metadata and args.metadata.exists():
            check(args.metadata.resolve()!=args.output.resolve(),"Output and metadata must differ")
            meta=json.loads(args.metadata.read_text(encoding="utf8"))
            prev=meta["upstream_rules"]
            if args.fetch:
                check(args.output.exists() and digest(args.output.read_bytes())==meta["output_sha256"],"Published file and manifest differ")
        source=fetch_url(DEFAULT_SOURCE) if args.fetch else args.source.read_text(encoding="utf-8-sig")
        result=patch_upstream(source,url,prev)
        report={"version":"R3.2","source_url":DEFAULT_SOURCE if args.fetch else "local-fixture",
                "source_sha256":digest(source.encode()),"output_sha256":digest(result.encode()),
                "upstream_rules":len(rule_lines(source)),"output_rules":len(rule_lines(result)),
                "automatic_self_update_url":url,"status":"PASS_STATIC_CHECKS_CLIENT_TEST_NOT_PERFORMED"}
        message=json.dumps(report,ensure_ascii=False,indent=2)+"\n"
        if args.metadata:
            check(args.metadata.resolve()!=args.output.resolve(),"Output and metadata must differ")
        atomic_write(args.output,result)
        if args.metadata:
            atomic_write(args.metadata,message)
        print(message,end="")
        return 0
    except (KeyError,ValueError,OSError,TypeError) as exc:
        print("UPDATE STOPPED: "+str(exc),file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
