"""Run with python -m unittest discover -s tests -v. Offline, no credentials."""
import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import build_r3 as r

EXTRA=("googleapis.cn","gstatic.cn","ggpht.cn","g.cn","google.com.cn","googlecnapps.cn",
       "gstaticcnapps.cn","gkecnapps.cn","doubleclick.cn","googleadsserving.cn")
URL="https://raw.githubusercontent.com/user/repo/main/sr_cnip_r3_auto.conf"


class R31Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source=r.BASE.read_text(encoding="utf8")
        cls.gold=(ROOT/"tests/fixtures/r3_user_verified.conf").read_text(encoding="utf8")
        cls.out=r.patch_upstream(cls.source,URL)
        cls.rows=r.rule_lines(cls.out)

    def test_verified_r3_rules_preserved_in_order(self):
        old=[re.split(r"\s+(?:#|//)",x,1)[0].casefold() for x in r.rule_lines(self.gold)]
        extra=[f"domain-suffix,{s},proxy" for s in EXTRA]
        self.assertEqual([x.casefold() for x in self.rows],old[:2]+extra+old[2:])

    def test_google_cn_exceptions_are_explicit(self):
        for suffix in EXTRA:
            for domain in (suffix,"test."+suffix):
                self.assertEqual(r.match(self.rows,domain),("PROXY","DOMAIN-SUFFIX,"+suffix+",PROXY"))
        for host in ("services.googleapis.cn","fonts.gstatic.cn","www.google.com.cn","www.google.cn","earth.google.com"):
            self.assertEqual(r.domain_policy(self.out,host),"PROXY")

    def test_suffix_boundaries(self):
        for host in ("notgoogleapis.cn","sample.cn","static.example.com.cn","www.qq.com","jd.com","www.baidu.com","www.bilibili.com"):
            self.assertEqual(r.domain_policy(self.out,host),"DIRECT")
        self.assertEqual(r.domain_policy(self.out,"SERVICES.GOOGLEAPIS.CN."),"PROXY")

    def test_final_is_real_and_not_implied(self):
        self.assertEqual(r.match(self.rows,"abc.invalid"),("PROXY","FINAL,PROXY,dns-failed"))
        self.assertRaises(r.PatchError,r.match,self.rows[:-1],"abc.invalid")
        self.assertEqual(r.match(self.rows,"www.amazonaws.com.cn"),("PROXY","DOMAIN-KEYWORD,amazon,PROXY"))

    def test_dns_and_udp(self):
        sec=r.split_sections(self.out)
        self.assertEqual(list(sec),["General","Rule"])
        dns=r.general(sec["General"])
        self.assertEqual(dns["always-ip-address"],"false")
        self.assertEqual(dns["dns-direct-system"],"false")
        self.assertEqual(dns["udp-policy-not-supported-behaviour"],"REJECT")
        self.assertEqual(dns["dns-server"],"https://dns.google/dns-query#proxy")
        self.assertEqual(dns["fallback-dns-server"],"https://cloudflare-dns.com/dns-query#proxy")
        self.assertEqual(dns["direct-dns-server"],
                         "https://dns.alidns.com/dns-query#no-h3, https://doh.pub/dns-query#no-h3")
        self.assertEqual(dns["proxy-dns-server"],"https://dns.alidns.com/dns-query#no-h3")
        self.assertNotIn("system",dns["fallback-dns-server"])
        self.assertIn("alidns.com",dns["proxy-dns-server"])
        self.assertNotIn("hostname =",self.out)

    def test_ip_no_resolve(self):
        self.assertIn("IP-CIDR,91.108.56.0/22,PROXY,no-resolve",self.rows)
        self.assertIn("IP-CIDR,2001:b28:f23d::/48,PROXY,no-resolve",self.rows)
        self.assertTrue(all(x.endswith(",no-resolve") for x in self.rows if x.startswith(("GEOIP,","IP-CIDR,"))))
        self.assertEqual(self.rows[-2:],["GEOIP,CN,DIRECT,no-resolve","FINAL,PROXY,dns-failed"])

    def test_only_johnshall_cnip_and_single_self_url(self):
        self.assertEqual(r.DEFAULT_SOURCE,"https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_cnip.conf")
        self.assertEqual(self.out.count("update-url = "),1)
        self.assertIn("update-url = "+URL,self.out)
        self.assertNotIn("update-url",r.patch_upstream(self.source))
        self.assertRaises(r.PatchError,r.patch_upstream,self.source,URL+"\nextra=true")

    def test_additions_follow_upstream(self):
        s=self.source.replace("[Rule]","[Rule]\nDOMAIN-SUFFIX,newsite.example,Proxy\nIP-CIDR,198.51.100.1/32,PROXY")
        value=r.patch_upstream(s,URL)
        self.assertIn("DOMAIN-SUFFIX,newsite.example,PROXY",value)
        self.assertIn("IP-CIDR,198.51.100.1/32,PROXY,no-resolve",value)

    def test_large_losses_and_replacements(self):
        lines=r.rule_lines(self.source)
        def with_rules(rows):
            return self.source.split("[Rule]")[0]+"[Rule]\n"+"\n".join(rows)+"\n[URL Rewrite]"+self.source.split("[URL Rewrite]")[1]
        self.assertRaises(r.PatchError,r.patch_upstream,with_rules(lines[:98]+lines[-2:]),URL)
        self.assertRaises(r.PatchError,r.patch_upstream,with_rules([lines[0]]*390+lines[-2:]),URL)
        self.assertRaises(r.PatchError,r.patch_upstream,self.source,URL,500)

    def test_header_and_tail_drift(self):
        for a,b in (("GEOIP,CN,DIRECT","GEOIP,CN,PROXY"),("FINAL,PROXY","FINAL,DIRECT"),
                    ("ipv6 = false","ipv6 = true"),("https://dns.alidns.com","https://alt.invalid"),
                    ("bypass-system = true","bypass-system = false"),("*.google.cn","*.example.org")):
            with self.subTest(a=a):
                self.assertIn(a,self.source)
                self.assertRaises(r.PatchError,r.patch_upstream,self.source.replace(a,b),URL)

    def test_reject_unexpected_input(self):
        for s in (self.out,"<HTML>unavailable</HTML>",self.source+"\n[Host]\nexample.org = 192.0.2.2",
                  self.source.replace("[General]","[General]\ndns-server = system"),
                  self.source.replace("[Rule]","[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT"),
                  self.source.replace("[Rule]","[Rule]\nFINAL,DIRECT"),
                  self.source.replace("[Rule]","[Rule]\nDOMAIN-KEYWORD,a,Proxy"),
                  self.source.replace("[Rule]","[Rule]\nDOMAIN-SUFFIX,cn,Proxy")):
            self.assertRaises(r.PatchError,r.patch_upstream,s,URL)

    def test_missing_priority_cannot_pass_via_final(self):
        actual=r.local_rules
        with patch.object(r,"local_rules",side_effect=lambda name,p:[v for v in actual(name,p) if v!="DOMAIN-SUFFIX,google.com,PROXY"]):
            self.assertRaises(r.PatchError,r.patch_upstream,self.source,URL)

    def test_fetch_failure_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"published.conf"
            f.write_text("previous",encoding="utf8")
            with patch.object(sys,"argv",["build","--fetch","--repo","user/repo","--output",str(f)]), patch.object(r,"fetch_url",side_effect=OSError("test")), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(),1)
            self.assertEqual(f.read_text(encoding="utf8"),"previous")


class R32Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source=r.BASE.read_text(encoding="utf8")
        cls.profile=r.patch_upstream(cls.source)
        cls.settings=r.general(r.split_sections(cls.profile)["General"])

    def test_offline_trial_and_subscription_differ_only_by_update_url(self):
        online=r.patch_upstream(self.source,URL)
        self.assertNotIn("update-url",self.profile)
        self.assertEqual(online.replace("update-url = "+URL+"\n",""),self.profile)

    def test_strict_dns_and_resolver_targets(self):
        for key in ("allow-dns-all","allow-dns-svcb","always-ip-address","dns-direct-system"):
            self.assertEqual(self.settings[key],"false")
        targets=self.settings["hijack-dns"].split(",")
        expected=("8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 223.5.5.5 223.6.6.6 119.29.29.29 "
                  "119.28.28.28 114.114.114.114 114.114.115.115 180.76.76.76").split()
        self.assertCountEqual(targets,[a+":53" for a in expected])

    def test_dns_guard_against_regression(self):
        for key in ("dns-server","fallback-dns-server","direct-dns-server","proxy-dns-server",
                    "udp-policy-not-supported-behaviour","dns-direct-system","always-ip-address",
                    "allow-dns-all","allow-dns-svcb","hijack-dns"):
            settings=self.settings.copy()
            settings[key]="system" if key.endswith("server") else "true"
            with self.subTest(key=key):
                self.assertRaises(r.PatchError,r.check_dns,settings)

    def test_local_direct_suffix_guard(self):
        sample=self.source.replace("[Rule]","[Rule]\nDOMAIN-SUFFIX,pddpic.com,PROXY")
        with self.assertRaisesRegex(r.PatchError,"pddpic"):
            r.patch_upstream(sample)

    def test_explicit_and_default_domains(self):
        rules=r.rule_lines(self.profile)
        for host in ("raw.githubusercontent.com","chatgpt.com","dns.google","cloudflare-dns.com"):
            decision,row=r.match(rules,host)
            self.assertEqual(decision,"PROXY")
            self.assertTrue(row.startswith("DOMAIN-SUFFIX,"))
        for host in ("unlisted-test.invalid","hello.example.org"):
            self.assertEqual(r.match(rules,host),("PROXY",r.TAIL[1]))
        self.assertEqual(r.match(rules,"aws.qq.com")[0],"PROXY")
        self.assertEqual(r.match(rules,"www.qq.com")[0],"DIRECT")

    def test_reject_redirect_before_following_it(self):
        handler=r.RejectRedirect()
        req=r.urllib.request.Request(r.DEFAULT_SOURCE)
        for code in (301,302,303,307,308):
            self.assertIsNone(handler.redirect_request(req,None,code,"redirect",{},"https://example.org/"))
        self.assertRaises(r.PatchError,r.fetch_url,"https://example.org/")

    def test_update_rejects_missing_or_mismatched_pair(self):
        import json
        for state in ("missing_config","missing_manifest","stale_hash","bad_json"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as d:
                f=Path(d)/"test.conf"
                m=Path(d)/"build.json"
                if state!="missing_config":
                    f.write_text(self.profile,encoding="utf8")
                if state!="missing_manifest":
                    m.write_text("{" if state=="bad_json" else json.dumps({
                        "upstream_rules":392,"output_sha256":"0"*64}),encoding="utf8")
                def snapshot():
                    return {p.name:p.read_bytes() for p in Path(d).iterdir()}
                before=snapshot()
                argv=["build","--fetch","--repo","user/repo","--output",str(f),"--metadata",str(m)]
                with patch.object(sys,"argv",argv),patch.object(r,"fetch_url") as fetch,contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(r.main(),1)
                    fetch.assert_not_called()
                self.assertEqual(before,snapshot())

    def test_update_rejects_invalid_download_without_publishing(self):
        import json
        with tempfile.TemporaryDirectory() as d:
            f,m=Path(d)/"test.conf",Path(d)/"test.json"
            f.write_text(self.profile,encoding="utf8")
            m.write_text(json.dumps({"upstream_rules":392,"output_sha256":r.digest(f.read_bytes())}),encoding="utf8")
            argv=["build","--fetch","--repo","user/repo","--output",str(f),"--metadata",str(m)]
            before=f.read_bytes(),m.read_bytes()
            with patch.object(sys,"argv",argv),patch.object(r,"fetch_url",return_value="<html>"),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(r.main(),1)
            self.assertEqual(before,(f.read_bytes(),m.read_bytes()))


if __name__=="__main__":
    unittest.main()
