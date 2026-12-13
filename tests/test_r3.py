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
        self.assertEqual(dns["dns-server"],dns["fallback-dns-server"])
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


if __name__=="__main__":
    unittest.main()
