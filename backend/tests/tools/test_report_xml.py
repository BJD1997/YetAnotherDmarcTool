import gzip
import io
import zipfile
from datetime import date

import pytest

from tools.replay.report_xml import BadReport, parse_file

XML = b"""<?xml version="1.0"?>
<feedback>
 <report_metadata><org_name>google.com</org_name><report_id>1</report_id>
  <date_range><begin>1796083200</begin><end>1796169599</end></date_range></report_metadata>
 <policy_published><domain>Example.nl</domain><p>none</p></policy_published>
 <record>
  <row><source_ip>192.0.2.10</source_ip><count>7</count>
   <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf>
    <reason><type>mailing_list</type></reason></policy_evaluated></row>
  <identifiers><header_from>example.nl</header_from><envelope_from>Lists.Example.org</envelope_from></identifiers>
  <auth_results>
   <dkim><domain>example.nl</domain><selector>s1</selector><result>fail</result></dkim>
   <spf><domain>lists.example.org</domain><scope>mfrom</scope><result>pass</result></spf>
  </auth_results>
 </record>
</feedback>"""


def test_reads_a_record():
    (r,) = parse_file(XML)
    assert (r.day, r.reporter, r.source_ip, r.count) == (date(2026, 12, 1), "google.com", "192.0.2.10", 7)
    assert r.reasons == ("mailing_list",) and not r.dmarc_pass and r.policy_p == "none"
    assert r.dkim[0].domain == "example.nl" and r.dkim[0].result == "fail"
    assert r.spf[0].result == "pass" and r.envelope_from == "lists.example.org"


def test_gzip_and_zip():
    assert len(parse_file(gzip.compress(XML))) == 1
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.xml", XML)
        z.writestr("b.xml", XML)
    assert len(parse_file(buf.getvalue())) == 2


def test_namespaced_report():
    assert len(parse_file(XML.replace(b"<feedback>", b'<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">'))) == 1


@pytest.mark.parametrize("data", [b"hello", b"<a/>", b'<!DOCTYPE x [<!ENTITY a "b">]><feedback/>'])
def test_refuses(data):
    with pytest.raises(BadReport):
        parse_file(data)


def test_reads_sp_alignment_and_subdomain_rows():
    (r,) = parse_file(XML)
    assert (r.policy_sp, r.policy_aspf, r.policy_adkim, r.subdomain) == (None, None, None, False)
    doc = XML.replace(b"<p>none</p>", b"<p>reject</p><sp>None</sp><adkim>r</adkim><aspf>S</aspf>")
    doc = doc.replace(b"<header_from>example.nl", b"<header_from>News.Example.nl")
    (r,) = parse_file(doc)
    assert (r.policy_sp, r.policy_aspf, r.policy_adkim, r.subdomain) == ("none", "s", "r", True)
    assert r.published == "none"
