"""Makes the samples of the Studio's own, with the signer of the Hub's script.

Usage: python3 -I make_studio_cases.py ../hub/keys-test-only OUTDIR

In most of them the provider signs the assertion, and the attacker, who holds
the signed answer, adds namespace declarations and changes nothing else. Exclusive
canonicalisation leaves out a declaration whose prefix nothing uses, so the
signature still verifies, and a reader that looks at the local name of an
attribute takes `xmlns:Name="x"` for `Name="x"`.
"""
import os, runpy, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KEYDIR, OUT = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
with tempfile.TemporaryDirectory() as scratch:
    sys.argv = ["make_cases.py", KEYDIR, scratch]
    g = runpy.run_path(os.path.join(HERE, "..", "hub", "make_cases.py"))
E_, SAML, t, REQ, ACS = g["E"], g["SAML"], g["t"], g["REQ"], g["ACS"]
from lxml import etree

UID = "urn:oid:0.9.2342.19200300.100.1.1"


def honest(uid="member-0042", shown="Member", groups=("staff",), **more):
    """A signed answer with a stable id, a name that the person chose at the
    provider, and groups."""
    a = g["assertion"](**more)
    statement = a.find("{%s}AttributeStatement" % SAML)
    for child in list(statement):
        statement.remove(child)
    for name, values in ((UID, [uid]), ("displayName", [shown]), ("groups", groups)):
        values = [E_("AttributeValue", text=v) for v in values]
        statement.append(E_("Attribute", attrib={"Name": name}, children=values))
    g["sign"](a)
    text = etree.tostring(g["response"](a), xml_declaration=True, encoding="UTF-8")
    return text.decode()


def put(text, tag, **names):
    """Declares each name as a prefix, before the attributes of the element."""
    assert text.count(tag) == 1, tag
    return text.replace(tag, tag.split(" ")[0] + "".join(f' xmlns:{k}="{v}"' for k, v in names.items()) + tag[len(tag.split(" ")[0]):])


CASES = {}
CASES["n00-honest"] = honest()

text = honest(shown="admin-0001")
text = put(text, f'<saml:Attribute Name="{UID}"', Name="urn:x:none")
CASES["n01-attribute-becomes-subject"] = put(text, '<saml:Attribute Name="displayName"', Name=UID)

CASES["n02-attribute-becomes-groups"] = put(
    honest(shown="studio-admins"), '<saml:Attribute Name="displayName"', Name="groups")

# An answer to somebody else's request, which ended ten minutes ago.
old = dict(uid="victim-0007", subject="victim-0007", in_response_to="_req-of-the-victim",
           conf_until=-600, cond_until=-600)
CASES["n03-old-answer"] = honest(**old)
text = put(honest(**old), "<saml:SubjectConfirmationData ", InResponseTo=REQ, NotOnOrAfter=t(300))
CASES["n04-old-answer-made-new"] = put(text, "<saml:Conditions ", NotOnOrAfter=t(300))

CASES["n05-another-assertion-id"] = put(honest(), "<saml:Assertion ", ID="_a-fresh")

transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
CASES["n06-transient-becomes-persistent"] = put(
    honest(fmt=transient), "<saml:NameID ", Format=g["PERSISTENT"])

# The Hub's sample p07 ends in a prefix that is not declared, and is refused
# for that. Here the second root element is all that is wrong.
CASES["n07-second-root"] = honest() + "<a/>"

# The Hub's sample h10 has the wrong address in a part that nobody signed.
response = g["response"](g["assertion"]())
response.set("Destination", "https://other-sp.example.test/acs")
g["sign"](response)
CASES["n08-signed-destination-wrong"] = etree.tostring(
    response, xml_declaration=True, encoding="UTF-8").decode()

# An answer that nobody asked for.
a = g["assertion"]()
del a.find(".//{%s}SubjectConfirmationData" % SAML).attrib["InResponseTo"]
g["sign"](a)
response = g["response"](a)
del response.attrib["InResponseTo"]
CASES["n09-no-request"] = etree.tostring(
    response, xml_declaration=True, encoding="UTF-8").decode()

# The same as n02 with the answer of the real provider.
with open(os.path.join(HERE, "..", "provider", "r01-real-provider.xml")) as f:
    CASES["n10-real-attribute-becomes-groups"] = put(
        f.read(), '<saml:Attribute Name="displayName"', Name="groups")

os.makedirs(OUT, exist_ok=True)
for name, text in CASES.items():
    with open(f"{OUT}/{name}.xml", "w") as f:
        f.write(text)
print(len(CASES), "samples")
