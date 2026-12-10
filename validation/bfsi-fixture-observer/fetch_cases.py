"""Fetch upstream public fixtures into a disposable, checksum-verified directory."""
import hashlib
from pathlib import Path
import shutil
import sys
from urllib.request import urlopen

root = Path(sys.argv[1])
scripts = Path(__file__).resolve().parent
npci = root/'npci'
agami = root/'agami'
npci.mkdir(parents=True)
(agami/'inputs').mkdir(parents=True)
(agami/'reviewer').mkdir()
sources = {}
def fetch(relative, url, digest):
    dest = root/relative
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urlopen(url, timeout=60) as stream:
        value=stream.read()
    if hashlib.sha256(value).hexdigest() != digest:
        raise ValueError('Upstream content differs from pin: '+relative)
    dest.write_bytes(value)
    sources[relative] = {'url':url,'sha256':digest}

base='https://huggingface.co/datasets/NPCI/tau-indian-banking/resolve/23e77c23ed777ea007916aaf2ca2a9bafbb73e78/tau2/domains/indian_banking/'
service='src/tau2/domains/indian_banking/service.py'
fetch('npci/upstream/'+service, 'https://raw.githubusercontent.com/npci/TauIndianBankBench/1ccb64f8a06cc3530234eb0cafe1989e2bdc1c89/'+service,'dea77103b9074152e8b28a57ca1ec2cd1eb18fd4bb009b22938178a2754772f1')
fetch('npci/tasks.json', base+'tasks.json','e603e45b650bafed5b3509d6da80dac0e5f03ca1908cb1e86b0edd4e64cab75c')
fetch('npci/db.json', base+'db.json','29c2640ee85e02cf5d9f3824a9d8f94788d26181e6db183e60dc13ed38e0a580')
base='https://huggingface.co/datasets/AgamiAI/Indian-Bank-Statements/resolve/e921370fcd61cdeeb25a55fa34e476dfabf18be8/train/India_Bank_Statement_Digital_Type1/'
for name, sha in {'00001.pdf':'21ebade76538ab5f7a99c90470c24fda0571867aecac5030858de310f20cdc81','00002.pdf':'f5598e6881afa970447dfd1425e719935acfbc3ff3aba5da6e597fd963533080','00001.json':'9855f814e9e2c8bd1821b022598b804e455b3e701b99de6112c04c2872633fa2','00002.json':'8308087b111cb2ea36ae3e5e5154e20103e67f5803d2249e741a6db9305df1ed'}.items():
    fetch('agami/'+('inputs/' if name.endswith('.pdf') else 'reviewer/')+name,base+name,sha)
for name in ('casework.py','run_case.py','npcitool.py'):
    shutil.copy2(scripts/name,npci/name)
shutil.copy2(scripts/'statement_read.py',agami/'statement_read.py')
import subprocess
aip=root/'aip'
up=aip/'upstream'
up.mkdir(parents=True)
shutil.copy2(scripts/'run_governed.py',aip/'run_governed.py')
blobs={'gate.py':'d96e32199864f6c14a2541951897282bb01c805d','opa_gate.py':'0e7583647f428c68a40977e15eaa9020b9384b40','eventstore.py':'779f1abc2025ecea0fb28a76f5ec640fddf4fa12','agent_registry.py':'ca2107905c7c875beb673292b23ffec9c3c88c3c','orphan.py':'8a5b025c79bc0bd694ea9a2689faad47408f94c2','signing.py':'1072d89c8fd8047c1960cc2a46e97f4625752118','gate.rego':'7e56ce64abab9a91b0ba2cc2ecc2f7e6b8e90d05'}
for name,blob in blobs.items():
    data=subprocess.check_output(['git','-C',sys.argv[2],'cat-file','blob',blob])
    oid=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\x00'+data).hexdigest()
    if oid!=blob: raise ValueError('Gate source object mismatch')
    (up/name).write_bytes(data)
fetch('aip/opa','https://github.com/open-policy-agent/opa/releases/download/v1.22.4/opa_linux_amd64_static','35e3b352e715e80624ead6c89930d8585f6f7d94cdc409eb2a9fe36620dcccba')
(aip/'opa').chmod(0o755)
import json
(root/'sources.json').write_text(json.dumps(sources,indent=2)+'\n')
