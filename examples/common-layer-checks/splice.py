import json,base64,io,cbor2,hashlib
from pathlib import Path
def decode(s):return base64.urlsafe_b64decode(s+'===')
def digest(b):return hashlib.sha256(b).hexdigest()
data=json.loads(Path('receipt-vectors-v1.json').read_text())
assert len(data['cases'])==4
for row in data['cases']:
 original=decode(row['statement'])
 assert digest(original)==row['statement_sha256']
 assert len(row['variants'])==4
 for order,variant in zip(data['order'],row['variants']):
  raw=decode(variant['transparent'])
  assert digest(raw)==variant['sha256']
  assert raw[:2]==bytes.fromhex('d284')
  f=io.BytesIO(raw);f.seek(2);cbor2.load(f);start=f.tell();header=cbor2.load(f)
  assert list(header[394])==[decode(row[k]) for k in order.split('+')]
  assert raw[:start]+bytes([160])+raw[f.tell():]==original
 print(row['statement_sha256'], '4/4')
