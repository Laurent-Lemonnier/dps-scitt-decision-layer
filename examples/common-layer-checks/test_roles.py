from pathlib import Path
import cbor2 as c
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from verify_receipt import verify
def h(b):return sha256(b).hexdigest()
key=Ed25519PublicKey.from_public_bytes(bytes.fromhex('c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242'))
b=Path("complete-bundle.cbor").read_bytes()
assert h(b)=='51bc26aa687da306e4cd3d441f9cb7db276e1ca24bded5f3dd205e44b27fd159'
def enc(a):return c.dumps(a,canonical=True)
def obj(p,u,m,s):return enc(c.CBORTag(18,[p,u,m,s]))
def test(raw):
 p,u,m,s=c.loads(raw).value
 assert raw==obj(p,u,m,s)
 rec=u[394][0]
 k=2+len(enc(p))
 assert raw[:2]==b'\xd2\x84' and raw[k:k+len(enc(u))]==enc(u)
 entry=raw[:k]+b'\xa0'+raw[k+len(enc(u)):]
 assert entry==obj(p,{},m,s)
 tbs=enc(['Signature1',p,b'',m])
 result=verify(entry,rec,{'ts':key})
 return (h(raw),h(entry),h(tbs)),result
for i,ts in enumerate(c.loads(b)[1]):
 raw=enc(ts); d,r=test(raw)
 print(i+1,r.get('ok'),r.get('error',''))
 assert r['ok']
ts=b[3:540]
p,u,m,s=c.loads(ts).value
rec=u[394][0];rp,ru,rm,rs=c.loads(rec).value
assert ts[249:253]==bytes.fromhex('83010080')
def flip(v):return v[:-1]+bytes([v[-1]^1])
base,r=test(ts)
print('digests',base,'root',r['root_hex'])
for label,a,want in [('SIZE',ts[:250]+b'\x02'+ts[251:],'011'),('EMPTY',obj(p,{394:[obj(rp,{396:{-1:[]}},rm,rs)]},m,s),'011'),('receipt-sig',obj(p,{394:[flip(rec)]},m,s),'011'),('issuer-sig',flip(ts),'001')]:
 d,r=test(a)
 out=''.join(str(int(x==y)) for x,y in zip(d,base))
 print(label,out,r['ok'],r.get('error'),[i for i,(l,r) in enumerate(zip(ts,a)) if l!=r][:2])
 assert not r['ok'] and out==want
for i,want in [(319,(4,5)),(536,(14,15))]:
 alt=ts[:i]+bytes([ts[i]^1])+ts[i+1:]
 assert (ts[i],alt[i])==want
 d,v=test(alt)
 assert not v['ok'] and (v['root_hex']=='b5d95632307fd9e2e1824663f5d4e27726833d15b89a588b0731dfba254cb0b9')==(i==319)
