"""Independent Python Noise IK responder + minimal H2 mock; never contacts Tailnet."""
import base64, hashlib, hmac, json, os, socket, struct, subprocess, tempfile, threading
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

def pub(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
def E(k, nonce, ad, p):
    return ChaCha20Poly1305(k).encrypt(b'\0'*4+nonce.to_bytes(8,'big'),p,ad)
def D(k, nonce, ad, c):
    return ChaCha20Poly1305(k).decrypt(b'\0'*4+nonce.to_bytes(8,'big'),c,ad)
def H(x):
    return hashlib.blake2s(x).digest()
def hkdf(ck, dh):
    t=hmac.digest(ck,dh,'blake2s')
    a=hmac.digest(t,b'\x01','blake2s')
    return a,hmac.digest(t,a+b'\x02','blake2s')
def frame(typ, flags, stream, data=b''):
    return len(data).to_bytes(3,'big')+bytes([typ,flags])+struct.pack('!I',stream)+data
def get(sock,n):
    b=b''
    while len(b)<n:
        a=sock.recv(n-len(b))
        if not a: raise EOFError()
        b+=a
    return b
def serve(listener,secret,mode):
    s,_=listener.accept()
    with s:
        s.settimeout(8)
        req=b''
        while not req.endswith(b'\r\n\r\n'):
            req+=get(s,1)
        assert req.startswith(b'POST /ts2021 HTTP/1.1\r\n')
        m=base64.b64decode(next(x.split(b': ',1)[1] for x in req.split(b'\r\n') if x.startswith(b'X-Tailscale-Handshake: ')))
        assert m[:5]==bytes([0,131,1,0,96])
        ep=m[5:37]
        h=ck=H(b'Noise_IK_25519_ChaChaPoly_BLAKE2s')
        h=H(h+b'Tailscale Control Protocol v131');h=H(h+pub(secret));h=H(h+ep)
        ck,k=hkdf(ck,secret.exchange(X25519PublicKey.from_public_bytes(ep)))
        machine=D(k,0,h,m[37:85]);h=H(h+m[37:85])
        ck,k=hkdf(ck,secret.exchange(X25519PublicKey.from_public_bytes(machine)))
        assert D(k,0,h,m[85:])==b'';h=H(h+m[85:])
        eph=X25519PrivateKey.generate();e=pub(eph);h=H(h+e)
        ck,k=hkdf(ck,eph.exchange(X25519PublicKey.from_public_bytes(ep)))
        ck,k=hkdf(ck,eph.exchange(X25519PublicKey.from_public_bytes(machine)))
        tag=E(k,0,h,b'')
        if mode=='tamper': tag=tag[:-1]+bytes([tag[-1]^1])
        s.sendall(b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n\r\n'+b'\x02\x00\x30'+e+tag)
        if mode=='tamper': return
        rx,tx=hkdf(ck,b'');txi=rxi=0
        def send(p):
            nonlocal txi
            b=E(tx,txi,None,p);txi+=1;s.sendall(b'\x04'+struct.pack('!H',len(b))+b)
        def recv():
            nonlocal rxi
            h=get(s,3);assert h[0]==4
            b=D(rx,rxi,None,get(s,int.from_bytes(h[1:],'big')));rxi+=1;return b
        challenge=X25519PrivateKey.generate()
        j=json.dumps({'nodeKeyChallenge':'chalpub:'+pub(challenge).hex()}).encode()
        # Split EarlyNoise across independent records, not just TCP segments.
        send(b'\xff\xff\xffTS');send(struct.pack('!I',len(j)));send(j)
        send(frame(4,0,0))
        assert recv().startswith(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
        assert recv()==frame(4,1,0)
        if mode=='probe': return
        assert recv()[3]==1
        p=recv();assert p[3]==0 and p[4]==1
        r=json.loads(p[9:]);assert r['Version']==131
        node=bytes.fromhex(r['NodeKey'].split(':')[1])
        assert r['NodeKeyChallengeResponse']=='chalresp:'+challenge.exchange(X25519PublicKey.from_public_bytes(node)).hex()
        send(frame(1,4,1,b'\x88'))
        payload=(json.dumps({'AuthURL':'https://example.invalid/test'}) if mode=='register' else json.dumps({'MachineAuthorized':True})).encode()
        send(frame(0,1,1,payload)[:8]);send(frame(0,1,1,payload)[8:])
        if mode=='map':
            assert recv()[3]==1
            req=recv();reqobj=json.loads(req[9:]);assert reqobj['NodeKey']==r['NodeKey']
            assert reqobj['Stream'] and reqobj['DiscoKey'].startswith('discokey:') and 'Hostinfo' in reqobj and 'ReadOnly' not in reqobj
            j=json.dumps({'Node':{'Addresses':['100.64.1.2/32']}}).encode()
            send(frame(1,4,3,b'\x88'))
            keep=b'{"KeepAlive":true}'
            data=struct.pack('<I',len(keep))+keep+struct.pack('<I',len(j))+j
            send(frame(0,0,3,data[:10]));assert recv()[3]==8;assert recv()[3]==8
            send(frame(0,0,3,data[10:]));assert recv()[3]==8;assert recv()[3]==8
            # Keep the stream open. Client must exit after its assigned address.
            assert s.recv(1)==b'' 

def run(mode):
    sk=X25519PrivateKey.generate()
    with tempfile.TemporaryDirectory() as d, socket.socket() as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1)
        error=[]
        def worker():
            try: serve(listener,sk,mode)
            except Exception as e: error.append(e)
        t=threading.Thread(target=worker,daemon=True);t.start()
        args=['./legacytail','probe' if mode in ('probe','tamper') else 'register']
        state=d+'/identity'
        if mode in ('register','map'): args.append(state)
        p=subprocess.run(args+['127.0.0.1',str(listener.getsockname()[1]),pub(sk).hex()],capture_output=True,text=True,timeout=20)
        t.join(10)
        assert not t.is_alive() and not error,(mode,error,p.stdout,p.stderr)
        assert p.returncode==(1 if mode=='tamper' else 0),(mode,p.stdout,p.stderr)
        if mode=='register': assert 'https://example.invalid/test' in p.stdout
        if mode=='map': assert '100.64.1.2/32' in p.stdout
        if mode in ('register','map'): assert os.stat(state).st_mode&0o777==0o600 and os.stat(state).st_size==64
        print(mode,'PASS:',p.stdout.strip().replace('\n',' | '))

for m in ('probe','tamper','register','map'): run(m)
