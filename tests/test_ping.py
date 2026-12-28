"""Independent WireGuard v1 responder: tests actual encrypted IPv4 ICMP traffic on localhost."""
import hashlib,hmac,socket,struct,subprocess,threading
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
def pub(k): return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def H(x):return hashlib.blake2s(x).digest()
def mac(k,x):return hashlib.blake2s(x,key=k,digest_size=16).digest()
def kdf(ck,v,n):
    t=hmac.digest(ck,v,"blake2s");a=b"";out=[]
    for i in range(n):
        a=hmac.digest(t,a+bytes([i+1]),"blake2s");out.append(a)
    return out
def enc(k,c,ad,p):return ChaCha20Poly1305(k).encrypt(b"\0"*4+struct.pack("<Q",c),p,ad)
def dec(k,c,ad,p):return ChaCha20Poly1305(k).decrypt(b"\0"*4+struct.pack("<Q",c),p,ad)
def chk(p):
    if len(p)%2:p+=b"\0"
    s=sum(struct.unpack("!%dH"%(len(p)//2),p))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535
def responder(sock,sk,client,error):
    try:
        p,ep=sock.recvfrom(4096);assert len(p)==148 and p[:4]==b"\1\0\0\0"
        assert p[116:132]==mac(H(b"mac1----"+pub(sk)),p[:116])
        ci=H(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
        h=H(H(ci+b"WireGuard v1 zx2c4 Jason@zx2c4.com")+pub(sk))
        epk=p[8:40];eph=X25519PublicKey.from_public_bytes(epk);ci,=kdf(ci,epk,1);h=H(h+epk)
        ci,k=kdf(ci,sk.exchange(eph),2);node=dec(k,0,h,p[40:88]);assert node==pub(client);h=H(h+p[40:88])
        ci,k=kdf(ci,sk.exchange(X25519PublicKey.from_public_bytes(node)),2);assert len(dec(k,0,h,p[88:116]))==12;h=H(h+p[88:116])
        e=X25519PrivateKey.generate();e_pub=pub(e);ci,=kdf(ci,e_pub,1);h=H(h+e_pub)
        ci,=kdf(ci,e.exchange(eph),1);ci,=kdf(ci,e.exchange(X25519PublicKey.from_public_bytes(node)),1)
        ci,tau,k=kdf(ci,b"\0"*32,3);h=H(h+tau)
        r=b"\2\0\0\0"+struct.pack("<I",314159)+p[4:8]+e_pub+enc(k,0,h,b"")
        r+=mac(H(b"mac1----"+node),r)+b"\0"*16
        sock.sendto(r,ep)
        rx,tx=kdf(ci,b"",2)
        q,ep2=sock.recvfrom(4096);assert ep2==ep and q[:8]==b"\4\0\0\0"+struct.pack("<I",314159)
        data=dec(rx,struct.unpack("<Q",q[8:16])[0],None,q[16:]);req=data[:60]
        assert req[:1]==b"E" and req[9]==1 and req[20]==8 and chk(req[:20])==0 and chk(req[20:])==0
        assert req[12:20]==socket.inet_aton("100.64.1.2")+socket.inet_aton("100.64.1.3")
        reply=bytearray(req);reply[12:20]=req[16:20]+req[12:16];reply[20]=0
        reply[10:12]=b"\0\0";reply[10:12]=struct.pack("!H",chk(reply[:20]))
        reply[22:24]=b"\0\0";reply[22:24]=struct.pack("!H",chk(reply[20:]))
        # Invalid tag then correct response; tamper must not advance replay counter.
        r=b"\4\0\0\0"+p[4:8]+struct.pack("<Q",0)+enc(tx,0,None,bytes(reply)+b"\0"*4)
        sock.sendto(r[:-1]+bytes([r[-1]^1]),ep);sock.sendto(r,ep)
    except Exception as e:error.append(e)
sk=X25519PrivateKey.generate();cl=X25519PrivateKey.generate();error=[]
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.bind(("127.0.0.1",0));s.settimeout(10)
    t=threading.Thread(target=responder,args=(s,sk,cl,error));t.start()
    p=subprocess.run(["./ping-driver",cl.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex(),pub(sk).hex(),"127.0.0.1:%d"%s.getsockname()[1]],capture_output=True,text=True,timeout=20)
    t.join(12)
    assert p.returncode==0 and not error and not t.is_alive(),(p.stdout,p.stderr,error)
    assert "SUCCESS: authenticated ICMP echo reply" in p.stdout
    print(p.stdout)
