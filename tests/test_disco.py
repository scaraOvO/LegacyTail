"""Independent libsodium codec and authenticated discovery peer binding."""
import ctypes,os,subprocess,struct
s=ctypes.CDLL("libsodium.so.23");s.sodium_init()
def keypair():
    pk=ctypes.create_string_buffer(32);sk=ctypes.create_string_buffer(32);assert s.crypto_box_keypair(pk,sk)==0;return pk.raw,sk.raw
def box(msg,nonce,pk,sk):
    b=ctypes.create_string_buffer(len(msg)+16);assert s.crypto_box_easy(b,msg,ctypes.c_ulonglong(len(msg)),nonce,pk,sk)==0;return b.raw
def unbox(msg,nonce,pk,sk):
    b=ctypes.create_string_buffer(len(msg)-16);assert s.crypto_box_open_easy(b,msg,ctypes.c_ulonglong(len(msg)),nonce,pk,sk)==0;return b.raw
pub,priv=keypair();peer,psk=keypair();node,_=keypair();tx=os.urandom(12);magic=b"TS\xf0\x9f\x92\xac"
def run(message,wrong_key=False,tamper=False):
    nonce=os.urandom(24);p=magic+peer+nonce+box(message,nonce,pub,psk)
    if wrong_key:p=p[:6]+os.urandom(32)+p[38:]
    if tamper:p=p[:-1]+bytes([p[-1]^1])
    return subprocess.run(["./disco-driver",priv.hex(),peer.hex(),node.hex(),p.hex()],capture_output=True,text=True)
for msg in (b"\x01\x00"+tx+node,b"\x01\x00"+tx,b"\x01\x00"+tx+node+b"\0"*128):
    r=run(msg);assert r.returncode==0,r.stderr
    p=bytes.fromhex(r.stdout);assert len(p)==110 and p[:6]==magic and p[6:38]==pub
    pong=unbox(p[62:],p[38:62],pub,psk)
    assert pong==b"\x02\x00"+tx+b"\0"*10+b"\xff\xff\x7f\x03\x03\x28"+struct.pack("!H",901)
assert run(b"\x01\x00"+tx+os.urandom(32)).returncode==1
assert run(b"\x01\x00"+tx,tamper=True).returncode==1
assert run(b"\x01\x00"+tx,wrong_key=True).returncode==1
print("DISCO v0 ping/pong over DERP: libsodium-compatible, wrong node key, wrong disco key, tamper rejected PASS")
