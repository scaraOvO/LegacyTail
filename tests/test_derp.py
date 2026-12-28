"""TLS-authenticated mock DERP relay and independent WireGuard responder."""
import ctypes,ssl,tempfile,subprocess,threading,socket,struct,os
from pathlib import Path
exec(Path('tests/test_ping.py').read_text().split('sk=X25519PrivateKey.generate();cl=')[0])
sodium=ctypes.CDLL('libsodium.so.23');sodium.sodium_init()
def box(p,nonce,pk,sk):
    b=ctypes.create_string_buffer(len(p)+16)
    assert sodium.crypto_box_easy(b,p,ctypes.c_ulonglong(len(p)),nonce,pk,sk)==0
    return b.raw
def unbox(p,nonce,pk,sk):
    b=ctypes.create_string_buffer(len(p)-16)
    assert sodium.crypto_box_open_easy(b,p,ctypes.c_ulonglong(len(p)),nonce,pk,sk)==0
    return b.raw
def raw(k):return k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
def get(s,n):
    b=b''
    while len(b)<n:
        v=s.recv(n-len(b))
        if not v:raise EOFError()
        b+=v
    return b
def recv_frame(s):
    x=get(s,5);return x[0],get(s,struct.unpack('!I',x[1:])[0])
def send_frame(s,t,b):s.sendall(bytes([t])+struct.pack('!I',len(b))+b)
def relay(listener,cert,key,derp,peer,client,error):
    try:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert,key)
        with listener.accept()[0] as tcp,ctx.wrap_socket(tcp,server_side=True) as s:
            s.settimeout(15);http=b''
            while not http.endswith(b'\r\n\r\n'):http+=get(s,1)
            assert http.startswith(b'GET /derp HTTP/1.1')
            s.sendall(b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n')
            send_frame(s,1,b'DERP\xf0\x9f\x94\x91'+pub(derp))
            t,p=recv_frame(s);assert t==2 and p[:32]==pub(client)
            assert b'Version' in unbox(p[56:],p[32:56],pub(client),raw(derp))
            nonce=os.urandom(24);send_frame(s,3,nonce+box(b'{"Version":2}',nonce,pub(client),raw(derp)))
            assert recv_frame(s)==(7,b'\x01')
            class Fake:
                def recvfrom(self,n):
                    while True:
                        t,p=recv_frame(s)
                        if t==4:assert p[:32]==pub(peer);return p[32:],(1,1)
                def sendto(self,p,ep):send_frame(s,5,pub(peer)+p)
            responder(Fake(),peer,client,error)
    except Exception as e:error.append(e)
def run(mode):
    with tempfile.TemporaryDirectory() as d,socket.socket() as l:
        cert=d+'/cert.pem';key=d+'/key.pem'
        cn='localhost' if mode=='ca' else 'test.invalid'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','2','-subj','/CN='+cn,'-addext','subjectAltName=DNS:'+cn],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        l.bind(('127.0.0.1',0));l.listen(1)
        derp=X25519PrivateKey.generate();peer=X25519PrivateKey.generate();client=X25519PrivateKey.generate();error=[]
        t=threading.Thread(target=relay,args=(l,cert,key,derp,peer,client,error),daemon=True);t.start()
        env=os.environ.copy()
        env.pop('LEGACYTAIL_DERP_PIN',None);env.pop('TEST_DERP_INSECURE',None)
        roots=cert
        if mode!='ca':
            roots=d+'/other.pem';subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',d+'/other.key','-out',roots,'-days','2','-subj','/CN=unrelated'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            leaf=subprocess.check_output(['openssl','x509','-in',cert,'-outform','DER'])
            if mode in ('pin','badpin','insecure_badpin'):env['LEGACYTAIL_DERP_PIN']=hashlib.sha256(leaf).hexdigest() if mode=='pin' else '11'*32
            if mode in ('insecure','insecure_badpin'):env['TEST_DERP_INSECURE']='1'
        p=subprocess.run(['./derp-driver',raw(client).hex(),pub(peer).hex(),str(l.getsockname()[1]),roots],capture_output=True,text=True,timeout=40,env=env)
        t.join(15)
        if mode in ('badpin','insecure_badpin','strict'):
            assert p.returncode!=0 and 'Authenticated DERP session ready' not in p.stdout,(p.stdout,p.stderr)
            print('Wrong certificate pin rejected PASS')
        else:
            assert p.returncode==0 and not error and not t.is_alive(),(mode,p.stdout,p.stderr,error)
            assert 'SUCCESS: authenticated ICMP echo reply' in p.stdout
            print(mode,'PASS',p.stdout)
for mode in ('ca','pin','badpin','strict','insecure','insecure_badpin'):run(mode)
