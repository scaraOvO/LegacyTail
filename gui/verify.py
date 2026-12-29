"""Check the two packages and both embedded code page hash tables."""
import hashlib, plistlib, struct, subprocess, tarfile, io, zipfile, pathlib
base=pathlib.Path(__file__).resolve().parents[1]/'dist'/'LegacyTail-GUI-0.6.2-alpha'
deb=subprocess.check_output(['dpkg-deb','--fsys-tarfile',str(base)+'.deb'])
with tarfile.open(fileobj=io.BytesIO(deb)) as t, zipfile.ZipFile(str(base)+'.ipa') as z:
    files={'LegacyTail','Icon.png','Icon@2x.png','Info.plist'}
    assert {i.filename for i in z.infolist() if not i.is_dir()}=={'Payload/LegacyTail.app/'+f for f in files}
    assert {i.name for i in t if not i.isdir()}=={'./Applications/LegacyTail.app/'+f for f in files}
    for f in files:
        a='./Applications/LegacyTail.app/'+f
        b='Payload/LegacyTail.app/'+f
        assert t.extractfile(a).read()==z.read(b)
        if f=='Info.plist':
            p=plistlib.loads(z.read(b))
            assert p['MinimumOSVersion']=='6.0' and p['CFBundleExecutable']=='LegacyTail'
        if f=='LegacyTail':
            assert t.getmember(a).mode==0o755 and z.getinfo(b).external_attr>>16 & 0o111
            data=z.read(b)
magic,cpu,sub,kind,n=struct.unpack_from('<5I',data)
assert (magic,cpu,sub,kind)==(0xfeedface,12,9,2)
pos=28
cmds={}
for _ in range(n):
    cmd,size,x=struct.unpack_from('<3I',data,pos)
    cmds[cmd]=x
    pos+=size
assert cmds[0x25]==0x60000 and (0x80000028 in cmds or 5 in cmds)
sig=data[cmds[29]:]
assert sig[:4]==bytes.fromhex('fade0cc0')
verified=set()
for i in range(struct.unpack_from('>I',sig,8)[0]):
    slot,off=struct.unpack_from('>2I',sig,12+i*8)
    if slot not in (0,4096): continue
    cd=sig[off:]
    h,_,special,count,end,width,alg,_,shift=struct.unpack_from('>5I4B',cd,16)
    assert end==cmds[29] and count==(end+(1<<shift)-1)>>shift
    digest={1:hashlib.sha1,2:hashlib.sha256}[alg]
    for j in range(count):
        assert digest(data[j<<shift:min(end,(j+1)<<shift)]).digest()==cd[h+j*width:h+(j+1)*width]
    verified.add(alg)
assert verified=={1,2}
print('PASS ARMv7 iOS 6 entry, matching packages, SHA1 + SHA256 executable pages')
