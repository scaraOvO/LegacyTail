#!/usr/bin/env python3
"""Exercise GUI's real bounded transport against fake local service, no network or root required."""
import errno, json, pathlib, socket, subprocess, tempfile, threading, time
HERE=pathlib.Path(__file__).resolve().parent
with tempfile.TemporaryDirectory() as tmp:
    binary=pathlib.Path(tmp)/'client'
    path=str(pathlib.Path(tmp)/'control.sock')
    subprocess.run(['cc','-std=c99','-D_DEFAULT_SOURCE','-Wall','-Wextra','-Werror',str(HERE/'lt_socket.c'),str(HERE/'test_socket.c'),'-o',str(binary)],check=True)
    def run(command='STATUS'):
        return subprocess.run([str(binary),path,command],text=True,capture_output=True,timeout=7)
    assert run().returncode!=0
    def exercise(command,pieces,expect_success):
        ready=threading.Event()
        seen=[]
        def server():
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(path); s.listen(); ready.set()
                with s.accept()[0] as c:
                    buf=b''
                    while not buf.endswith(b'\n'): buf+=c.recv(16)
                    seen.append(buf)
                    for p in pieces:
                        if isinstance(p,(float,int)): time.sleep(p); continue
                        try: c.sendall(p)
                        except BrokenPipeError: break
            pathlib.Path(path).unlink()
        t=threading.Thread(target=server);t.start();assert ready.wait(3),"mock Unix socket unavailable"
        start=time.monotonic(); p=run(command);duration=time.monotonic()-start
        t.join(6)
        assert seen==[(command+'\n').encode()],seen
        assert (p.returncode==0)==expect_success,(p.stdout,p.stderr)
        assert duration<5,duration
        return p
    for cmd in ('STATUS','START','STOP','PEERS','LOGIN','ASK ON','ASK OFF','TLS STRICT','TLS TEST','LOGS'):
        p=exercise(cmd,[b'{"ok":',b'true,"state":"stopped"}',b'\n'],True)
        assert json.loads(p.stdout)['state']=='stopped'
    exercise('STATUS',[b'{"ok":true}'],False)  # unterminated response
    exercise('STATUS',[b'hello\x00\n'],False) # embedded NUL
    exercise('STATUS',[b'x'*512+b'\n'],False) # oversized response
    exercise('STATUS',[4.2],False) # stalled daemon
    assert run('START\nSTOP').returncode!=0
print('PASS: all commands, split response, unavailable, malformed, oversized, timeout, injection')
