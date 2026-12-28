#!/usr/bin/env python3
"""Run the real controller/CLI against a disposable foreground client."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory(prefix="lt-service-") as td:
    d = Path(td)
    paths = {
        "LT_SOCKET": d / "ctl.sock",
        "LT_IDENTITY": d / "identity",
        "LT_TEST_IDENTITY": d / "test-identity",
        "LT_AUTOSTART": d / "autostart",
        "LT_INSECURE": d / "insecure",
        "LT_LOCK": d / "lock",
        "LT_EXEC": d / "mock.py",
    }
    defines = ["-DLT_TEST_BUILD"] + [f'-D{k}="{v}"' for k,v in paths.items()]
    for src, exe in [("service.c","legacytaild"),("service_ctl.c","legacytailctl")]:
        subprocess.run(["cc","-Wall","-Wextra","-Werror","-std=c99","-I",str(ROOT/"include"),
                        *defines,str(ROOT/"src"/src),"-o",str(d/exe)],check=True)
    mock = paths["LT_EXEC"]
    mock.write_text("""#!/usr/bin/python3
import os,sys,time
assert sys.argv[1:] == ["up", str(__import__("pathlib").Path(__file__).with_name("identity"))]
assert os.getenv("UNTRUSTED_ENV") is None
assert os.getenv("LEGACYTAIL_ALLOW_INSECURE_DERP") in (None, "1")
with open(__import__("pathlib").Path(__file__).with_name("mock-mode"),"w") as f:
    f.write(os.getenv("LEGACYTAIL_ALLOW_INSECURE_DERP", "0"))
print("Assigned node address: 100.64.1.2/32",flush=True)
print("MESH READY: utun0, 1/1 peer IPv4 routes.",flush=True)
print("DISCO ping replied: 100.64.1.3 via DERP 1.",flush=True)
while True: time.sleep(.1)
""")
    mock.chmod(0o700)
    ctl = d/"legacytailctl"
    daemon = d/"legacytaild"

    def cmd(command, good=True):
        p = subprocess.run([str(ctl),command],capture_output=True,text=True,timeout=4)
        assert (p.returncode==0) == good, (command,p.stdout,p.stderr,p.returncode)
        return json.loads(p.stdout) if p.stdout.startswith("{") else p.stdout

    def wait_state(state, timeout=8):
        for _ in range(int(timeout*20)):
            res=cmd("status")
            if res["state"]==state:return res
            time.sleep(.05)
        raise AssertionError(res)

    def launch():
        process=subprocess.Popen([str(daemon)],env={**os.environ,"UNTRUSTED_ENV":"x","LEGACYTAIL_ALLOW_INSECURE_DERP":"1"})
        for _ in range(100):
            if paths["LT_SOCKET"].exists(): break
            time.sleep(.02)
        assert process.poll() is None
        return process

    def raw(data):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2);s.connect(str(paths["LT_SOCKET"]));s.sendall(data)
            return json.loads(s.makefile().readline())

    p=launch()
    try:
        assert wait_state("stopped")["autostart"] is False
        assert cmd("start",False)["ok"] is False
        assert raw(b"START arbitrary\n")["ok"] is False
        assert raw(b"STATUS\nSTOP\n")["ok"] is False
        assert raw(b"X"*64+b"\n")["ok"] is False
        assert subprocess.run([str(daemon)],capture_output=True,timeout=3).returncode!=0
        assert cmd("status")["state"]=="stopped"
        paths["LT_TEST_IDENTITY"].write_bytes(b"x"*64)
        paths["LT_TEST_IDENTITY"].chmod(0o600)
        assert "copied" in cmd("migrate-test-identity")
        cmd("migrate-test-identity",False)
        assert paths["LT_IDENTITY"].read_bytes()==b"x"*64
        assert paths["LT_TEST_IDENTITY"].exists()
        paths["LT_IDENTITY"].chmod(0o644)
        cmd("start",False)
        paths["LT_IDENTITY"].chmod(0o600)
        cmd("start")
        status=wait_state("connected")
        assert status["address"]=="100.64.1.2/32" and status["pid"]>0
        assert (d/"mock-mode").read_text()=="0"
        assert cmd("peers")["peers"]==[{"address":"100.64.1.3","route":"DERP"}]
        cmd("insecure-on",False)
        os.kill(status["pid"],9)
        new=wait_state("connected")
        # Reconnect may occur after the first status observation.
        for _ in range(100):
            if new["pid"]!=status["pid"] and new["state"]=="connected":break
            time.sleep(.05);new=cmd("status")
        assert new["pid"]!=status["pid"] and new["state"]=="connected"
        cmd("stop");wait_state("stopped")
        assert cmd("peers")["peers"]==[]
        assert cmd("insecure-on")["insecureDerp"]
        assert cmd("autostart-on")["autostart"]
        cmd("start");wait_state("connected")
        assert (d/"mock-mode").read_text()=="1"
        p.terminate();p.wait(timeout=10)
        assert not paths["LT_SOCKET"].exists()
        p=launch()
        assert wait_state("connected")["autostart"]
        cmd("autostart-off");cmd("stop");wait_state("stopped")
        cmd("insecure-off")
        p.terminate();p.wait(timeout=10)
        p=launch()
        assert wait_state("stopped")["insecureDerp"] is False
        print("service: secure identity migration, bounded protocol, explicit start/stop, retry, autostart, TLS opt-in passed")
    finally:
        if p.poll() is None:p.terminate();p.wait(timeout=10)
