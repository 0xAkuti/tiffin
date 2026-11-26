# SPDX-License-Identifier: Apache-2.0
"""tools/board -> (fake ssh) -> bridge/gate -> fake board."""

import os
import stat
import subprocess
import sys
from pathlib import Path

from fake_board import make_uf2
from test_gate import GATE, PY, REPO, env  # noqa: F401  (fixture)

BOARD = REPO / "tools" / "board"

FAKE_SSH = """#!/bin/sh
# Acts like sshd + ForceCommand: joins the remote args into SSH_ORIGINAL_COMMAND.
while [ $# -gt 0 ]; do
  case $1 in
    -o) shift 2 ;;
    -T) shift ;;
    --) shift; break ;;
    *) shift ;;   # host
  esac
done
SSH_ORIGINAL_COMMAND="$*" exec {py} -I {gate} --config "$FAKE_GATE_CONF"
"""


def run_board(e, *args, stdin=None):
    bindir = e.tmp / "bin"
    bindir.mkdir(exist_ok=True)
    ssh = bindir / "ssh"
    ssh.write_text(FAKE_SSH.format(py=PY, gate=GATE))
    ssh.chmod(ssh.stat().st_mode | stat.S_IEXEC)
    envv = dict(os.environ, PATH=f"{bindir}:/usr/bin:/bin", FAKE_GATE_CONF=str(e.cfg))
    p = subprocess.run([str(BOARD), *args], capture_output=True, env=envv, input=stdin, timeout=90)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def test_client_status(env):
    e = env()
    rc, out, err = run_board(e, "status")
    assert rc == 0 and "mode=bootloader" in out, out + err


def test_client_flash_multiple_files(env):
    e = env()
    a, b = e.tmp / "Loader.uf2", e.tmp / "apps.uf2"
    a.write_bytes(make_uf2(2, base=0x6006_0000))
    b.write_bytes(make_uf2(3))
    rc, out, err = run_board(e, "flash", str(a), str(b))
    assert rc == 0, out + err
    assert "OK flash name=bundle.uf2 blocks=5" in out
    assert e.board.mode == "xous"


def test_client_flash_name_sanitised(env):
    e = env()
    f = e.tmp / "My App (v2).uf2"
    f.write_bytes(make_uf2(1))
    rc, out, err = run_board(e, "flash", str(f))
    assert rc == 0, out + err
    assert "name=my-app--v2-.uf2" in out


def test_client_rejects_non_uf2_locally(env):
    e = env()
    f = e.tmp / "x.uf2"
    f.write_bytes(b"not a uf2")
    rc, out, err = run_board(e, "flash", str(f))
    assert rc == 2 and "not a UF2" in err


def test_client_console_joins_words(env):
    e = env()
    rc, out, err = run_board(e, "console", "echo", "hi", "there")
    assert rc == 0 and "hi there" in out, out + err


def test_client_error_propagates(env):
    e = env()
    e.board.unplug()
    rc, out, err = run_board(e, "console", "audit")
    assert rc == 1 and out.strip().endswith("ERR NO_DEVICE /dev/dabao not present".replace("/dev/dabao", e.board.dev_link))
