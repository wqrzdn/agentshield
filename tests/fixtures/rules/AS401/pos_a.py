# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
import os
import subprocess as sp


def tool(name):
    sp.run("ls " + name, shell=True)
    os.system("echo " + name)
    return os.popen("whoami").read()
