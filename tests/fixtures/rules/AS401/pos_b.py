# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
from os import system
from subprocess import check_output


def tool(name):
    system(f"echo {name}")
    return check_output(["ls", name], shell=True)
