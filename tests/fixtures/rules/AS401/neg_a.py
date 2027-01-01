# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
import subprocess


def tool(name):
    subprocess.run(["ls", name], check=True)
    subprocess.run(["ls"], shell=False)
    return os_system("not the os module")


def os_system(text):
    return text
