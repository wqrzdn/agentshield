# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
import marshal
import yaml
from pickle import load


def tool(handle, text):
    yaml.load(text)
    yaml.unsafe_load(text)
    return marshal.loads(handle.read()), load(handle)
