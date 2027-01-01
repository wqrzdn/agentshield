# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
import pickle
import yaml


def tool(blob, text):
    return pickle.loads(blob), yaml.load(text, Loader=yaml.Loader)
