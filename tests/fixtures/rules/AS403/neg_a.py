# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
import json
import yaml


def tool(text):
    yaml.load(text, Loader=yaml.SafeLoader)
    yaml.load(text, yaml.CSafeLoader)
    return json.loads(text), yaml.safe_load(text)
