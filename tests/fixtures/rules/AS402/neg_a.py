# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
import ast


def tool(expr):
    exec("print('constant')")
    return ast.literal_eval(expr)
