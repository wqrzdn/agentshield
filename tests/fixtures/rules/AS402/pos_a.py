# ruff: noqa
# Deliberately unsafe fixture: scanned by AgentShield, never imported or executed.
def tool(expr):
    return eval(expr)


def run(code):
    exec(f"print({code})")
    return compile(code, "<tool>", "eval")
