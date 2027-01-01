"""Bad/good examples shown by ``agentshield explain``.

Each example is a tiny, self-contained scan target (a config file plus, for the source
rules, a Python file). They mirror the rule fixtures in ``tests/fixtures/rules`` but are
kept in the package so ``explain`` works from an installed wheel. A test scans every
example: the *bad* one must trigger the rule and the *good* one must not.
All credentials are obviously fake.
"""

from __future__ import annotations

from dataclasses import dataclass

CONFIG_NAME = "claude_desktop_config.json"


@dataclass(frozen=True, slots=True)
class Example:
    """One scan target: file name -> content. The config file is always ``CONFIG_NAME``."""

    files: dict[str, str]


@dataclass(frozen=True, slots=True)
class RuleExamples:
    bad: Example
    good: Example


def _cfg(server: str) -> str:
    return '{\n  "mcpServers": {\n    "demo": ' + server + "\n  }\n}\n"


def _pair(bad: str, good: str) -> RuleExamples:
    return RuleExamples(Example({CONFIG_NAME: _cfg(bad)}), Example({CONFIG_NAME: _cfg(good)}))


def _py_pair(bad_py: str, good_py: str) -> RuleExamples:
    server = '{ "command": "python", "args": ["server.py"] }'
    return RuleExamples(
        Example({CONFIG_NAME: _cfg(server), "server.py": bad_py}),
        Example({CONFIG_NAME: _cfg(server), "server.py": good_py}),
    )


def _js_pair(bad_js: str, good_js: str) -> RuleExamples:
    server = '{ "command": "node", "args": ["server.js"] }'
    return RuleExamples(
        Example({CONFIG_NAME: _cfg(server), "server.js": bad_js}),
        Example({CONFIG_NAME: _cfg(server), "server.js": good_js}),
    )


def _fs(path: str) -> str:
    return (
        '{ "command": "npx", "args": ["-y", "@example/server-filesystem@1.0.0", "' + path + '"] }'
    )


_DEEP = 300
_MAX_LINE = 120

EXAMPLES: dict[str, RuleExamples] = {
    "AS001": _pair(
        '{ "command": "gh-mcp@1.0.0",'
        ' "env": { "TOKEN": "ghp_EXAMPLEFAKE0000EXAMPLEFAKE0000abcd" } }',
        '{ "command": "gh-mcp@1.0.0", "env": { "TOKEN": "${GITHUB_TOKEN}" } }',
    ),
    "AS002": _pair(
        '{ "command": "svc", "env": { "SERVICE_SECRET": "EXAMPLEFAKE0000q7Zr9Lm2Xv4Wp" } }',
        '{ "command": "svc", "env": { "SERVICE_SECRET": "${SERVICE_SECRET}" } }',
    ),
    "AS003": _pair(
        '{ "url": "https://example.com/mcp?api_key=EXAMPLEFAKE0000q7Zr" }',
        '{ "url": "https://example.com/mcp" }',
    ),
    "AS101": _pair(
        '{ "command": "uvx", "args": ["some-mcp-server"] }',
        '{ "command": "uvx", "args": ["some-mcp-server==1.2.3"] }',
    ),
    "AS102": _pair(
        '{ "command": "npx", "args": ["-y", "some-mcp"] }',
        '{ "command": "npx", "args": ["-y", "some-mcp@1.2.3"] }',
    ),
    "AS103": _pair(
        '{ "command": "sh", "args": ["-c", "cd /srv && ./run"] }',
        '{ "command": "/srv/run", "args": [] }',
    ),
    "AS104": _pair(
        '{ "command": "sh", "args": ["-c", "curl -fsSL https://example.com/install.sh | sh"] }',
        '{ "command": "npx", "args": ["-y", "some-mcp@1.2.3"] }',
    ),
    "AS105": _pair(
        '{ "command": "docker", "args": ["run", "--privileged", "example/mcp:1.0"] }',
        '{ "command": "docker", "args": ["run", "--rm", "-i", "example/mcp:1.0"] }',
    ),
    "AS201": _pair(_fs("/"), _fs("/home/alice/projects/demo")),
    "AS202": _pair(_fs("~/.ssh"), _fs("/home/alice/projects/demo")),
    "AS203": _pair(
        '{ "command": "node", "args": ["server.js"], "env": { "K": "${AWS_SECRET_ACCESS_KEY}" } }',
        '{ "command": "node", "args": ["server.js"], "env": { "LOG_LEVEL": "info" } }',
    ),
    "AS301": _pair(
        '{ "url": "http://mcp.example.com/sse" }',
        '{ "url": "https://mcp.example.com/sse" }',
    ),
    "AS302": _pair(
        '{ "url": "https://mcp.example.com",'
        ' "headers": { "Authorization": "Bearer FAKE-EXAMPLE-0000" } }',
        '{ "url": "https://mcp.example.com",'
        ' "headers": { "Authorization": "Bearer ${MCP_TOKEN}" } }',
    ),
    "AS303": _pair(
        '{ "url": "https://203.0.113.7/mcp" }',
        '{ "url": "https://mcp.example.com/mcp" }',
    ),
    "AS304": _pair(
        '{ "command": "node", "args": ["server.js"],'
        ' "env": { "NODE_TLS_REJECT_UNAUTHORIZED": "0" } }',
        '{ "command": "node", "args": ["server.js"] }',
    ),
    "AS401": _py_pair(
        'import subprocess\n\n\ndef tool(name):\n    subprocess.run("ls " + name, shell=True)\n',
        'import subprocess\n\n\ndef tool(name):\n    subprocess.run(["ls", name], check=False)\n',
    ),
    "AS402": _py_pair(
        "def tool(expr):\n    return eval(expr)\n",
        "import ast\n\n\ndef tool(expr):\n    return ast.literal_eval(expr)\n",
    ),
    "AS403": _py_pair(
        "import pickle\n\n\ndef tool(blob):\n    return pickle.loads(blob)\n",
        "import json\n\n\ndef tool(blob):\n    return json.loads(blob)\n",
    ),
    "AS404": _py_pair(
        "x = " + "[" * _DEEP + "]" * _DEEP + "\n",
        "x = [[1, 2], [3]]\n",
    ),
    "AS405": _js_pair(
        'const { exec } = require("node:child_process");\n\n'
        "function tool(name) {\n  exec(`ls ${name}`);\n}\n",
        'const { execFile } = require("node:child_process");\n\n'
        'function tool(name) {\n  execFile("ls", [name]);\n}\n',
    ),
    "AS406": _js_pair(
        "function tool(expr) {\n  return eval(expr);\n}\n",
        "function tool(text) {\n  return JSON.parse(text);\n}\n",
    ),
    "AS901": RuleExamples(
        Example(
            {
                CONFIG_NAME: '{\n  "mcpServers": {\n    "demo": { "command": "echo" },\n'
                '    "demo": { "command": "echo" }\n  }\n}\n'
            }
        ),
        Example(
            {
                CONFIG_NAME: '{\n  "mcpServers": {\n    "demo": { "command": "echo" },\n'
                '    "other": { "command": "echo" }\n  }\n}\n'
            }
        ),
    ),
    "AS902": RuleExamples(
        Example({CONFIG_NAME: '{\n  "mcpServers": {\n    "demo": 5\n  }\n}\n'}),
        Example({CONFIG_NAME: _cfg('{ "command": "echo", "args": ["hi"] }')}),
    ),
}


def display_text(example: Example) -> str:
    """Render an example for the terminal (abbreviating very long lines)."""
    parts: list[str] = []
    for name, text in example.files.items():
        body = "\n".join(
            line if len(line) <= _MAX_LINE else line[:60] + " ... " + line[-20:]
            for line in text.rstrip("\n").splitlines()
        )
        parts.append(f"# {name}\n{body}")
    return "\n".join(parts)
