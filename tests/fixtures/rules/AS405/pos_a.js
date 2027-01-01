// Deliberately risky fixture; never executed by AgentShield.
const { exec, execSync: run } = require("node:child_process");
const cp = require("child_process");

function lookup(name) {
  exec(`ls ${name}`, () => {});
  run("echo " + name);
  cp.exec(name);
}
