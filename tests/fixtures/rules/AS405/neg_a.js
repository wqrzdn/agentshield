const { exec, execFile } = require("node:child_process");
// exec(`rm -rf ${dir}`) in a comment is not a call
exec("ls -la");
exec(`ls -la`);
execFile("ls", ["-la", process.argv[2]]);
const text = "exec(`ls ${x}`)";
function exec2(cmd) { return cmd; }
exec2(`ls ${text}`);
const other = { exec(cmd) { return cmd; } };
other.exec(`ls ${text}`);
