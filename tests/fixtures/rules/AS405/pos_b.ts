import { spawn } from "node:child_process";
import * as proc from "child_process";

export function tool(cmd: string) {
  spawn(cmd, [], { shell: true });
  proc.execSync(cmd);
}
