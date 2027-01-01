// Deliberately risky fixture; never executed by AgentShield.
function calc(expr) {
  return eval(expr);
}
const make = (body) => new Function("a", body);
