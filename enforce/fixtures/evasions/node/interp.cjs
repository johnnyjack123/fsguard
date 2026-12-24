// require inside a template literal substitution; every line tagged EV: should be reported.
const msg = `${require('fs').rmSync('x')}`; // EV:cjs-require-in-template
