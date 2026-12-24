// CommonJS evasions; every line tagged EV: should be reported.
const name = 'fs';
require(name).rmSync('x'); // EV:cjs-require-variable
require(`fs`).rmSync('x'); // EV:cjs-require-template
module.require('fs').rmSync('x'); // EV:cjs-module-require
require('original-fs').rmSync('x'); // EV:cjs-original-fs
require('fs/promises').rm('x'); // EV:cjs-fs-promises
require('node:fs').rmSync('x'); // EV:cjs-control
