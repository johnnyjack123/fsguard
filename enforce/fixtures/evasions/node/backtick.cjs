// A backtick inside a regular expression literal; every line tagged EV: should be reported.
const re = /`/;
const fs = require('fs'); // EV:cjs-require-after-backtick-regex
fs.rmSync('x');
