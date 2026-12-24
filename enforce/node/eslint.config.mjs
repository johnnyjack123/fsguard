// fsguard enforcement for Node.js and TypeScript (ESLint >= 9.37, flat config). Every file-system
// access must go through fsguard's Guard. Use the default export as it is, or merge `fsguardRules`
// into your own config. A justified exception, with the rule ESLint reported:
// `// eslint-disable-next-line no-restricted-imports -- fsguard: allow(<reason>)`.
//
// TypeScript: the default export also covers .ts, .mts, .cts and .tsx, which ESLint parses only with
// typescript-eslint's parser (typescript-eslint's shared configs set it already). Without a parser
// every TypeScript file fails to parse; with this file saved as fsguard.eslint.config.mjs:
//   import tseslint from 'typescript-eslint';
//   import fsguard from './fsguard.eslint.config.mjs';
//   export default [...fsguard, { files: ['**/*.{ts,mts,cts,tsx}'], languageOptions: { parser: tseslint.parser } }];
// `import type` from node:fs stays allowed; `import fs = require('fs')` is flagged.
//
// Flat config replaces rule options instead of merging them: if your config sets
// no-restricted-imports or no-restricted-syntax as well, concatenate the option lists, for example
// `['error', ...fsguardRules['no-restricted-syntax'].slice(1), ...yourSelectors]`.
//
// ESLint cannot follow values: `fs['rm' + 'Sync']`, `Reflect.get(fs, 'rmSync')`, a module name in a
// variable (see the optional block below), `const r = createRequire(url); r('fs')`, `new Function`
// and `eval` stay unseen. tools/bypass_scan.py checks more forms; run both in CI.

const message = "Use fsguard's Guard for every file-system access.";

// Modules that touch the file system directly, including popular wrappers around node:fs.
const bannedModules = [
  'fs',
  'fs/promises',
  'node:fs',
  'node:fs/promises',
  // Electron's unpatched fs.
  'original-fs',
  // Opens database files by path.
  'node:sqlite',
  'fs-extra',
  'fs-extra/esm',
  'graceful-fs',
  'rimraf',
  'del',
  'mkdirp',
  'make-dir',
  'move-file',
  'cpy',
  'trash',
  'write-file-atomic',
  // Optional: programs can change any file (`rm -rf`, `del /s`). Banning child_process flags every
  // program start, which is too much for most applications; the bypass scanner flags file commands
  // run through processes either way. Uncomment in projects that start no programs.
  // 'child_process',
  // 'node:child_process',
];

// esquery regex literals take escapes; a slash must be escaped.
const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const moduleRegex = `/^(${bannedModules.map(escapeRegex).join('|')})$/`;

// require('fs'), module.require('fs') and createRequire(url)('fs'), with a string or a template
// literal without substitutions.
const requireCall = [
  "[callee.name='require']",
  "[callee.object.name='module'][callee.property.name='require']",
  "[callee.callee.name='createRequire']",
  "[callee.callee.property.name='createRequire']",
].join(', ');
const bannedArgument = `[arguments.0.value=${moduleRegex}], [arguments.0.quasis.0.value.cooked=${moduleRegex}]`;

// process.binding and process.getBuiltinModule hand out fs with any argument; process.chdir changes
// what every relative path means (reading it with process.cwd() stays allowed). Each is caught as
// process.x, process['x'], globalThis.process.x, require('node:process').x, destructured from
// process, and imported by name from node:process.
const processModule = '/^(node:)?process$/';
const processObject = `[object.name='process'], [object.property.name='process'], [object.callee.name='require'][object.arguments.0.value=${processModule}]`;
const processInit = `[init.name='process'], [init.property.name='process'], [init.callee.name='require'][init.arguments.0.value=${processModule}]`;
const processMemberSelectors = (members, text) => [
  {
    selector: `MemberExpression:matches(${processObject}):matches([computed=false][property.name=${members}], [property.value=${members}])`,
    message: text,
  },
  { selector: `VariableDeclarator:matches(${processInit}) > ObjectPattern > Property[key.name=${members}]`, message: text },
  {
    selector: `ImportDeclaration[source.value=${processModule}] > ImportSpecifier:matches([imported.name=${members}], [imported.value=${members}])`,
    message: text,
  },
];
const chdirMessage = "process.chdir changes what every relative path means; pass absolute paths to fsguard's Guard.";

export const fsguardRules = {
  'no-restricted-imports': [
    'error',
    { paths: bannedModules.map((name) => ({ name, message, allowTypeImports: true })) },
  ],
  'no-restricted-syntax': [
    'error',
    { selector: `CallExpression:matches(${requireCall}):matches(${bannedArgument})`, message },
    { selector: `ImportExpression:matches([source.value=${moduleRegex}], [source.quasis.0.value.cooked=${moduleRegex}])`, message },
    ...processMemberSelectors('/^(binding|_linkedBinding|getBuiltinModule)$/', message),
    ...processMemberSelectors('/^chdir$/', chdirMessage),
    // Optional: require() and import() with a computed module name can load node:fs unseen. Banning
    // them flags plugin loaders and lazy imports too; uncomment in projects that have none.
    // {
    //   selector: `CallExpression:matches(${requireCall}):not([arguments.0.type='Literal'], [arguments.0.type='TemplateLiteral'][arguments.0.expressions.length=0])`,
    //   message: 'Load modules by a literal name, so fsguard enforcement can see them.',
    // },
    // {
    //   selector: "ImportExpression:not([source.type='Literal'], [source.type='TemplateLiteral'][source.expressions.length=0])",
    //   message: 'Load modules by a literal name, so fsguard enforcement can see them.',
    // },
  ],
};

export default [
  {
    files: ['**/*.{js,mjs,cjs,jsx,ts,mts,cts,tsx}'],
    rules: fsguardRules,
  },
];
