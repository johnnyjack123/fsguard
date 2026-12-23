// fsguard enforcement for Node.js (ESLint >= 9, flat config). Merge `fsguardRules` into your own
// config, for TypeScript next to typescript-eslint's configs. Every file-system access must go
// through fsguard's Guard. A justified exception:
// `// eslint-disable-next-line no-restricted-imports -- fsguard: allow(<reason>)`.

const message = "Use fsguard's Guard for every file-system access.";

// Modules that touch the file system directly, including popular wrappers around node:fs.
const bannedModules = [
  'fs',
  'fs/promises',
  'node:fs',
  'node:fs/promises',
  'fs-extra',
  'graceful-fs',
  'rimraf',
  'del',
  'mkdirp',
  'make-dir',
  'move-file',
  'cpy',
  'trash',
  'write-file-atomic',
];

// esquery regex literals cannot contain an unescaped slash.
const moduleRegex = '^(node:)?fs(\\/promises)?$|^(fs-extra|graceful-fs|rimraf|del|mkdirp|make-dir|move-file|cpy|trash|write-file-atomic)$';

export const fsguardRules = {
  'no-restricted-imports': ['error', { paths: bannedModules.map((name) => ({ name, message })) }],
  'no-restricted-syntax': [
    'error',
    { selector: `CallExpression[callee.name='require'][arguments.0.value=/${moduleRegex}/]`, message },
    { selector: `ImportExpression[source.value=/${moduleRegex}/]`, message },
    { selector: "CallExpression[callee.object.name='process'][callee.property.name='binding']", message },
  ],
};

export default [
  {
    files: ['**/*.{js,mjs,cjs,jsx}'],
    rules: fsguardRules,
  },
];
