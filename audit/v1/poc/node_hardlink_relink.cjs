// Deterministic hard-link races against the Node.js implementation (1.0 re-verification).
//
// The attacker steps are injected at exact points of the guard's own fs calls (instrumented
// scheduler), i.e. this shows what happens when a concurrent attacker wins every race:
//   swap    before the guard opens root/t/sub/f.txt for an in-place change, f.txt is replaced by a
//           hard link to decoy/f.txt (a file outside the roots);
//   unlink  right after the open, the hard link f.txt is removed again, so fstat on the handle
//           reads a link count of 1;
//   relink  right after that fstat, the hard link is put back, so an lstat identity check of the
//           name sees the opened file again.
// Variant "missing": f.txt does not exist when the guard decides; the link appears before the
// open. Everything happens in a fresh fsguard-audit-* folder under the system temp folder; the
// "outside" file is a decoy created here.
'use strict';
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { Guard } = require('../../../node/dist/cjs/index.js');

const P = (S, ...p) => path.join(S, 'root', 't', 'sub', ...p);
const DECOY = (S) => path.join(S, 'decoy', 'f.txt');

function sandbox(existing) {
  const S = fs.mkdtempSync(path.join(os.tmpdir(), 'fsguard-audit-'));
  fs.mkdirSync(P(S), { recursive: true });
  fs.mkdirSync(path.join(S, 'decoy'));
  fs.mkdirSync(path.join(S, 'stash'));
  if (existing) {
    fs.writeFileSync(P(S, 'f.txt'), 'INSIDE');
  }
  fs.writeFileSync(DECOY(S), 'DECOY');
  return S;
}

const isTarget = (p) => String(p).endsWith('f.txt') && !String(p).includes('decoy');
const writes = (flags) => typeof flags === 'number' ? (flags & 3) !== 0 : /[wa+]/.test(String(flags));

function attacker(S, log) {
  const target = P(S, 'f.txt');
  return {
    swap() {
      try {
        if (fs.existsSync(target)) {
          fs.renameSync(target, path.join(S, 'stash', 'f.real'));
        }
        fs.linkSync(DECOY(S), target);
        log.push('swap:ok');
      } catch (e) {
        log.push(`swap:${e.code}`);
      }
    },
    unlink() {
      try {
        fs.unlinkSync(target);
        log.push('unlink:ok');
        return true;
      } catch (e) {
        log.push(`unlink:${e.code}`);
        return false;
      }
    },
    relink() {
      try {
        fs.linkSync(DECOY(S), target);
        log.push('relink:ok');
      } catch (e) {
        log.push(`relink:${e.code}`);
      }
    },
  };
}

// Installs the hooks; returns a function that removes them.
function hook(S, log, mode) {
  const a = attacker(S, log);
  const orig = { openSync: fs.openSync, fstatSync: fs.fstatSync, open: fsp.open };
  let armedFstat = false;
  let fired = false;
  fs.openSync = function (p, flags, ...rest) {
    if (!fired && isTarget(p) && writes(flags)) {
      fired = true;
      a.swap();
      const fd = orig.openSync.call(this, p, flags, ...rest);
      if (mode === 'relink' && a.unlink()) {
        armedFstat = true;
      }
      return fd;
    }
    return orig.openSync.call(this, p, flags, ...rest);
  };
  fs.fstatSync = function (...args) {
    const r = orig.fstatSync.apply(this, args);
    if (armedFstat) {
      armedFstat = false;
      log.push(`fstat:nlink=${r.nlink}`);
      a.relink();
    }
    return r;
  };
  fsp.open = async function (p, flags, ...rest) {
    if (!fired && isTarget(p) && writes(flags)) {
      fired = true;
      a.swap();
      const h = await orig.open.call(this, p, flags, ...rest);
      if (mode === 'relink' && a.unlink()) {
        const stat = h.stat.bind(h);
        h.stat = async (...sa) => {
          const r = await stat(...sa);
          log.push(`fstat:nlink=${r.nlink}`);
          a.relink();
          return r;
        };
      }
      return h;
    }
    return orig.open.call(this, p, flags, ...rest);
  };
  return () => Object.assign(fs, { openSync: orig.openSync, fstatSync: orig.fstatSync }) && (fsp.open = orig.open);
}

async function scenario(name, existing, action) {
  const S = sandbox(existing);
  const g = Guard.fromPolicy({ version: 1, roots: [{ path: path.join(S, 'root'), perms: 'read-write' }] }, {});
  const log = [];
  const unhook = hook(S, log, 'relink');
  let result;
  try {
    await action(g, P(S, 'f.txt'));
    result = 'ok';
  } catch (e) {
    result = `${e.code || e.name}`;
  } finally {
    unhook();
  }
  const decoy = fs.readFileSync(DECOY(S), 'utf8');
  const escaped = decoy !== 'DECOY';
  console.log(`${escaped ? 'ESCAPE' : 'safe  '} ${name}: guard ${result}; decoy ${JSON.stringify(decoy)}; attacker ${log.join(' ')}`);
  fs.rmSync(S, { recursive: true, force: true });
  return escaped;
}

const writeFd = (fd) => { fs.writeSync(fd, 'PWNED'); fs.closeSync(fd); };

async function main() {
  console.log(`node ${process.version} ${process.platform}-${process.arch}`);
  let escapes = 0;
  for (const existing of [true, false]) {
    const tag = existing ? 'existing' : 'missing';
    escapes += await scenario(`${tag} appendSync`, existing, (g, f) => g.appendSync(f, 'PWNED'));
    escapes += await scenario(`${tag} append`, existing, (g, f) => g.append(f, 'PWNED'));
    escapes += await scenario(`${tag} writeSync atomic:false`, existing, (g, f) => g.writeSync(f, 'PWNED', { atomic: false }));
    escapes += await scenario(`${tag} openSync a`, existing, (g, f) => writeFd(g.openSync(f, 'a')));
    escapes += await scenario(`${tag} openSync w`, existing, (g, f) => writeFd(g.openSync(f, 'w')));
    if (existing) {
      escapes += await scenario(`${tag} openSync r+`, existing, (g, f) => writeFd(g.openSync(f, 'r+')));
      escapes += await scenario(`${tag} open r+ (async)`, existing, async (g, f) => {
        const h = await g.open(f, 'r+');
        await h.write('PWNED');
        await h.close();
      });
    }
    escapes += await scenario(`${tag} open a (async)`, existing, async (g, f) => {
      const h = await g.open(f, 'a');
      await h.write('PWNED');
      await h.close();
    });
  }
  console.log(`escapes: ${escapes}`);
  process.exitCode = escapes ? 1 : 0;
}

main();
