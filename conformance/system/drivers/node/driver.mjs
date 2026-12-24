// Tier-2 driver for fsguard (Node.js): runs a JSON request of operations, prints JSON results.
// Protocol: conformance/system/README.md ("Drivers"). Uses node/dist of this checkout (npm run build).
// `prep` and the sync files deliberately use plain fs calls: they belong to the harness.
import fs from 'node:fs';
import nodePath from 'node:path';
import { Guard, FsGuardError } from '../../../../node/dist/esm/index.js';

const prep = (cmds) => {
  for (const c of cmds ?? []) {
    try {
      if (c.mkdir) fs.mkdirSync(c.mkdir, { recursive: true });
      else if (c.file) fs.writeFileSync(c.file, c.content ?? '');
      else if (c.remove) fs.unlinkSync(c.remove);
    } catch { /* the attacker may have moved the folder; the next iteration retries */ }
  }
};

// Pause protocol with the attacker: no swap is in flight while `prep` runs.
const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
const syncPause = (d, i) => {
  if (!d) return;
  fs.writeFileSync(d + '/pause.' + i, '');
  const t = Date.now();
  while (!fs.existsSync(d + '/paused.' + i) && Date.now() - t < 10000) Atomics.wait(sleepBuf, 0, 0, 0.2);
};
const syncResume = (d, i) => {
  if (!d) return;
  for (const n of ['paused.' + i, 'pause.' + i]) { try { fs.unlinkSync(d + '/' + n); } catch { /* already gone */ } }
};

const modeOf = (p) => process.platform === 'win32' ? null : '0o' + (fs.lstatSync(p).mode & 0o7777).toString(8);

function perform(g, st) {
  const { op, path, target } = st;
  const content = st.content ?? '';
  const o = st.options ?? {};
  switch (op) {
    case 'read': return { content: g.readSync(path).toString('utf8') };
    case 'write': g.writeSync(path, content, { atomic: o.atomic ?? true, overwrite: o.overwrite ?? true, createParents: o.create_parents ?? false, backup: o.backup, fsync: o.fsync ?? false }); return {};
    case 'append': g.appendSync(path, content, { create: o.create ?? true }); return {};
    case 'create_dir': g.createDirSync(path, { parents: o.parents ?? false, existOk: o.exist_ok ?? false, marker: o.marker ?? false }); return {};
    case 'list_dir': {
      const entries = g.listDirSync(path);
      return { entries: entries.map((e) => e.name), kinds: Object.fromEntries(entries.map((e) => [e.name, e.kind])) };
    }
    case 'metadata': { const m = g.metadataSync(path); return { kind: m.kind, size: m.size }; }
    case 'exists': return { value: g.existsSync(path) };
    case 'copy': g.copySync(path, target, { overwrite: o.overwrite ?? false }); return {};
    case 'rename': g.renameSync(path, target, { overwrite: o.overwrite ?? false }); return {};
    case 'delete_file': g.deleteFileSync(path, { permanent: o.permanent ?? false }); return {};
    case 'delete_dir': g.deleteDirSync(path, { permanent: o.permanent ?? false }); return {};
    case 'delete_tree': {
      const s = g.deleteTreeSync(path, { maxFiles: o.max_files, maxBytes: o.max_bytes, requireMarker: o.require_marker, contentsOnly: o.contents_only ?? false, missingOk: o.missing_ok ?? false, permanent: o.permanent ?? false });
      return { stats: { files: s.files, dirs: s.dirs, bytes: s.bytes } };
    }
    case 'open': {
      const fd = g.openSync(path, st.mode);
      try {
        if (st.content !== undefined) { fs.writeSync(fd, content); return {}; }
        return { content: fs.readFileSync(fd).toString('utf8') };
      } finally { fs.closeSync(fd); }
    }
    case 'temp_file': { g.enableTemp(); const p = g.tempFileSync('t', '.tmp'); return { path: p, mode: modeOf(p), parent_mode: modeOf(nodePath.dirname(p)) }; }
    case 'temp_dir': { g.enableTemp(); const p = g.tempDirSync('d'); return { path: p, mode: modeOf(p), parent_mode: modeOf(nodePath.dirname(p)) }; }
    case 'close': g.close(); return {};
    case 'explain': { const d = g.explain(st.for, path, target); return { allowed: d.allowed, code: d.code, path: d.path }; }
    default: throw new Error('bad op ' + op);
  }
}

function run(g, st) {
  try { return { ok: true, value: perform(g, st) }; }
  catch (e) {
    if (e instanceof FsGuardError) return { error: e.code, msg: e.message };
    return { error: 'exception:' + (e?.code ?? e?.name), msg: String(e?.message ?? e) };
  }
}

const req = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
let g;
try { g = Guard.fromPolicy(req.policy, {}); }
catch (e) { console.log(JSON.stringify({ policy_error: e.code, msg: e.message })); process.exit(0); }
const out = [];
for (const st of req.steps) {
  const repeat = st.repeat ?? 1;
  const until = st.until_file;
  if (repeat === 1 && until === undefined) { prep(st.prep); out.push(run(g, st)); continue; }
  const counts = {}, msgs = {};
  let i = 0;
  while ((until ? !fs.existsSync(until) : true) && i < repeat) {
    syncPause(st.sync, i);
    prep(st.prep);
    syncResume(st.sync, i);
    const r = run(g, st);
    const k = r.ok ? (r.value && typeof r.value.content === 'string' ? 'ok:' + r.value.content.slice(0, 16) : 'ok') : r.error;
    if (!r.ok && !(k in msgs)) msgs[k] = r.msg;
    counts[k] = (counts[k] ?? 0) + 1;
    i++;
  }
  out.push({ counts, msgs, iterations: i });
}
try { g.close?.(); } catch { /* already closed by a step */ }
console.log(JSON.stringify(out));
