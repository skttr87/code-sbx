// code-sbx: node preload (NODE_OPTIONS --require) for sandboxes where the NUL device is closed to AppContainers.
// Written by code-sbx at every launch; local changes are replaced.
//
// libuv opens \\.\NUL for every stdio entry that is 'ignore'. On some Windows installs the NUL device has no ACE
// for AppContainers, so inside the sandbox that open fails and the spawn throws EPERM. When NUL cannot be opened
// (or CODESBX_NUL_FALLBACK=force, for tests) 'ignore' at stdio 0-2 is replaced by a pipe that is closed (stdin)
// or read and dropped (stdout, stderr), and the child object then shows null for it, as 'ignore' does.
// When NUL opens, nothing is changed. Nothing here may throw: on any error node is left as it is.
'use strict';
try {
  const KEY = Symbol.for('code-sbx.nul-fallback');
  if (!globalThis[KEY]) {
    globalThis[KEY] = true;
    const fs = require('fs');
    let need = process.env.CODESBX_NUL_FALLBACK === 'force';
    if (!need) {
      try { fs.closeSync(fs.openSync('\\\\.\\NUL', 'r+')); } catch (e) { need = true; }
    }
    if (need) install();
  }
} catch (e) { /* leave node untouched */ }

function install() {
  const cp = require('child_process');

  // Indices 0-2 that are 'ignore' in a stdio option (string or array); null when there are none.
  function ignored(stdio) {
    if (stdio === 'ignore') return [0, 1, 2];
    if (!Array.isArray(stdio)) return null;
    const r = [];
    for (let i = 0; i < 3 && i < stdio.length; i++) if (stdio[i] === 'ignore') r.push(i);
    return r.length ? r : null;
  }
  function piped(stdio, idx) {
    const a = stdio === 'ignore' ? ['ignore', 'ignore', 'ignore'] : stdio.slice();
    while (a.length < 3) a.push('pipe');
    for (const i of idx) a[i] = 'pipe';
    return a;
  }

  // Async: spawn, exec, execFile and fork all end in ChildProcess.prototype.spawn.
  const proto = cp.ChildProcess.prototype;
  const origSpawn = proto.spawn;
  proto.spawn = function codesbxSpawn(options) {
    let idx = null;
    try { idx = options && ignored(options.stdio); } catch (e) { idx = null; }
    if (!idx) return origSpawn.apply(this, arguments);
    const copy = Object.assign({}, options, { stdio: piped(options.stdio, idx) });
    const ret = origSpawn.call(this, copy);
    try {
      for (const i of idx) {
        const s = this.stdio && this.stdio[i];
        if (s) {
          if (i === 0) s.end();
          else { s.resume(); if (typeof s.unref === 'function') s.unref(); }
        }
        if (this.stdio) this.stdio[i] = null;
        this[['stdin', 'stdout', 'stderr'][i]] = null;
      }
    } catch (e) { /* the child is running; leave it */ }
    return ret;
  };

  // Sync: spawnSync, execSync and execFileSync call the spawn_sync binding (module-local in child_process, so
  // the exports cannot be patched). The binding object is the same one process.binding() hands out; its spawn()
  // is looked up at every call. Entries of type 'ignore' become pipes and their output is dropped afterwards.
  // maxBuffer only matters for the stream(s) the caller really asked for; with none, it is lifted so a chatty
  // child with ignored output is not killed (ENOBUFS).
  try {
    const nodeEmit = process.emitWarning;
    let b;
    try {
      process.emitWarning = function () {}; // process.binding is deprecated: no warning from our own use
      b = process.binding('spawn_sync');
    } finally { process.emitWarning = nodeEmit; }
    const origSync = b.spawn;
    b.spawn = function codesbxSpawnSync(options) {
      let dropped = null;
      try {
        const st = options && options.stdio;
        if (Array.isArray(st)) {
          for (let i = 0; i < 3 && i < st.length; i++) {
            if (st[i] && st[i].type === 'ignore') {
              (dropped || (dropped = [])).push(i);
              st[i] = i === 0
                ? { type: 'pipe', readable: true, writable: false }
                : { type: 'pipe', readable: false, writable: true };
            }
          }
          if (dropped && ![1, 2].some((i) => st[i] && st[i].type === 'pipe' && !dropped.includes(i))) {
            options.maxBuffer = Infinity;
          }
        }
      } catch (e) { dropped = null; }
      const res = origSync.apply(this, arguments);
      try {
        if (dropped && res && Array.isArray(res.output)) for (const i of dropped) res.output[i] = null;
      } catch (e) { /* keep the result */ }
      return res;
    };
  } catch (e) { /* sync spawns stay as they are */ }
}
