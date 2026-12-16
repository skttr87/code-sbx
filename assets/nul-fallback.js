// code-sbx: node preload (NODE_OPTIONS --require) for sandboxes where the NUL device is closed to AppContainers.
// Written by code-sbx at every launch; local changes are replaced.
//
// libuv opens \\.\NUL for every stdio entry that is 'ignore'. On some Windows installs the NUL device has no ACE
// for AppContainers, so inside the sandbox that open fails and the spawn throws EPERM. When NUL cannot be opened
// (or CODESBX_NUL_FALLBACK=force, for tests) 'ignore' at stdio 0 is replaced by a pipe that is closed at once, and
// 'ignore' at stdio 1, 2 and 3+ by a per-spawn sink: a delete-on-close temp file (codesbx-sink-*.tmp in the
// sandbox TEMP) that the child writes to. The parent closes its handle right after the spawn, so the file is
// deleted by the system when the child closes it. Sinks need no reader (no EPIPE for a detached child, no
// buffering or maxBuffer cost in spawnSync). The child object shows null for these streams, as 'ignore' does.
// If no sink can be opened, stdio 1-2 fall back to a pipe that is read and dropped, and 3+ are left as they are.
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

  const fs = require('fs');
  const os = require('os');
  const path = require('path');
  let counter = 0;

  // A delete-on-close temp file for the child's ignored output; its fd, or null on any error (never throws).
  function openSink() {
    try {
      const name = `codesbx-sink-${process.pid}-${counter++}-${Math.random().toString(16).slice(2, 6).padEnd(4, '0')}.tmp`;
      const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.UV_FS_O_TEMPORARY || 0x40);
      return fs.openSync(path.join(os.tmpdir(), name), flags);
    } catch (e) { return null; }
  }
  function closeSink(fd) {
    if (fd === null) return;
    try { fs.closeSync(fd); } catch (e) { /* already gone */ }
  }

  // Indices that are 'ignore' in a stdio option (string or array; 0-2 for the string); null when there are none.
  function ignored(stdio) {
    if (stdio === 'ignore') return [0, 1, 2];
    if (!Array.isArray(stdio)) return null;
    const r = [];
    for (let i = 0; i < stdio.length; i++) if (stdio[i] === 'ignore') r.push(i);
    return r.length ? r : null;
  }

  // Async: spawn, exec, execFile and fork all end in ChildProcess.prototype.spawn.
  const proto = cp.ChildProcess.prototype;
  const origSpawn = proto.spawn;
  proto.spawn = function codesbxSpawn(options) {
    let idx = null;
    let sink = null;
    let copy = null;
    let done = null; // indices handled here
    try {
      idx = options && ignored(options.stdio);
      if (idx) {
        // a sink only when some output is ignored (stdin alone needs none)
        if (idx.some((i) => i > 0)) sink = openSink();
        const a = options.stdio === 'ignore' ? ['ignore', 'ignore', 'ignore'] : options.stdio.slice();
        while (a.length < 3) a.push('pipe');
        done = [];
        for (const i of idx) {
          if (i === 0) { a[0] = 'pipe'; done.push(0); }
          else if (sink !== null) { a[i] = sink; done.push(i); }
          else if (i < 3) { a[i] = 'pipe'; done.push(i); }
        }
        if (done.length) copy = Object.assign({}, options, { stdio: a });
      }
    } catch (e) { copy = null; }
    if (!copy) {
      closeSink(sink);
      return origSpawn.apply(this, arguments);
    }
    let ret;
    try {
      ret = origSpawn.call(this, copy);
    } finally { closeSink(sink); }
    try {
      for (const i of done) {
        const s = this.stdio && this.stdio[i];
        if (s) {
          if (i === 0) s.end();
          else { s.resume(); if (typeof s.unref === 'function') s.unref(); }
        }
        if (this.stdio) this.stdio[i] = null;
        if (i < 3) this[['stdin', 'stdout', 'stderr'][i]] = null;
      }
    } catch (e) { /* the child is running; leave it */ }
    return ret;
  };

  // Sync: spawnSync, execSync and execFileSync call the spawn_sync binding (module-local in child_process, so
  // the exports cannot be patched). The binding object is the same one process.binding() hands out; its spawn()
  // is looked up at every call. 'ignore' at 0 becomes a readable pipe (closed at once by the binding); at 1+ it
  // becomes the sink fd, so the dropped output costs neither buffer nor maxBuffer. Without a sink, 1-2 become
  // pipes and, when the caller asked for no output stream, maxBuffer is lifted (no ENOBUFS for a chatty child).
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
      let sink = null;
      try {
        const st = options && options.stdio;
        if (Array.isArray(st) && st.some((e) => e && e.type === 'ignore')) {
          if (st.some((e, i) => i > 0 && e && e.type === 'ignore')) sink = openSink();
          const a = st.slice();
          const piped = [];
          for (let i = 0; i < a.length; i++) {
            if (!(a[i] && a[i].type === 'ignore')) continue;
            if (i === 0) {
              a[0] = { type: 'pipe', readable: true, writable: false };
            } else if (sink !== null) {
              a[i] = { type: 'fd', fd: sink };
            } else if (i < 3) {
              a[i] = { type: 'pipe', readable: false, writable: true };
              piped.push(i);
            } else continue;
            (dropped || (dropped = [])).push(i);
          }
          if (dropped) {
            options.stdio = a;
            if (piped.length && ![1, 2].some((i) => a[i] && a[i].type === 'pipe' && !piped.includes(i))) {
              options.maxBuffer = Infinity;
            }
          }
        }
      } catch (e) { dropped = null; }
      let res;
      try {
        res = origSync.apply(this, arguments);
      } finally { closeSink(sink); }
      try {
        if (dropped && res && Array.isArray(res.output)) for (const i of dropped) res.output[i] = null;
      } catch (e) { /* keep the result */ }
      return res;
    };
  } catch (e) { /* sync spawns stay as they are */ }
}
