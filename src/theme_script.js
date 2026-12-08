(function () {
'use strict';
try {
  if (location.origin !== '__IDE_ORIGIN__' || window.top !== window) { return; }
  var last = '';
  // computed colour -> '#rrggbb' (null for transparent or anything else)
  var rgb = function (v) {
    try {
      var e = document.createElement('span');
      e.style.color = v;
      document.documentElement.appendChild(e);
      var c = getComputedStyle(e).color;
      e.remove();
      var m = /^rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?/.exec(c);
      if (!m || (m[4] !== undefined && +m[4] === 0)) { return null; }
      var h = function (n) { n = Math.max(0, Math.min(255, +n)); return (n < 16 ? '0' : '') + n.toString(16); };
      return '#' + h(m[1]) + h(m[2]) + h(m[3]);
    } catch (e) { return null; }
  };
  // the title bar's own computed colour first, then the theme variables
  var pick = function (bar, prop, names) {
    var root = document.querySelector('.monaco-workbench') || document.body;
    if (bar) { var r = rgb(getComputedStyle(bar)[prop]); if (r) { return r; } }
    var cs = getComputedStyle(root);
    for (var i = 0; i < names.length; i++) {
      var v = cs.getPropertyValue(names[i]).trim();
      if (v) { var r2 = rgb(v); if (r2) { return r2; } }
    }
    return null;
  };
  var post = function () {
    try {
      var root = document.querySelector('.monaco-workbench') || document.body;
      var cl = root.classList;
      var kind = cl.contains('hc-black') ? 'hc-dark' : cl.contains('hc-light') ? 'hc-light' : cl.contains('vs-dark') ? 'dark' : cl.contains('vs') ? 'light' : null;
      var bar = document.querySelector('.part.titlebar');
      var bg = pick(bar, 'backgroundColor', ['--vscode-titleBar-activeBackground', '--vscode-editor-background']);
      var fg = pick(bar, 'color', ['--vscode-titleBar-activeForeground', '--vscode-foreground']);
      if (!kind || !bg || !fg) { return; }
      var key = kind + bg + fg;
      if (key === last) { return; }
      last = key;
      window.chrome.webview.postMessage({ type: 'codesbx-theme', kind: kind, bg: bg, fg: fg });
    } catch (e) {}
  };
  var timer = 0;
  var soon = function () { if (!timer) { timer = setTimeout(function () { timer = 0; post(); }, 200); } };
  // the workbench element carries the theme class (`vs`, `vs-dark`, `hc-black`, `hc-light`); watch only its
  // class attribute and the document head (the theme's style rules), not the whole page
  var watchRoot = function (root) {
    new MutationObserver(soon).observe(root, { attributes: true, attributeFilter: ['class'] });
    if (document.head) { new MutationObserver(soon).observe(document.head, { childList: true, subtree: true, characterData: true }); }
    soon();
  };
  var findRoot = function () {
    var root = document.querySelector('.monaco-workbench');
    if (root) { watchRoot(root); return true; }
    return false;
  };
  var start = function () {
    if (!document.body) { return false; }
    if (!findRoot()) {
      var w = new MutationObserver(function () { if (findRoot()) { w.disconnect(); } });
      w.observe(document.body, { childList: true, subtree: true });
    }
    return true;
  };
  if (!start()) {
    var d = new MutationObserver(function () { if (start()) { d.disconnect(); } });
    // the script runs before the document element exists: observe the document itself
    d.observe(document, { childList: true, subtree: true });
  }
} catch (e) { console.error('code-sbx theme: ' + e); }
})();
