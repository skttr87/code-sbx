//! File System Access lockdown of the code-sbx window (M009 fix; plan\rules.md section 5.0).
//!
//! The File System Access API (`showDirectoryPicker`, `showOpenFilePicker`, `showSaveFilePicker`,
//! `DataTransferItem.getAsFileSystemHandle`) would give the IDE page (served from the sandbox) read/write
//! handles to a REAL host folder. It is closed in layers, each logged as `FSA-BLOCK <layer> APPLIED`:
//! browser switches, injected script, permission deny, profile wipe. Single and multiple file picks
//! (`<input type=file>`, `File` objects, never handles) and file drops stay; folder picks (`webkitdirectory`)
//! and folder drops are refused by the injected script.

/// COREWEBVIEW2_PERMISSION_KIND_FILE_READ_WRITE (WebView2.h, SDK 1.0.4314.35)
pub const PERMISSION_FILE_READ_WRITE: i32 = 8;
/// COREWEBVIEW2_PERMISSION_STATE_DEFAULT
pub const PERMISSION_STATE_DEFAULT: i32 = 0;

pub const LAYER_BROWSER: &str = "browser-switch";
pub const LAYER_STUBS: &str = "injected-stubs";
pub const LAYER_PERMISSION: &str = "permission-deny";
pub const LAYER_PROFILE: &str = "profile-wipe";

/// Extra browser switches (see knowledge.md section 2 for which names took effect).
pub const BROWSER_SWITCHES: [&str; 1] = ["--disable-blink-features=FileSystemAccessLocal"];

const FSA_SCRIPT: &str = r#"(function () {
'use strict';
var msg = 'code-sbx: local file system access is disabled';
var rej = function () { return Promise.reject(new DOMException(msg, 'NotAllowedError')); };
['showDirectoryPicker', 'showOpenFilePicker', 'showSaveFilePicker'].forEach(function (n) {
  try { delete window[n]; } catch (e) {}
  try { Object.defineProperty(window, n, { value: undefined, writable: false, configurable: false, enumerable: false }); } catch (e) {}
});
try {
  var D = window.DataTransferItem && window.DataTransferItem.prototype;
  if (D) { Object.defineProperty(D, 'getAsFileSystemHandle', { value: rej, writable: false, configurable: false }); }
} catch (e) { console.error('code-sbx fsa stub: ' + e); }
// folder selection (a host folder handed to the page as File objects) is refused; single and multiple file
// picks and file drops stay
var fmsg = 'code-sbx: folder selection is disabled';
var isDirInput = function (el) {
  try {
    return !!el && el.tagName === 'INPUT' && String(el.type).toLowerCase() === 'file' &&
      (el.webkitdirectory === true || el.hasAttribute('webkitdirectory') || el.hasAttribute('directory'));
  } catch (e) { return false; }
};
try {
  window.addEventListener('click', function (ev) {
    try {
      var t = ev.target, hit = false;
      if (t && t.closest) {
        var i = t.closest('input');
        var lb = t.closest('label');
        hit = isDirInput(i) || (!!lb && isDirInput(lb.control));
      }
      if (hit) { ev.preventDefault(); ev.stopImmediatePropagation(); console.warn(fmsg); }
    } catch (e) {}
  }, true);
} catch (e) { console.error('code-sbx fsa stub: ' + e); }
try {
  var H = window.HTMLInputElement && window.HTMLInputElement.prototype;
  if (H) {
    var oc = H.click;
    Object.defineProperty(H, 'click', { value: function () {
      if (isDirInput(this)) { console.warn(fmsg); return; }
      return oc.apply(this, arguments);
    }, writable: true, configurable: true });
    if (typeof H.showPicker === 'function') {
      var os = H.showPicker;
      Object.defineProperty(H, 'showPicker', { value: function () {
        if (isDirInput(this)) { throw new DOMException(fmsg, 'NotAllowedError'); }
        return os.apply(this, arguments);
      }, writable: true, configurable: true });
    }
    var wd = Object.getOwnPropertyDescriptor(H, 'webkitdirectory');
    if (wd) {
      Object.defineProperty(H, 'webkitdirectory', { get: wd.get, set: function () {}, configurable: true, enumerable: wd.enumerable });
    }
  }
} catch (e) { console.error('code-sbx fsa stub: ' + e); }
try {
  var I = window.DataTransferItem && window.DataTransferItem.prototype;
  if (I && I.webkitGetAsEntry) {
    var og = I.webkitGetAsEntry;
    Object.defineProperty(I, 'webkitGetAsEntry', { value: function () {
      var r = og.apply(this, arguments);
      return (r && r.isDirectory === true) ? null : r;
    }, writable: true, configurable: true });
    window.addEventListener('drop', function (ev) {
      try {
        var items = ev.dataTransfer && ev.dataTransfer.items;
        if (!items) { return; }
        for (var k = 0; k < items.length; k++) {
          if (items[k].kind !== 'file') { continue; }
          var en = og.call(items[k]);
          if (en && en.isDirectory === true) {
            ev.preventDefault(); ev.stopImmediatePropagation(); console.warn(fmsg);
            return;
          }
        }
      } catch (e) {}
    }, true);
  }
} catch (e) { console.error('code-sbx fsa stub: ' + e); }
})();
"#;

/// Script added to every document of every frame (together with the clipboard script).
pub fn fsa_script() -> &'static str {
    FSA_SCRIPT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_removes_pickers_and_rejects_drop_handles() {
        let s = fsa_script();
        for n in ["showDirectoryPicker", "showOpenFilePicker", "showSaveFilePicker"] {
            assert!(s.contains(&format!("'{n}'")), "{n}");
        }
        assert!(s.contains("delete window[n]") && s.contains("value: undefined"));
        assert!(s.contains("getAsFileSystemHandle") && s.contains("value: rej"));
        assert!(s.contains("'code-sbx: local file system access is disabled'") && s.contains("'NotAllowedError'"));
    }

    #[test]
    fn script_refuses_folder_picks_and_drops() {
        let s = fsa_script();
        for k in ["webkitdirectory", "webkitGetAsEntry", "showPicker", "addEventListener('drop'", "addEventListener('click'", "isDirectory"] {
            assert!(s.contains(k), "{k}");
        }
        assert!(s.contains("stopImmediatePropagation") && s.contains("folder selection is disabled"));
    }

    #[test]
    fn switches_are_not_debugging_arguments() {
        let v: Vec<String> = BROWSER_SWITCHES.iter().map(|s| s.to_string()).collect();
        assert!(crate::window_rules::assert_no_remote_debugging(&v).is_ok());
    }

    #[test]
    fn file_permission_is_denied() {
        assert_eq!(crate::clipboard::permission_decision(PERMISSION_FILE_READ_WRITE), crate::clipboard::PERMISSION_STATE_DENY);
    }
}
