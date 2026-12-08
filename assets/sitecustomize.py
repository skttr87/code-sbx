# code-sbx: sitecustomize for the bundled Python (also active in virtual environments made from it).
# Written by code-sbx setup and checked at every launch; local changes are replaced.
import nt
import os
import sys

if sys.platform == "win32":
    # Python 3.12.5+ maps os.mkdir(path, 0o700) (tempfile.mkdtemp, TemporaryDirectory) to an owner-only DACL
    # without the sandbox's AppContainer SID, which locks sandbox processes out of their own temp folders.
    # 0o700 -> 0o777, so the folder inherits the sandbox ACLs of its parent.
    _orig_mkdir = nt.mkdir

    def _codesbx_mkdir(path, mode=0o777, *, dir_fd=None):
        if mode == 0o700:
            mode = 0o777
        if dir_fd is not None:
            return _orig_mkdir(path, mode, dir_fd=dir_fd)
        return _orig_mkdir(path, mode)

    os.mkdir = _codesbx_mkdir
    nt.mkdir = _codesbx_mkdir

    # multiprocessing names its pipes \\.\pipe\pyc-...; inside the sandbox (an AppContainer) a pipe can only be
    # created under \\.\pipe\LOCAL\. When multiprocessing.connection is imported, its arbitrary_address('AF_PIPE')
    # is wrapped to return the same name under LOCAL\. Nothing else changes; if the module looks different, it is
    # left alone.
    _PIPE = "\\\\.\\pipe\\"

    def _codesbx_patch_connection(module):
        orig = getattr(module, "arbitrary_address", None)
        if not callable(orig) or getattr(orig, "_codesbx", False):
            return

        def arbitrary_address(family):
            address = orig(family)
            if (
                family == "AF_PIPE"
                and isinstance(address, str)
                and address.startswith(_PIPE)
                and not address[len(_PIPE):].upper().startswith("LOCAL\\")
            ):
                address = _PIPE + "LOCAL\\" + address[len(_PIPE):]
            return address

        arbitrary_address._codesbx = True
        arbitrary_address.__doc__ = orig.__doc__
        module.arbitrary_address = arbitrary_address

    class _CodesbxConnectionFinder:
        """Finds nothing itself; for multiprocessing.connection it wraps the normal loader to patch afterwards."""

        @staticmethod
        def find_spec(name, path=None, target=None):
            if name != "multiprocessing.connection":
                return None
            try:
                from importlib.machinery import PathFinder

                spec = PathFinder.find_spec(name, path, target)
                loader = getattr(spec, "loader", None)
                exec_module = getattr(loader, "exec_module", None)
                if exec_module is None:
                    return None

                def _exec(module):
                    exec_module(module)
                    try:
                        _codesbx_patch_connection(module)
                    except Exception:
                        pass

                loader.exec_module = _exec
                return spec
            except Exception:
                return None

    if "multiprocessing.connection" in sys.modules:
        _codesbx_patch_connection(sys.modules["multiprocessing.connection"])
    else:
        sys.meta_path.insert(0, _CodesbxConnectionFinder)
