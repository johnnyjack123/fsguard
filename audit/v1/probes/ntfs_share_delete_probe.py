"""Probe: how NTFS applies a missing FILE_SHARE_DELETE to the other hard links of an open file."""
import ctypes, os, tempfile
from ctypes import wintypes as w

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = w.HANDLE
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.CreateHardLinkW.argtypes = [w.LPCWSTR, w.LPCWSTR, w.LPVOID]
GENERIC_READ, GENERIC_WRITE = 0x80000000, 0x40000000
SHARE_RW, SHARE_RWD = 3, 7
OPEN_EXISTING = 3

def attempt(label, fn):
    try:
        fn(); print(f"  {label}: ok")
    except OSError as e:
        print(f"  {label}: {type(e).__name__} winerror={getattr(e, 'winerror', None)}")

def scenario(share, mode_name):
    d = tempfile.mkdtemp(prefix="fsguard-audit-share-")
    a, b, c, e = (os.path.join(d, n) for n in ("inside.txt", "outside.txt", "moved.txt", "again.txt"))
    open(b, "w").write("DECOY")
    os.link(b, a)  # a = name inside the root, b = name outside
    h = k.CreateFileW(a, GENERIC_READ | GENERIC_WRITE, share, None, OPEN_EXISTING, 0x02000000 | 0x00200000, None)
    assert h != w.HANDLE(-1).value, ctypes.get_last_error()
    print(f"handle on inside.txt, share={mode_name}")
    attempt("unlink inside.txt (opened name)", lambda: os.unlink(a))
    attempt("rename inside.txt", lambda: os.rename(a, c))
    attempt("unlink outside.txt (other name)", lambda: os.unlink(b))
    attempt("CreateHardLink again.txt -> inside.txt", lambda: (k.CreateHardLinkW(e, a, None) or (_ for _ in ()).throw(ctypes.WinError(ctypes.get_last_error()))))
    attempt("open inside.txt for reading (share RWD)", lambda: open(a, "rb").close())
    attempt("rename parent folder", lambda: os.rename(d, d + "-x"))
    k.CloseHandle(h)
    for n in os.listdir(d if os.path.isdir(d) else d + "-x"):
        pass
    root = d if os.path.isdir(d) else d + "-x"
    for n in os.listdir(root):
        os.unlink(os.path.join(root, n))
    os.rmdir(root)

scenario(SHARE_RW, "READ|WRITE (no DELETE)")
scenario(SHARE_RWD, "READ|WRITE|DELETE")
