"""Launch Trivy with networking blocked on Linux; fail closed if unavailable.

This is a defense-in-depth network restriction, not a complete hostile-code sandbox.
Only the public scanner's minimal environment is inherited.
"""
import ctypes
import errno
import os
import resource
import sys


def linux_block_network():
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    try:
        for name in (b"socket", b"socketpair", b"connect", b"bind", b"listen", b"accept", b"accept4",
                     b"io_uring_setup", b"io_uring_enter", b"io_uring_register", b"ptrace", b"process_vm_readv", b"process_vm_writev"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, number, 0) != 0:
                raise RuntimeError("seccomp rule unavailable")
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("seccomp_load failed")
    finally:
        lib.seccomp_release(ctx)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(125)
    # Bound files created by the child (including stdout/stderr redirected to files).
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024, 8 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform == "linux":
        linux_block_network()
        os.execv(sys.argv[1], sys.argv[1:])
    elif sys.platform == "darwin" and os.path.exists("/usr/bin/sandbox-exec"):
        os.execv("/usr/bin/sandbox-exec", ["sandbox-exec", "-p", "(version 1) (allow default) (deny network*)", *sys.argv[1:]])
    else:
        raise RuntimeError("Network isolation is unavailable")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("CloudGuard scanner network isolation unavailable", file=sys.stderr)
        raise SystemExit(125)
