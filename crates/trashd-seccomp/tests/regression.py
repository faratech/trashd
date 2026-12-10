#!/usr/bin/env python3
"""Disposable seccomp integration, invoked through tests/sandbox.py.

No installation or existing-trash operations. REQUIRE_SECCOMP=1 makes an
unavailable listener a failure, for CI on a clean Linux kernel. The fallback
and signal cases always run, even on hosts with an existing notification filter.
"""

import ctypes
import errno
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote_to_bytes


sys.path.insert(0, "/tests")
from sandbox import require_sandbox

BIN = Path("/opt/trashd/bin/trashd-exec")
PRELOAD = Path("/opt/trashd/lib/libtrashd_preload.so")
LIBC = ctypes.CDLL(None, use_errno=True)
SYSCALL_SECCOMP = {"x86_64": 317, "aarch64": 277}[os.uname().machine]
SYSCALL_PIDFD_GETFD = 438
SYSCALL_OPENAT2 = {"x86_64": 437, "aarch64": 437}[os.uname().machine]
SYSCALL_READV = {"x86_64": 310, "aarch64": 270}[os.uname().machine]


class Instruction(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Instruction))]


def force_install_error(error, syscall=SYSCALL_SECCOMP, first_arg=None):
    """A real inherited filter, optionally matching one int argument too."""
    def install():
        if first_arg is None:
            instructions = (Instruction * 4)(
                Instruction(0x20, 0, 0, 0),
                Instruction(0x15, 0, 1, syscall),
                Instruction(0x06, 0, 0, 0x00050000 | error),
                Instruction(0x06, 0, 0, 0x7FFF0000),
            )
        else:
            instructions = (Instruction * 6)(
                Instruction(0x20, 0, 0, 0),
                Instruction(0x15, 0, 3, syscall),
                # seccomp_data.args[0]: the kernel consumes an int dirfd,
                # so upper argument bits do not affect its value (#392).
                Instruction(0x20, 0, 0, 16),
                Instruction(0x15, 0, 1, first_arg & 0xFFFFFFFF),
                Instruction(0x06, 0, 0, 0x00050000 | error),
                Instruction(0x06, 0, 0, 0x7FFF0000),
            )
        program = Program(len(instructions), instructions)
        if LIBC.prctl(38, 1, 0, 0, 0) or LIBC.syscall(SYSCALL_SECCOMP, 1, 0, ctypes.byref(program)):
            raise RuntimeError("cannot install failure-injection filter")
    return install


def force_copy_error():
    """Fail the initial path rename, allowing pinned stage publication."""
    renameat2 = {"x86_64": 316, "aarch64": 276}[os.uname().machine]
    install = force_install_error(errno.EXDEV, renameat2, first_arg=-100)

    def install_and_probe():
        install()
        # Verify the real filter, not just its assembled instructions. An
        # accidental ALLOW would silently stop exercising the copy fallback;
        # a blanket failure would also reject same-filesystem publication.
        for directory, expected in [(-100, (errno.EXDEV,)),
                                    (-1, (errno.ENOENT, errno.EBADF))]:
            ctypes.set_errno(0)
            result = LIBC.syscall(renameat2, directory, ctypes.c_char_p(b""),
                                  -1, ctypes.c_char_p(b""), 1)
            if result != -1 or ctypes.get_errno() not in expected:
                raise RuntimeError("copy failure-injection filter matched the wrong operation")
    return install_and_probe


def wait_until(predicate, description, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError(f"timed out: {description}")


def line(process, timeout=10):
    if not select.select([process.stdout], [], [], timeout)[0]:
        raise AssertionError("wrapped command stopped responding")
    result = process.stdout.readline().strip()
    assert result, f"wrapped command exited unexpectedly ({process.poll()})"
    return json.loads(result)


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def children(pid):
    try:
        return [int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except FileNotFoundError:
        return []


def protection(process, target):
    """The keeper (the wrapper's only child), its watchdog and supervisor."""
    keeper = wait_until(lambda: next(iter(children(process.pid)), None), "keeper")
    watchdog = wait_until(lambda: next((p for p in children(keeper) if p != target), None), "watchdog")
    supervisor = wait_until(lambda: children(watchdog), "supervisor")[0]
    return keeper, watchdog, supervisor


def i386_probe():
    """A static i386 program: write(1, "ok\n", 3), unlink("victim"), then
    exit with the negated unlink result (its errno, or 0)."""
    import struct
    base, code_at = 0x08048000, 52 + 32
    message = base + code_at + 45
    code = b"".join([
        b"\xB8" + struct.pack("<I", 4), b"\xBB" + struct.pack("<I", 1),
        b"\xB9" + struct.pack("<I", message), b"\xBA" + struct.pack("<I", 3), b"\xCD\x80",
        b"\xB8" + struct.pack("<I", 10), b"\xBB" + struct.pack("<I", message + 3), b"\xCD\x80",
        b"\xF7\xD8\x89\xC3", b"\xB8" + struct.pack("<I", 1), b"\xCD\x80",
    ])
    assert len(code) == 45
    code += b"ok\nvictim\0"
    total = code_at + len(code)
    header = b"\x7fELF\x01\x01\x01" + bytes(9)
    header += struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, base + code_at, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    header += struct.pack("<IIIIIIII", 1, 0, base, base, total, total, 5, 0x1000)
    return header + code


DAEMON = r'''
import os, sys, time
victim, go, done = sys.argv[1:]
if os.fork() == 0:
    os.setsid()
    devnull = os.open("/dev/null", os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    while not os.path.exists(go):
        time.sleep(0.01)
    os.unlink(victim)
    open(done, "w").close()
    os._exit(0)
os._exit(7)
'''


def recovery_records(data, original):
    records = []
    for info in (data / "Trash/info").glob("*.trashinfo"):
        contents = info.read_bytes()
        for entry in contents.splitlines():
            if entry.startswith(b"Path=") and unquote_to_bytes(entry[5:]) == os.fsencode(original):
                records.append(contents)
                break
    return records


TARGET = r'''
import json, os, subprocess, sys, time, threading, ctypes
print(json.dumps([os.getpid(), os.environ.get("TRASHD_SECCOMP_ACTIVE")]), flush=True)
for row in sys.stdin:
    mode, path = json.loads(row)
    if mode == "child":
        subprocess.run([sys.executable, "-c", "import os,sys; os.unlink(sys.argv[1])", path], check=True)
    elif mode == "dirfd":
        fd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
        try: os.unlink(os.path.basename(path), dir_fd=fd)
        finally: os.close(fd)
    elif mode == "rmdir":
        import errno
        try:
            os.rmdir(path)
            print(json.dumps("removed"), flush=True)
        except OSError as error:
            print(json.dumps(errno.errorcode[error.errno]), flush=True)
        continue
    elif mode == "invalid-flags":
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.unlinkat(-100, ctypes.c_char_p(os.fsencode(path)), 1024)
        assert result == -1 and ctypes.get_errno() == 22
    elif mode in ["common-copy", "preload-copy"]:
        sys.path.insert(0, "/tests")
        from seccomp_regression import force_copy_error
        child_env = dict(os.environ)
        if mode == "common-copy":
            command = ["/opt/trashd/bin/trashd-rm", path]
        else:
            child_env.pop("TRASHD_SECCOMP_ACTIVE", None)
            child_env.pop("TRASHD_SECCOMP_COOKIE", None)
            child_env["LD_PRELOAD"] = "/opt/trashd/lib/libtrashd_preload.so"
            command = [sys.executable, "-c", "import os,sys; os.unlink(sys.argv[1])", path]
        # Fail the initial path rename only in the deleting descendant after
        # wrapper readiness. The completed copy publishes between pinned fds
        # on one filesystem; supervisor rename remains available too (#392).
        subprocess.run(command, env=child_env, preexec_fn=force_copy_error(), check=True, timeout=8)
    elif mode in ["landlock", "landlock-attempt", "landlock-child",
                  "landlock-setup", "landlock-orphan", "landlock-overflow"]:
        # A domain handling REMOVE_FILE with no allow rule: the deletion
        # must be refused natively, never completed by the supervisor
        # with credentials outside the domain (#390).
        import ctypes as _ctypes
        _libc = _ctypes.CDLL(None, use_errno=True)
        class _Attr(_ctypes.Structure):
            _fields_ = [("handled_access_fs", _ctypes.c_uint64),
                        ("handled_access_net", _ctypes.c_uint64),
                        ("scoped", _ctypes.c_uint64)]
        def _restrict():
            _attr = _Attr()
            _attr.handled_access_fs = 1 << 5  # LANDLOCK_ACCESS_FS_REMOVE_FILE
            _rs = _libc.syscall(444, _ctypes.byref(_attr), _ctypes.sizeof(_attr), 0)
            assert _rs >= 0, "landlock_create_ruleset failed"
            _libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
            assert _libc.syscall(446, _rs, 0) == 0, "landlock_restrict_self failed"
        if mode == "landlock-overflow":
            # Distinct exited tasks formerly consumed the broker's lifetime
            # record budget, leaving this parent's later restriction lost.
            for _ in range(513):
                _child = os.fork()
                if _child == 0:
                    _result = _libc.syscall(446, -1, 0)
                    os._exit(0 if _result == -1 and _ctypes.get_errno() == 9 else 1)
                _, _status = os.waitpid(_child, 0)
                assert _status == 0, "invalid restriction changed native EBADF"
            _restrict()
            print(json.dumps("installed"), flush=True)
            continue
        if mode == "landlock-orphan":
            _read, _write = os.pipe()
            _parent = os.fork()
            if _parent == 0:
                os.close(_read)
                _restrict()
                _restricted_parent = os.getpid()
                if os.fork(): os._exit(0)
                while os.getppid() == _restricted_parent: time.sleep(0.01)
                try:
                    os.unlink(path)
                    _result = b"removed"
                except PermissionError:
                    _result = b"denied"
                os.write(_write, _result)
                os._exit(0)
            os.close(_write)
            _result = os.read(_read, 32).decode()
            os.close(_read)
            os.waitpid(_parent, 0)
            print(json.dumps(_result), flush=True)
            continue
        if mode in ["landlock", "landlock-setup"]:
            _restrict()
        if mode == "landlock-setup":
            print(json.dumps("installed"), flush=True)
            continue
        if mode == "landlock-child":
            _child = os.fork()
            if _child == 0:
                try: os.unlink(path)
                except PermissionError: os._exit(13)
                except BaseException: os._exit(14)
                os._exit(0)
            _, _status = os.waitpid(_child, 0)
            print(json.dumps("denied" if os.WEXITSTATUS(_status) == 13 else "removed"), flush=True)
            continue
        try:
            os.unlink(path)
            print(json.dumps("removed"), flush=True)
        except PermissionError:
            print(json.dumps("denied"), flush=True)
        continue
    elif mode.startswith("thread"):
        errors = []
        def worker():
            try:
                if mode == "thread-private":
                    assert ctypes.CDLL(None, use_errno=True).unshare(0x400) == 0
                if mode in ["thread-dirfd", "thread-private"]:
                    fd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
                    try: os.unlink(os.path.basename(path), dir_fd=fd)
                    finally: os.close(fd)
                else: os.unlink(path)
            except BaseException as e: errors.append(e)
        thread = threading.Thread(target=worker)
        thread.start(); thread.join()
        if errors: raise errors[0]
    elif mode == "empty-race":
        # store-core-4: the copied `trash` empties the store inside this
        # session while this process deletes every file in `path`. Each of
        # those deletes waits for the supervisor, which takes the root lock.
        names = sorted(os.listdir(path))
        empty = subprocess.Popen(["/opt/trashd/bin/trash", "empty", "-y"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        for name in names:
            os.unlink(os.path.join(path, name))
        try:
            _, errors = empty.communicate(timeout=30)
            status = empty.returncode
        except subprocess.TimeoutExpired:
            empty.kill()
            _, errors = empty.communicate()
            status = "hung"
        print(json.dumps([status, errors]), flush=True)
        continue
    elif mode == "term-cleanup":
        # seccomp-orch-1: a process-group SIGTERM must leave the cleanup's
        # own deletes protected, not failing with ENOSYS.
        import errno, signal
        def cleanup(signum, frame):
            # A forwarded copy of the group signal may follow; run once.
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                os.unlink(path)
                result = "cleaned"
            except OSError as error:
                result = errno.errorcode[error.errno]
            print(json.dumps(result), flush=True)
            os._exit(0)
        signal.signal(signal.SIGTERM, cleanup)
        print(json.dumps("armed"), flush=True)
        continue
    elif mode == "blocked-unlink":
        # Report the deleting thread, then block in its trapped unlink.
        def blocked():
            os.unlink(path)
            print(json.dumps("ok"), flush=True)
        thread = threading.Thread(target=blocked)
        thread.start()
        print(json.dumps(thread.native_id), flush=True)
        thread.join()
        continue
    elif mode == "background-unlink":
        # Report the deleting thread and go on: its unlink reports itself.
        def background():
            try:
                os.unlink(path)
                result = "ok"
            except OSError as error:
                result = errno.errorcode[error.errno]
            print(json.dumps(result), flush=True)
        thread = threading.Thread(target=background)
        thread.start()
        print(json.dumps(thread.native_id), flush=True)
        continue
    elif mode == "orphans":
        # Adopted orphans each cost the keeper a descriptor.
        for _ in range(int(os.path.basename(path))):
            child = os.fork()
            if child == 0:
                if os.fork() == 0:
                    time.sleep(120)
                os._exit(0)
            os.waitpid(child, 0)
        print(json.dumps("spawned"), flush=True)
        continue
    elif mode == "exit":
        break
    elif mode == "sigchld":
        import signal
        ignored = signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN
        print(json.dumps("ignored" if ignored else "handled"), flush=True)
        continue
    elif mode == "orphan":
        parent = os.getpid()
        child = os.fork()
        if child:
            os._exit(37)
        while os.getppid() == parent:
            time.sleep(0.01)
        print(json.dumps(["adopted", os.getpid()]), flush=True)
        while not os.path.exists(path + ".go"):
            time.sleep(0.01)
        os.unlink(path)
        print(json.dumps("ok"), flush=True)
        os._exit(0)
    else:
        os.unlink(path)
    print(json.dumps("ok"), flush=True)
'''


def launch(env, log, error=None, syscall=SYSCALL_SECCOMP, sigchld=None):
    install = force_install_error(error, syscall) if error is not None else None
    def prepare():
        # e.g. WSL's login, which hands every shell SIGCHLD=SIG_IGN
        if sigchld is not None:
            signal.signal(signal.SIGCHLD, sigchld)
        if install:
            install()
    return subprocess.Popen(
        [str(BIN), sys.executable, "-u", "-c", TARGET],
        env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=log, text=True, start_new_session=True,
        preexec_fn=prepare if install or sigchld is not None else None,
    )


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def delete(process, work, data, mode, name, fifo=False, symlink=False):
    path = work / name
    if fifo:
        os.mkfifo(path)
    elif symlink:
        target = work / (name + "-target")
        target.write_bytes(b"target survives")
        path.symlink_to(target)
    else:
        path.write_bytes(b"recoverable\n")
    process.stdin.write(json.dumps([mode, str(path)]) + "\n")
    process.stdin.flush()
    assert line(process) == "ok"
    assert not os.path.lexists(path), path
    if symlink: assert target.read_bytes() == b"target survives"
    assert recovery_records(data, path), f"permanent deletion: {path}"


def privilege_fallback():
    # A privileged filter can be installed without first setting NoNewPrivs.
    # Keep this fixture wholly inside the disposable root, including setuid id.
    if LIBC.prctl(39, 0, 0, 0, 0) != 0:
        print("SKIP: NoNewPrivs=0 fallback/setuid gate (already inherited)", flush=True)
        return
    with tempfile.TemporaryDirectory(prefix="privilege-", dir="/work") as temporary:
        import shutil
        fixture = Path(temporary)
        fixture.chmod(0o755)
        # Keep the basename: multi-call coreutils (uutils) dispatch on argv[0].
        probe = fixture / "id"
        shutil.copyfile("/usr/bin/id", probe)
        probe.chmod(0o4755)
        def inject_and_drop():
            instructions = (Instruction * 4)(Instruction(0x20, 0, 0, 0),
                Instruction(0x15, 0, 1, SYSCALL_SECCOMP),
                Instruction(0x06, 0, 0, 0x00050000 | errno.EBUSY),
                Instruction(0x06, 0, 0, 0x7FFF0000))
            program = Program(len(instructions), instructions)
            if LIBC.syscall(SYSCALL_SECCOMP, 1, 0, ctypes.byref(program)):
                raise RuntimeError("privileged injection requires CAP_SYS_ADMIN")
            os.setgroups([]); os.setgid(65534); os.setuid(65534)
        code = "import ctypes,subprocess,sys; print(ctypes.CDLL(None).prctl(39,0,0,0,0)); print(subprocess.check_output([sys.argv[1],'-u'],text=True).strip())"
        env = dict(os.environ, TRASH_BYPASS="0")
        env.pop("LD_PRELOAD", None)
        result = subprocess.run([str(BIN), sys.executable, "-c", code, str(probe)],
            env=env, capture_output=True, text=True, timeout=10, preexec_fn=inject_and_drop)
        assert result.returncode == 0 and result.stdout.splitlines() == ["0", "0"], (result.stdout, result.stderr)
        print("PASS: failed installation preserves NoNewPrivs=0 and setuid behavior", flush=True)


def run():
    require_sandbox()
    assert BIN.is_file() and PRELOAD.is_file(), "build seccomp + preload before creating sandbox"
    # A second filesystem of the test user's own, for a trash other than
    # the home one. Mounted while still root, inside the sandbox.
    second = None
    if os.geteuid() == 0:
        privilege_fallback()
        second = Path("/second-filesystem")
        second.mkdir(exist_ok=True)
        if LIBC.mount(b"trashd-test-second", os.fsencode(second), b"tmpfs", 0, b"mode=755") == 0:
            os.chown(second, 65534, 65534)
        else:
            second = None
        os.environ.update(HOME="/home/nobody", XDG_DATA_HOME="/home/nobody/.local/share", XDG_CONFIG_HOME="/home/nobody/.config")
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)
    assert os.geteuid() != 0, "Yama regression must run without root privileges"
    # HOME (rather than /tmp) avoids the product's default never-trash list.
    with tempfile.TemporaryDirectory(prefix=".trashd-seccomp-test-", dir=Path.home()) as location:
        fixture = Path(location)
        home, data, work = fixture / "home", fixture / "data", fixture / "work"
        work.mkdir()
        data.mkdir()  # ensure preload can compare the home trash device
        config = home / ".config/trashd"
        config.mkdir(parents=True)
        (config / "config.toml").write_text(
            "only_trash = []\nmax_file_size_mb = 0\nsha256_max_size_mb = 1\n"
            "[retention]\nmax_age_days = 0\nmax_size_gb = 0\ndisk_pressure_percent = 0\n"
        )
        env = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(data),
                   XDG_CONFIG_HOME=str(home / ".config"), TRASH_BYPASS="0",
                   LD_PRELOAD=str(PRELOAD), TRASHD_SECCOMP_ACTIVE="1")
        # Force both documented startup failure classes and confirm actual
        # preload recovery, even when an inherited ACTIVE marker was present.
        for error in [errno.EBUSY, errno.EPERM]:
            log_path = fixture / f"fallback-{error}.log"
            with log_path.open("w") as log:
                process = launch(env, log, error)
                try:
                    _, active = line(process)
                    assert active is None
                    delete(process, work, data, "unlink", f"fallback-{error}.txt")
                    process.stdin.write(json.dumps(["exit", ""]) + "\n")
                    process.stdin.flush()
                    assert process.wait(timeout=5) == 0
                finally:
                    stop(process)
            # One line per failed start: every WSL root login hits EBUSY (#235).
            warnings = [entry for entry in log_path.read_text().splitlines()
                        if entry.startswith("trashd-exec:")]
            assert len(warnings) == 1 and "seccomp filter install failed" in warnings[0], warnings
        print("PASS: EBUSY/EPERM clear ACTIVE and retain preload recovery", flush=True)

        # On a clean kernel this installs a listener successfully, then fails
        # the parent's startup access probe. It must kill that waiting child
        # and exec a fresh unfiltered fallback, keeping preload functional.
        with (fixture / "access-failure.log").open("w") as log:
            process = launch(env, log, errno.EPERM, SYSCALL_READV)
            try:
                _, active = line(process)
                assert active is None
                delete(process, work, data, "unlink", "access-fallback.txt")
                process.stdin.write(json.dumps(["exit", ""]) + "\n")
                process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        if os.environ.get("REQUIRE_SECCOMP") == "1":
            assert "cannot inspect protected child" in (fixture / "access-failure.log").read_text()

        with (fixture / "filesystem-failure.log").open("w") as log:
            process = launch(env, log, errno.ENOSYS, SYSCALL_OPENAT2)
            try:
                _, active = line(process)
                assert active is None
                delete(process, work, data, "unlink", "filesystem-fallback.txt")
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally: stop(process)
        if os.environ.get("REQUIRE_SECCOMP") == "1":
            assert "filesystem access:" in (fixture / "filesystem-failure.log").read_text()
        print("PASS: filesystem capability failure retains preload recovery", flush=True)

        # Fallback replaces the wrapper with the command, so signals sent to
        # the wrapper's pid reach the command itself.
        for sig in [signal.SIGHUP, signal.SIGINT, signal.SIGTERM]:
            with (fixture / f"signal-{sig}.log").open("w") as log:
                process = launch(env, log, errno.EBUSY)
                try:
                    target, _ = line(process)
                    assert target == process.pid, "fallback left a resident wrapper"
                    os.kill(process.pid, sig)
                    assert process.wait(timeout=5) == -sig
                finally:
                    stop(process)
        print("PASS: HUP/INT/TERM reach the command on startup fallback", flush=True)

        # WSL's login hands root shells SIGCHLD=SIG_IGN, and WSL's own
        # listener forces fallback. A resident wrapper then spun at 100% CPU
        # on its child's pidfd; the command must replace it instead and keep
        # the disposition it would have had without the wrapper.
        with (fixture / "ignored-sigchld.log").open("w") as log:
            process = launch(env, log, errno.EBUSY, sigchld=signal.SIG_IGN)
            try:
                target, active = line(process)
                assert active is None
                assert target == process.pid, "fallback left a resident wrapper"
                process.stdin.write(json.dumps(["sigchld", ""]) + "\n"); process.stdin.flush()
                assert line(process) == "ignored"
                delete(process, work, data, "unlink", "ignored-sigchld.txt")
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: fallback with ignored SIGCHLD execs in place and keeps the disposition", flush=True)

        # With preload disabled, only a working notification supervisor can
        # recover these deletes; descendants exercise the Yama fork boundary.
        protected_env = dict(env)
        protected_env.pop("LD_PRELOAD", None)
        protected_env.pop("TRASHD_SECCOMP_ACTIVE", None)
        log_path = fixture / "protected.log"
        with log_path.open("w") as log:
            process = launch(protected_env, log)
            try:
                target, active = line(process)
                if active != "1":
                    if os.environ.get("REQUIRE_SECCOMP") == "1":
                        raise AssertionError("listener unavailable:\n" + log_path.read_text())
                    print("SKIP: protected integration (listener unavailable); set REQUIRE_SECCOMP=1 in CI")
                    return
                invalid = work / "invalid-flags.txt"
                invalid.write_bytes(b"untouched")
                process.stdin.write(json.dumps(["invalid-flags", str(invalid)]) + "\n"); process.stdin.flush()
                assert line(process) == "ok"
                assert invalid.read_bytes() == b"untouched" and not recovery_records(data, invalid)
                for mode in ["unlink", "child", "dirfd", "thread", "thread-dirfd", "thread-private"]:
                    delete(process, work, data, mode, f"before-{mode}.txt")
                delete(process, work, data, "unlink", "pipe", fifo=True)
                for mode in ["common-copy", "preload-copy"]:
                    delete(process, work, data, mode, f"nested-{mode}.txt")
                    delete(process, work, data, mode, f"nested-{mode}.link", symlink=True)
                _, watchdog, supervisor = protection(process, target)
                os.kill(supervisor, signal.SIGKILL)
                wait_until(lambda: [p for p in children(watchdog) if p != supervisor], "replacement supervisor")
                for mode in ["unlink", "child", "dirfd", "thread", "thread-dirfd", "thread-private"]:
                    delete(process, work, data, mode, f"after-{mode}.txt")
                os.kill(process.pid, signal.SIGTERM)
                status = process.wait(timeout=5)
                assert status == -signal.SIGTERM, f"protected SIGTERM returned {status}, expected {-signal.SIGTERM}"
                assert not Path(f"/proc/{target}").exists()
            finally:
                stop(process)
        print("PASS: protected deletes, forked children, dirfds, FIFO, restart, signals", flush=True)

        # store-core-4: purge held the root lock across unlinks that trap
        # into the supervisor. A concurrent delete in the same session made
        # the supervisor wait for that lock while the purger waited for the
        # supervisor, and every delete in the session hung.
        trash = data / "Trash"
        for index in range(2000):
            (trash / "files" / f"aged-{index}").write_bytes(b"x")
            (trash / "info" / f"aged-{index}.trashinfo").write_text(
                f"[Trash Info]\nPath=/work/aged-{index}\nDeletionDate=2000-01-01T00:00:00\n")
        racing = work / "empty-race"
        racing.mkdir()
        for index in range(300):
            (racing / f"deleted-{index}.txt").write_bytes(b"deleted during empty\n")
        with (fixture / "empty-race.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                _, active = line(process)
                assert active == "1", "empty race lost listener"
                process.stdin.write(json.dumps(["empty-race", str(racing)]) + "\n"); process.stdin.flush()
                status, errors = line(process, timeout=60)
                assert status == 0, f"trash empty returned {status}: {errors}"
                assert not any(racing.iterdir()), "a delete racing the empty did not complete"
                assert not any((trash / "files").glob("aged-*")), "the empty did not complete"
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: trash empty and concurrent deletes in one session never deadlock", flush=True)

        # A target that sandboxes itself with Landlock after startup keeps
        # its native refusals: the supervisor must decline rather than
        # rename with credentials outside the domain, for the restricted
        # thread, its forked children, and after a supervisor restart
        # (records are relearned from the stable ancestor) (#390).
        with (fixture / "landlock.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                target, active = line(process)
                assert active == "1", "landlock case lost listener"
                victim = work / "landlock.txt"
                victim.write_bytes(b"refused data survives\n")
                process.stdin.write(json.dumps(["landlock", str(victim)]) + "\n"); process.stdin.flush()
                assert line(process) == "denied"
                assert victim.read_bytes() == b"refused data survives\n"
                assert not recovery_records(data, victim), "supervisor bypassed the Landlock refusal"
                child_victim = work / "landlock-child.txt"
                child_victim.write_bytes(b"child refused\n")
                process.stdin.write(json.dumps(["landlock-child", str(child_victim)]) + "\n"); process.stdin.flush()
                assert line(process) == "denied"
                assert child_victim.read_bytes() == b"child refused\n"
                _, watchdog, supervisor = protection(process, target)
                os.kill(supervisor, signal.SIGKILL)
                wait_until(lambda: [p for p in children(watchdog) if p != supervisor], "replacement supervisor")
                again = work / "landlock-after-restart.txt"
                again.write_bytes(b"still refused\n")
                process.stdin.write(json.dumps(["landlock-attempt", str(again)]) + "\n"); process.stdin.flush()
                assert line(process) == "denied"
                assert again.read_bytes() == b"still refused\n"
                assert not recovery_records(data, again), "replacement supervisor bypassed the Landlock refusal"
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: Landlock refusals survive supervisor credentials, fork and restart", flush=True)

        # Queue setup while the supervisor is stopped, so only the watchdog
        # can release it before replacement. The target reports installation
        # before the replacement is forked (watchdog backoff is 250 ms).
        with (fixture / "landlock-during-replacement.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                target, active = line(process)
                assert active == "1"
                _, watchdog, supervisor = protection(process, target)
                os.kill(supervisor, signal.SIGSTOP)
                wait_until(lambda: "State:\tT" in Path(f"/proc/{supervisor}/status").read_text(), "stopped supervisor")
                process.stdin.write(json.dumps(["landlock-setup", ""]) + "\n"); process.stdin.flush()
                def queued_restriction():
                    try:
                        return Path(f"/proc/{target}/syscall").read_text().split()[0] == "446"
                    except (OSError, IndexError):
                        return False
                wait_until(queued_restriction, "queued Landlock restriction")
                os.kill(supervisor, signal.SIGKILL)
                assert line(process) == "installed"
                wait_until(lambda: [p for p in children(watchdog) if p != supervisor], "replacement supervisor")
                victim = work / "landlock-during-replacement.txt"
                victim.write_bytes(b"watchdog restriction survives\n")
                process.stdin.write(json.dumps(["landlock-attempt", str(victim)]) + "\n"); process.stdin.flush()
                assert line(process) == "denied"
                assert victim.read_bytes() == b"watchdog restriction survives\n"
                assert not recovery_records(data, victim)
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: Landlock setup drained by watchdog survives replacement", flush=True)

        with (fixture / "landlock-orphan.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                _, active = line(process)
                assert active == "1"
                victim = work / "landlock-orphan.txt"
                victim.write_bytes(b"inherited refusal survives parent exit\n")
                process.stdin.write(json.dumps(["landlock-orphan", str(victim)]) + "\n"); process.stdin.flush()
                assert line(process) == "denied"
                assert victim.read_bytes() == b"inherited refusal survives parent exit\n"
                assert not recovery_records(data, victim)
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: Landlock inheritance survives restricting parent exit", flush=True)

        with (fixture / "landlock-overflow.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                target, active = line(process)
                assert active == "1"
                process.stdin.write(json.dumps(["landlock-overflow", ""]) + "\n"); process.stdin.flush()
                assert line(process, timeout=40) == "installed"
                _, watchdog, supervisor = protection(process, target)
                os.kill(supervisor, signal.SIGKILL)
                wait_until(lambda: [p for p in children(watchdog) if p != supervisor], "replacement supervisor")
                victim = work / "landlock-overflow.txt"
                victim.write_bytes(b"restriction has no record limit\n")
                process.stdin.write(json.dumps(["landlock-attempt", str(victim)]) + "\n"); process.stdin.flush()
                assert line(process) == "denied"
                assert victim.read_bytes() == b"restriction has no record limit\n"
                assert not recovery_records(data, victim)
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: more than 512 distinct Landlock attempts survive restart", flush=True)

        with (fixture / "descriptor-backend.log").open("w") as log:
            process = launch(protected_env, log, errno.ENOSYS, SYSCALL_PIDFD_GETFD)
            try:
                _, active = line(process)
                assert active == "1", "proc descriptor fallback must satisfy startup"
                delete(process, work, data, "thread-private", "proc-backend-thread.txt")
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally: stop(process)
        print("PASS: denied pidfd_getfd retains exact-task proc interception", flush=True)

        # The trash's own directories stay, busy, as the shim refuses them:
        # continuing let a removal of an ancestor (`rm -rf ~/.local/share`)
        # delete the trash (cross-layer-5).
        structure = fixture / "structure-data"
        for directory in (structure / "Trash", structure / "Trash/files", structure / "Trash/info"):
            directory.mkdir(parents=True, mode=0o700)
        with (fixture / "trash-structure.log").open("w") as log:
            process = launch(dict(protected_env, XDG_DATA_HOME=str(structure)), log)
            try:
                _, active = line(process)
                assert active == "1", "trash structure case lost listener"
                for name in ("files", "info"):
                    process.stdin.write(json.dumps(["rmdir", str(structure / "Trash" / name)]) + "\n")
                    process.stdin.flush()
                    assert line(process) == "EBUSY"
                    assert (structure / "Trash" / name).is_dir()
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: the trash's own directories are busy under protection", flush=True)

        for sig in [signal.SIGHUP, signal.SIGINT]:
            with (fixture / f"protected-signal-{sig}.log").open("w") as log:
                process = launch(protected_env, log)
                try:
                    target, active = line(process)
                    assert active == "1", "protected signal case lost listener"
                    os.kill(process.pid, sig)
                    status = process.wait(timeout=5)
                    assert status == -sig, f"protected {sig.name} returned {status}, expected {-sig}"
                    assert not Path(f"/proc/{target}").exists()
                finally:
                    stop(process)
        print("PASS: HUP/INT forwarded with active seccomp protection", flush=True)

        # Successful startup must suppress the loaded fallback library. The
        # only recovery record must belong to seccomp, with the original path.
        preloaded_env = dict(protected_env, LD_PRELOAD=str(PRELOAD))
        with (fixture / "protected-with-preload.log").open("w") as log:
            process = launch(preloaded_env, log)
            try:
                _, active = line(process)
                assert active == "1"
                before = set((data / "Trash/info").glob("*.trashinfo"))
                delete(process, work, data, "unlink", "single-interception.txt")
                after = set((data / "Trash/info").glob("*.trashinfo"))
                records = recovery_records(data, work / "single-interception.txt")
                assert len(after - before) == len(records) == 1, "duplicate interception"
                assert b"X-Trashd-Command=seccomp" in records[0].splitlines()
                process.stdin.write(json.dumps(["exit", ""]) + "\n")
                process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: active seccomp with preload creates exactly one seccomp record", flush=True)

        for cancel in [False, True]:
            with (fixture / f"orphan-{cancel}.log").open("w") as log:
                process = launch(protected_env, log)
                try:
                    original, active = line(process)
                    assert active == "1"
                    path = work / f"orphan-{cancel}.txt"
                    path.write_bytes(b"orphan must remain recoverable\n")
                    process.stdin.write(json.dumps(["orphan", str(path)]) + "\n")
                    process.stdin.flush()
                    event, orphan = line(process)
                    assert event == "adopted"
                    wait_until(lambda: not Path(f"/proc/{original}").exists(), "original command reaped")
                    assert process.poll() is None, "wrapper exited with protected descendant alive"
                    if cancel:
                        os.kill(process.pid, signal.SIGTERM)
                    else:
                        Path(str(path) + ".go").touch()
                        assert line(process) == "ok"
                        assert recovery_records(data, path), "orphan deletion was not recovered"
                    assert process.wait(timeout=5) == 37, "original exit status must be preserved"
                    assert not Path(f"/proc/{orphan}").exists(), "adopted child not reaped"
                finally:
                    stop(process)
        print("PASS: orphan descendants retain protection and signal forwarding until reaped", flush=True)

        # The same inherited SIGCHLD=SIG_IGN on a protected wrapper: the kernel
        # would reap its children itself, losing the status and leaving a
        # pidfd that is readable forever.
        with (fixture / "protected-ignored-sigchld.log").open("w") as log:
            process = launch(protected_env, log, sigchld=signal.SIG_IGN)
            try:
                original, active = line(process)
                assert active == "1"
                process.stdin.write(json.dumps(["sigchld", ""]) + "\n"); process.stdin.flush()
                assert line(process) == "ignored"
                path = work / "ignored-sigchld-orphan.txt"
                path.write_bytes(b"orphan must remain recoverable\n")
                process.stdin.write(json.dumps(["orphan", str(path)]) + "\n"); process.stdin.flush()
                event, orphan = line(process)
                assert event == "adopted"
                wait_until(lambda: not Path(f"/proc/{original}").exists(), "original command reaped")
                keeper = children(process.pid)[0]
                before = cpu_seconds(process.pid) + cpu_seconds(keeper)
                time.sleep(0.5)
                assert cpu_seconds(process.pid) + cpu_seconds(keeper) - before < 0.2, "wrapper spins while waiting"
                Path(str(path) + ".go").touch()
                assert line(process) == "ok"
                assert recovery_records(data, path), "orphan deletion was not recovered"
                assert process.wait(timeout=5) == 37, "original exit status must be preserved"
            finally:
                stop(process)
        print("PASS: protected wrapper with ignored SIGCHLD keeps status and does not spin", flush=True)

        # seccomp-orch-1: bash `kill %1`, GNU timeout and systemd stops signal
        # the whole process group. The workers ignore SIGTERM, so the
        # command's cleanup deletes stay protected instead of failing ENOSYS.
        with (fixture / "group-sigterm.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                _, active = line(process)
                assert active == "1"
                # Not *.lock: the default never_trash would delete it for real.
                path = work / "group-sigterm.txt"
                path.write_bytes(b"removed by the cleanup trap\n")
                process.stdin.write(json.dumps(["term-cleanup", str(path)]) + "\n"); process.stdin.flush()
                assert line(process) == "armed"
                os.killpg(process.pid, signal.SIGTERM)
                assert line(process) == "cleaned"
                assert recovery_records(data, path), "the cleanup's delete was not protected"
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: a process-group SIGTERM leaves the cleanup trap protected", flush=True)

        # seccomp-orch-4: a 32-bit program runs; only its deletes are refused.
        if os.uname().machine == "x86_64":
            probe = work / "probe32"
            probe.write_bytes(i386_probe())
            probe.chmod(0o755)
            (work / "victim").write_bytes(b"stays\n")
            result = subprocess.run([str(BIN), str(probe)], env=protected_env, cwd=work,
                                    capture_output=True, timeout=10)
            if result.returncode == 127 and b"Exec format error" in result.stderr:
                print("SKIP: this kernel runs no 32-bit programs", flush=True)
            else:
                assert result.stdout == b"ok\n", result
                assert result.returncode == errno.ENOSYS, result
                assert (work / "victim").read_bytes() == b"stays\n"
                assert not recovery_records(data, work / "victim")
                print("PASS: 32-bit programs run with their deletes refused", flush=True)

        # seccomp-orch-5: failover forks the replacement at once, which
        # trashes the queued delete; draining first CONTINUEd it for good.
        with (fixture / "failover-queue.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                target, active = line(process)
                assert active == "1"
                _, watchdog, supervisor = protection(process, target)
                os.kill(supervisor, signal.SIGSTOP)
                wait_until(lambda: "State:\tT" in Path(f"/proc/{supervisor}/status").read_text(), "stopped supervisor")
                path = work / "failover-queue.txt"
                path.write_bytes(b"queued during failover\n")
                process.stdin.write(json.dumps(["blocked-unlink", str(path)]) + "\n"); process.stdin.flush()
                thread = line(process)
                def queued():
                    try:
                        return Path(f"/proc/{target}/task/{thread}/syscall").read_text().split()[0] in ("35", "87", "263")
                    except (OSError, IndexError):
                        return False
                wait_until(queued, "queued unlink")
                os.kill(supervisor, signal.SIGKILL)
                assert line(process) == "ok"
                assert not path.exists()
                assert recovery_records(data, path), "failover declined the queued delete"
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: failover hands queued deletes to the replacement", flush=True)

        def in_delete(target, thread):
            try:
                return Path(f"/proc/{target}/task/{thread}/syscall").read_text().split()[0] in ("35", "87", "263")
            except (OSError, IndexError):
                return False

        # A supervisor killed while it handles a delete had dequeued its
        # notification: neither the watchdog nor the replacement can receive
        # it again, and the delete waited until its process was killed. The
        # watchdog answers it from the supervisor's own record.
        import fcntl
        with (fixture / "inflight.log").open("w") as log:
            process = launch(protected_env, log)
            try:
                target, active = line(process)
                assert active == "1"
                _, watchdog, supervisor = protection(process, target)
                delete(process, work, data, "unlink", "inflight-first.txt")
                # A busy trash: the delete stays in a worker's hands.
                busy = open(data / "Trash/.trashd/store.lock", "r+")
                fcntl.flock(busy, fcntl.LOCK_EX)
                path = work / "inflight.txt"
                path.write_bytes(b"in a dead supervisor's hands\n")
                process.stdin.write(json.dumps(["blocked-unlink", str(path)]) + "\n"); process.stdin.flush()
                thread = line(process)
                wait_until(lambda: in_delete(target, thread), "trapped unlink")
                time.sleep(0.5)
                os.kill(supervisor, signal.SIGKILL)
                assert line(process) == "ok", "the delete was never answered"
                # Nothing had been moved: the delete was handed back, and
                # with no preload the kernel ran it.
                assert not path.exists()
                assert not recovery_records(data, path)
                fcntl.flock(busy, fcntl.LOCK_UN)
                busy.close()
                wait_until(lambda: children(watchdog) and children(watchdog)[0] != supervisor, "replacement")
                delete(process, work, data, "unlink", "inflight-after.txt")
                process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                assert process.wait(timeout=5) == 0
            finally:
                stop(process)
        print("PASS: the watchdog answers a delete its dead supervisor had received", flush=True)

        # One delete that waits (here for the busy trash of another
        # filesystem) does not hold up the session's other deletes: they
        # used to be handled strictly one after the other.
        other = second
        if other is None:
            print("SKIP: waiting deletes (no second filesystem in the sandbox)", flush=True)
        else:
            import shutil
            topdir = other / f".Trash-{os.geteuid()}"
            assert not topdir.exists(), topdir
            for part in (topdir, topdir / "files", topdir / "info", topdir / ".trashd"):
                part.mkdir(mode=0o700)
            lock = topdir / ".trashd/store.lock"
            lock.touch(mode=0o600)
            try:
                with (fixture / "workers.log").open("w") as log:
                    process = launch(protected_env, log)
                    try:
                        target, active = line(process)
                        assert active == "1"
                        busy = open(lock, "r+")
                        fcntl.flock(busy, fcntl.LOCK_EX)
                        slow = other / "slow.txt"
                        slow.write_bytes(b"waits for its trash\n")
                        process.stdin.write(json.dumps(["background-unlink", str(slow)]) + "\n"); process.stdin.flush()
                        thread = line(process)
                        wait_until(lambda: in_delete(target, thread), "trapped unlink")
                        time.sleep(0.3)
                        started = time.monotonic()
                        delete(process, work, data, "unlink", "workers-fast.txt")
                        waited = time.monotonic() - started
                        assert waited < 5, f"a waiting delete held up another for {waited:.1f}s"
                        assert slow.exists(), "the waiting delete did not wait"
                        fcntl.flock(busy, fcntl.LOCK_UN)
                        busy.close()
                        assert line(process) == "ok"
                        assert not slow.exists()
                        assert any(b"slow.txt" in info.read_bytes() for info in (topdir / "info").glob("*.trashinfo")), \
                            "the waiting delete was not trashed"
                        process.stdin.write(json.dumps(["exit", ""]) + "\n"); process.stdin.flush()
                        assert process.wait(timeout=5) == 0
                    finally:
                        stop(process)
            finally:
                shutil.rmtree(topdir, ignore_errors=True)
            print("PASS: a delete that waits does not hold up the others", flush=True)

        # seccomp-orch-2: at its descriptor limit (one per adopted orphan)
        # the keeper still answers the supervisor; a request used to carry a
        # descriptor it could not receive, and the delete hung.
        import resource
        def low_descriptor_limit():
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        with (fixture / "broker-emfile.log").open("w") as log:
            process = subprocess.Popen(
                [str(BIN), sys.executable, "-u", "-c", TARGET], env=protected_env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True,
                start_new_session=True, preexec_fn=low_descriptor_limit)
            try:
                _, active = line(process)
                assert active == "1"
                process.stdin.write(json.dumps(["orphans", str(work / "80")]) + "\n"); process.stdin.flush()
                assert line(process, timeout=30) == "spawned"
                delete(process, work, data, "unlink", "broker-emfile.txt")
            finally:
                stop(process)
        print("PASS: a keeper at its descriptor limit still serves deletes", flush=True)

        # seccomp-orch-3: a wrapped command that leaves a setsid daemon
        # (tmux, an agent, a service) exits with its own status at once; the
        # keeper goes on protecting the daemon, whose later delete is trashed.
        victim, go, done = work / "daemon-victim.txt", work / "daemon.go", work / "daemon.done"
        victim.write_bytes(b"deleted by a daemon after logout\n")
        with (fixture / "setsid-daemon.log").open("w") as log:
            process = subprocess.Popen(
                [str(BIN), sys.executable, "-c", DAEMON, str(victim), str(go), str(done)],
                env=protected_env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=log, start_new_session=True)
            try:
                assert process.wait(timeout=5) == 7, "the wrapper waited for a daemon"
                go.touch()
                wait_until(done.exists, "daemon delete")
                assert not victim.exists()
                assert recovery_records(data, victim), "the daemon's delete was not protected"
            finally:
                stop(process)
        print("PASS: a setsid daemon neither holds the session nor loses protection", flush=True)


if __name__ == "__main__":
    run()
