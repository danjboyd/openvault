"""Python runner of the M4 shared client suite (docs/m4-plan.md).

Runs every case in tests/shared/cases.txt through the vaultclient module,
checks Python's leak rules, the memory scan and the fork behaviour. Run by
run.sh (python3 -I: no user site, no PYTHONPATH), which sets
OPENVAULT_PYPATH to the directory holding the built module.
"""
import asyncio
import copy
import ctypes
import gc
import multiprocessing
import os
import pickle
import sys
import unittest

sys.path.insert(0, os.environ["OPENVAULT_PYPATH"])
import vaultclient  # noqa: E402

CASES = os.environ["OPENVAULT_CASES"]


def load_cases():
    """(name, kind, value) per case; value is bytes, inverted bytes, a code
    or an error kind. The scan marker is kept inverted."""
    out = []
    with open(CASES) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            name, rest = line.split("\t", 1)
            name = "" if name == '""' else name
            f_ = rest.split()
            if f_[0] == "ok" and f_[1] == "repeat":
                out.append((name, "ok", bytes.fromhex(f_[2]) * int(f_[3])))
            elif f_[0] == "ok":
                out.append((name, "ok", bytes.fromhex(f_[1])))
            elif f_[0] == "ok-inverted":
                out.append((name, "ok-inverted", bytes.fromhex(f_[1])))
            elif f_[0] == "refused":
                out.append((name, "refused", int(f_[1])))
            else:
                out.append((name, "error", f_[1]))
    return out


ERRORS = {
    "bad-name": vaultclient.BadName,
    "agent": vaultclient.AgentError,
    "protocol": vaultclient.ProtocolError,
}


def inverted_marker():
    return next(v for n, k, v in load_cases() if n == "scan/marker")


class SharedCases(unittest.TestCase):
    def test_cases(self):
        cases = load_cases()
        self.assertGreaterEqual(len(cases), 20)
        for name, kind, want in cases:
            with self.subTest(name=name):
                if kind in ("ok", "ok-inverted"):
                    with vaultclient.fetch(name) as s:
                        if kind == "ok":
                            ok = s.use(lambda mv: mv.tobytes() == want)
                        else:
                            ok = s.use(lambda mv: len(mv) == len(want) and all(
                                (~a & 0xFF) == b for a, b in zip(mv, want)))
                        self.assertTrue(ok)
                elif kind == "refused":
                    with self.assertRaises(vaultclient.Refused) as cm:
                        vaultclient.fetch(name)
                    self.assertEqual(cm.exception.code, want)
                else:
                    with self.assertRaises(ERRORS[want]):
                        vaultclient.fetch(name)


class LeakRules(unittest.TestCase):
    def setUp(self):
        self.s = vaultclient.fetch("app/simple")

    def tearDown(self):
        self.s.close()

    def test_redacted(self):
        for text in (repr(self.s), str(self.s), f"{self.s}", "%s" % self.s):
            self.assertNotIn("hunter2", text)
            self.assertIn("redacted", text)

    def test_no_pickle_or_copy(self):
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            with self.assertRaises(TypeError):
                pickle.dumps(self.s, protocol=proto)
        with self.assertRaises(TypeError):
            copy.copy(self.s)
        with self.assertRaises(TypeError):
            copy.deepcopy(self.s)

    def test_no_bytes_outside_use(self):
        for conv in (bytes, bytearray, memoryview):
            with self.assertRaises((BufferError, TypeError)):
                conv(self.s)

    def test_view_is_read_only_and_dies_with_use(self):
        kept = []

        def cb(mv):
            self.assertTrue(mv.readonly)
            with self.assertRaises(TypeError):
                mv[0] = 0
            kept.append(mv)

        self.s.use(cb)
        with self.assertRaises(ValueError):  # released memoryview
            kept[0].tobytes()

    def test_escaped_slice_is_wiped_and_raises(self):
        kept = []
        with self.assertRaises(vaultclient.VaultError):
            self.s.use(lambda mv: kept.append(mv[1:]))
        self.assertEqual(kept[0].tobytes(), b"\0" * 6)  # zeros, not the secret
        self.assertTrue(self.s.closed)
        with self.assertRaises(vaultclient.VaultError):
            self.s.use(lambda mv: None)
        del kept[:]
        gc.collect()

    def test_escaped_slice_then_escape_hatch_refuses(self):
        kept = []
        with self.assertRaises(vaultclient.VaultError):
            self.s.use(lambda mv: kept.append(mv[:]))
        with self.assertRaises(vaultclient.VaultError):
            self.s.expose_as_str_unsafe()  # never zeros posing as a secret
        del kept[:]
        gc.collect()

    def test_one_view_per_use(self):
        # Nothing else (another thread, in real life) gets its own view
        # while the callback runs.
        def cb(mv):
            with self.assertRaises(BufferError):
                memoryview(self.s)
            with self.assertRaises(BufferError):
                bytes(self.s)
            return mv[2:4].tobytes()  # the callback's own slices are fine

        self.assertEqual(self.s.use(cb), b"nt")

    def test_close_inside_use_waits(self):
        def cb(mv):
            self.s.close()
            self.assertFalse(self.s.closed)
            with self.assertRaises(vaultclient.VaultError):
                self.s.expose_as_str_unsafe()
            return mv.tobytes()

        self.assertEqual(self.s.use(cb), b"hunter2")
        self.assertTrue(self.s.closed)

    def test_close_and_context_manager(self):
        with vaultclient.fetch("app/simple") as s:
            self.assertEqual(s.use(len), 7)
        self.assertTrue(s.closed)
        with self.assertRaises(vaultclient.VaultError):
            s.use(len)
        s.close()  # twice is fine

    def test_escape_hatch(self):
        self.assertEqual(self.s.expose_as_str_unsafe(), "hunter2")
        with vaultclient.fetch("app/nuls") as s:
            with self.assertRaises(vaultclient.VaultError):
                s.expose_as_str_unsafe()  # not UTF-8

    def test_fetch_async(self):
        async def go():
            s = await vaultclient.fetch_async("app/simple")
            with s:
                return s.use(lambda mv: mv.tobytes() == b"hunter2")

        self.assertTrue(asyncio.run(go()))

    @unittest.skipUnless(hasattr(os, "fork"), "Windows has no fork")
    def test_harden_process_in_child(self):
        pid = os.fork()
        if pid == 0:
            try:
                vaultclient.harden_process()
                import resource
                ok = resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
            except BaseException:
                ok = False
            os._exit(0 if ok else 1)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(status, 0)


def _mp_child(s):  # never reached: the secret can't be sent
    return 0


@unittest.skipUnless(hasattr(os, "fork"), "Windows has no fork")
class Fork(unittest.TestCase):
    def test_child_gets_error(self):
        s = vaultclient.fetch("app/simple")
        pid = os.fork()
        if pid == 0:
            try:
                s.use(lambda mv: None)
                code = 1
            except vaultclient.VaultError:
                code = 0
            except BaseException:
                code = 2
            os._exit(code)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        self.assertTrue(s.use(lambda mv: mv.tobytes() == b"hunter2"))
        s.close()

    def test_multiprocessing_refuses(self):
        s = vaultclient.fetch("app/simple")
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(1) as pool:
            with self.assertRaises(TypeError):
                pool.apply(_mp_child, (s,))
        s.close()


@unittest.skipUnless(os.environ.get("OPENVAULT_SCAN_LIB"), "no /proc scan here")
class MemoryScan(unittest.TestCase):
    def test_scan(self):
        lib = ctypes.CDLL(os.environ["OPENVAULT_SCAN_LIB"])
        lib.ov_scan.restype = ctypes.c_long
        lib.ov_scan.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        inv = inverted_marker()

        def scan():
            return lib.ov_scan(inv, len(inv))

        self.assertEqual(scan(), 0, "marker present before the fetch")
        s = vaultclient.fetch("scan/marker")
        self.assertGreaterEqual(s.use(lambda mv: scan()), 1,
                                "scanner can't see the locked buffer")
        s.close()
        gc.collect()
        self.assertEqual(scan(), 0, "marker left in memory after close")
        # The escaped-view path: zeroed at once, unmapped when the view dies.
        s = vaultclient.fetch("scan/marker")
        kept = []
        with self.assertRaises(vaultclient.VaultError):
            s.use(lambda mv: kept.append(mv[1:]))
        self.assertEqual(scan(), 0, "marker left after an escaped view")
        del kept[:]
        gc.collect()
        self.assertEqual(scan(), 0, "marker left after the view died")
        s = vaultclient.fetch("scan/marker")
        leaked = s.expose_as_str_unsafe()
        s.close()
        self.assertGreaterEqual(scan(), 1, "scanner missed the unsafe copy")
        del leaked


if __name__ == "__main__":
    unittest.main()
