import pathlib
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrynav1_ssh_unlock as core  # noqa: E402


class FakeClient:
    def __init__(self):
        self.opened = False
        self.closed = False
        self.reopened = False

    def open(self):
        self.opened = True

    def close(self):
        self.closed = True

    def reopen(self):
        self.reopened = True
        self.closed = False
        return self


class FakeGateway(FakeClient):
    def __init__(self, fail_apm=False):
        super().__init__()
        self.fail_apm = fail_apm
        self.requests = []

    def request(self, target, uds, expected=None):
        self.requests.append(bytes(uds))
        if uds[0] == 0x31:
            if self.fail_apm:
                raise core.ProtocolError("NRC 0x31")
            return bytes.fromhex("71 01 10 0e")
        return bytes.fromhex("50 03 00 32 01 f4")


def make_args():
    return types.SimpleNamespace(timeout=7.0, pending_timeout=50.0,
                                  tester_address="F4", window_timeout=300.0)


class DirectTransferTest(unittest.TestCase):
    def test_activate_uses_session3_and_apm_then_direct_client(self):
        gateway = FakeGateway()
        direct = FakeClient()
        args = make_args()
        with mock.patch.object(core, "wait_for_direct_hsfz", return_value=True), \
             mock.patch.object(core, "HsfzClient", return_value=direct) as ctor:
            out = core.activate_direct_hsfz({"ip": "169.254.1.2"}, args, gateway,
                                            log=lambda *a: None)
        self.assertIs(out, direct)
        self.assertEqual(gateway.requests, [bytes.fromhex("10 03"),
                                           bytes.fromhex("31 01 10 0E")])
        self.assertTrue(gateway.closed)
        self.assertTrue(direct.opened)
        ctor.assert_called_once_with("169.254.1.2", timeout=7.0, pending_timeout=50.0,
                                     tester=0xF4)

    def test_activate_falls_back_when_listener_does_not_open(self):
        gateway = FakeGateway()
        args = make_args()
        with mock.patch.object(core, "wait_for_direct_hsfz", return_value=False), \
             mock.patch.object(core, "HsfzClient") as ctor:
            out = core.activate_direct_hsfz({"ip": "169.254.1.2"}, args, gateway,
                                            log=lambda *a: None)
        self.assertIsNone(out)
        self.assertTrue(gateway.reopened)
        self.assertFalse(gateway.closed)
        ctor.assert_not_called()

    def test_activate_falls_back_if_apm_rejected(self):
        gateway = FakeGateway(fail_apm=True)
        with mock.patch.object(core, "wait_for_direct_hsfz") as wait, \
             mock.patch.object(core, "HsfzClient") as ctor:
            out = core.activate_direct_hsfz({"ip": "169.254.1.2"}, make_args(), gateway,
                                            log=lambda *a: None)
        self.assertIsNone(out)
        self.assertTrue(gateway.reopened)
        self.assertFalse(gateway.closed)
        wait.assert_not_called()
        ctor.assert_not_called()

    def test_direct_path_flash_then_finalizes_after_reset(self):
        gateway = FakeGateway()
        direct = FakeClient()
        args = make_args()
        with mock.patch.object(core, "activate_direct_hsfz", return_value=direct), \
             mock.patch.object(core, "run_flash", return_value=9) as run, \
             mock.patch.object(core, "finish_direct_transfer_after_reset") as finish:
            result = core.run_flash_with_direct_transfer(
                {"ip": "169.254.1.2"}, args, gateway, b"img", {"version": "x"})
        self.assertEqual(result, 9)
        run.assert_called_once_with(direct, b"img", args, {"version": "x"},
                                    known_good=True, keepalive=True)
        finish.assert_called_once_with("169.254.1.2", args)
        self.assertTrue(direct.closed)

    def test_activation_failure_refuses_without_flash_by_default(self):
        gateway = FakeGateway()
        args = make_args()
        with mock.patch.object(core, "activate_direct_hsfz", return_value=None), \
             mock.patch.object(core, "run_flash", return_value=5) as run, \
             mock.patch.object(core, "finish_direct_transfer_after_reset") as finish:
            with self.assertRaises(core.ProtocolError):
                core.run_flash_with_direct_transfer(
                    {"ip": "169.254.1.2"}, args, gateway, b"img", {"version": "x"})
        run.assert_not_called()
        finish.assert_not_called()

    def test_activation_failure_allows_gateway_fallback_only_when_enabled(self):
        gateway = FakeGateway()
        args = make_args()
        args.allow_gateway_fallback = True
        with mock.patch.object(core, "activate_direct_hsfz", return_value=None), \
             mock.patch.object(core, "run_flash", return_value=5) as run, \
             mock.patch.object(core, "finish_direct_transfer_after_reset") as finish:
            result = core.run_flash_with_direct_transfer(
                {"ip": "169.254.1.2"}, args, gateway, b"img", {"version": "x"})
        self.assertEqual(result, 5)
        self.assertIs(run.call_args.args[0], gateway)
        finish.assert_not_called()

    def test_no_hu_ip_refuses_without_activation(self):
        gateway = FakeGateway()
        with mock.patch.object(core, "activate_direct_hsfz") as activate, \
             mock.patch.object(core, "run_flash", return_value=1) as run:
            with self.assertRaises(core.ProtocolError):
                core.run_flash_with_direct_transfer(
                    {"ip": "0.0.0.0"}, make_args(), gateway, b"img", {"version": "x"})
        activate.assert_not_called()
        run.assert_not_called()

    def test_no_hu_ip_allows_gateway_fallback_only_when_enabled(self):
        gateway = FakeGateway()
        args = make_args()
        args.allow_gateway_fallback = True
        with mock.patch.object(core, "activate_direct_hsfz") as activate, \
             mock.patch.object(core, "run_flash", return_value=1) as run:
            result = core.run_flash_with_direct_transfer(
                {"ip": "0.0.0.0"}, args, gateway, b"img", {"version": "x"})
        self.assertEqual(result, 1)
        activate.assert_not_called()
        self.assertIs(run.call_args.args[0], gateway)

    def test_direct_transfer_ip_rejects_missing_and_zero(self):
        self.assertIsNone(core.direct_transfer_ip({}))
        self.assertIsNone(core.direct_transfer_ip({"ip": None}))
        self.assertIsNone(core.direct_transfer_ip({"ip": "0.0.0.0"}))
        self.assertEqual(core.direct_transfer_ip({"ip": "169.254.1.2"}), "169.254.1.2")

    def test_slow_flash_mode_forces_gateway_even_with_valid_ip(self):
        gateway = FakeGateway()
        args = make_args()
        args.flash_mode = "slow"
        with mock.patch.object(core, "activate_direct_hsfz") as activate, \
             mock.patch.object(core, "run_flash", return_value=7) as run:
            result = core.run_flash_with_direct_transfer(
                {"ip": "169.254.1.2"}, args, gateway, b"img", {"version": "x"})
        self.assertEqual(result, 7)
        activate.assert_not_called()
        self.assertIs(run.call_args.args[0], gateway)

    def test_flash_mode_resolution_and_legacy_alias(self):
        self.assertEqual(core.flash_mode_from_args(make_args()), "fast")
        args = make_args()
        args.flash_mode = "slow"
        self.assertEqual(core.flash_mode_from_args(args), "slow")
        args = make_args()
        args.flash_mode = "fast"
        args.allow_gateway_fallback = True
        self.assertEqual(core.flash_mode_from_args(args), "slow")
        args = make_args()
        args.flash_mode = "turbo"
        with self.assertRaises(core.ProtocolError):
            core.flash_mode_from_args(args)

    def test_finish_after_reset_sends_rc_sdb_then_rc_aam(self):
        seen = []

        class Context:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def request(self, target, uds, expected=None):
                uds = bytes(uds)
                seen.append(uds)
                if uds == bytes.fromhex("31 01 10 0F"):
                    raise core.ProtocolError("gateway closed the connection")
                return b"\x71\x01\x10\x10"

        with mock.patch.object(core, "HsfzClient", return_value=Context()), \
             mock.patch.object(core, "wait_for_direct_hsfz", return_value=True), \
             mock.patch.object(core.time, "sleep") as sleep:
            core.finish_direct_transfer_after_reset("169.254.1.2", make_args(),
                                                   log=lambda *a: None)
        self.assertEqual(seen, [bytes.fromhex("22 25 04"), bytes.fromhex("31 01 10 10 01"),
                                bytes.fromhex("22 25 04"), bytes.fromhex("31 01 10 0F")])
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [5.0, 30.0])

    def test_flash_segment_sends_tester_present_every_two_seconds(self):
        clock = [0.0]
        tester_presents = []

        class Client:
            def request(self, target, uds, expected=None):
                uds = bytes(uds)
                if uds[0] == 0x34:
                    return bytes.fromhex("74 40 00 00 00 04")
                if uds[0] == 0x36:
                    clock[0] += 3.0
                    return bytes((0x76, uds[1]))
                if uds[0] == 0x37:
                    return b"\x77"
                raise AssertionError(uds.hex())

            def send_tester_present(self):
                tester_presents.append(clock[0])

        with mock.patch.object(core.time, "monotonic", side_effect=lambda: clock[0]):
            core.flash_segment(Client(), 0x100, b"12345", "test", keepalive=True)
        self.assertEqual(tester_presents, [3.0, 6.0])


if __name__ == "__main__":
    unittest.main()
