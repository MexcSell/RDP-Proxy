"""Offline tests. Registry, device inventory, SetupAPI and subprocesses are mocked."""
import os
import unittest
from unittest.mock import MagicMock, patch

import tap_device as tap


class DriverPackage(unittest.TestCase):
    def test_package_matches_signed_files(self):
        tap.verify_driver()


@unittest.skipUnless(os.name == "nt", "Windows registry bindings")
class DeviceLookup(unittest.TestCase):
    instance = r"ROOT\NET\0008"
    guid = "{ab2be2b3-8c31-401a-ba69-2369a0db5634}"

    def setUp(self):
        import winreg
        self.reg = self.enterContext(patch.object(winreg, "OpenKey", return_value=MagicMock()))
        self.create = self.enterContext(patch.object(winreg, "CreateKeyEx"))
        self.write = self.enterContext(patch.object(winreg, "SetValueEx"))
        self.installer = self.enterContext(patch.object(tap, "_install"))
        self.cmd = self.enterContext(patch.object(tap.subprocess, "run"))
        self.device = dict(id=self.instance, present=True, problem=0, service="tap0901",
                           name="User renamed", hardware_ids=r"ROOT\TAP0901")
        self.inventory = self.enterContext(patch.object(tap.adapters, "list_adapters", return_value=[self.device]))
        self.values = {"Instance": self.instance, "Configured": self.guid}
        self.enterContext(patch.object(tap, "_value", side_effect=lambda key, name: self.values.get(name, "")))
        self.entry = self.enterContext(patch.object(tap, "_interface", return_value=(self.guid, 44)))

    def assert_read_only(self):
        self.cmd.assert_not_called()
        self.installer.assert_not_called()
        self.write.assert_not_called()
        self.create.assert_not_called()

    def test_lookup_is_read_only_and_uses_current_index(self):
        import winreg
        self.assertEqual(tap._find_or_install(), (self.guid, 44))
        self.reg.assert_called_once_with(winreg.HKEY_LOCAL_MACHINE, tap.KEY, 0, winreg.KEY_READ)
        self.entry.assert_called_once_with(self.instance)
        self.assert_read_only()

    def test_missing_optional_guid_does_not_reconfigure(self):
        self.values.pop("Configured")
        self.assertEqual(tap._find_or_install(), (self.guid, 44))
        self.assert_read_only()

    def test_disabled_missing_or_foreign_devices_are_never_changed(self):
        for overrides in (dict(problem=22), dict(service=""), dict(service="wintun"),
                          dict(present=False), dict(hardware_ids="Wintun")):
            with self.subTest(overrides=overrides), patch.dict(self.device, overrides):
                with self.assertRaises(ValueError):
                    tap._find_or_install()
        self.inventory.return_value = []
        with self.assertRaises(ValueError):
            tap._find_or_install()
        self.assert_read_only()

    def test_recycled_device_identity_is_rejected(self):
        self.values["InterfaceGuid"] = "{00000000-0000-0000-0000-000000000000}"
        with self.assertRaisesRegex(ValueError, "identity"):
            tap._find_or_install()
        self.assert_read_only()

    def test_incomplete_record_never_creates_a_duplicate(self):
        self.values.pop("Instance")
        with self.assertRaisesRegex(ValueError, "identity"):
            tap._find_or_install()
        self.assert_read_only()

    def test_first_use_records_identity_only(self):
        import winreg
        self.reg.side_effect = FileNotFoundError()
        self.installer.return_value = self.instance
        key = self.create.return_value.__enter__.return_value
        self.assertEqual(tap._find_or_install(), (self.guid, 44))
        self.installer.assert_called_once_with(key)
        self.write.assert_called_once_with(key, "InterfaceGuid", 0, winreg.REG_SZ, self.guid)
        self.cmd.assert_not_called()

