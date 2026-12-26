#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
"""A stand-in for fprintd, run as its own process by fingerprint_check.py.

Follows src/device.c of fprintd 1.94.5 where it matters to a client:

* A claim belongs to one D-Bus connection. Claiming twice from the same one is
  "Device was already claimed"; anybody else is "another user".
* VerifyStatus is broadcast, not sent only to whoever holds the claim.
* Interrupting a verification, with VerifyStop or with Release, reports
  "verify-no-match" unless a result was already reported. This is the part that
  matters most: it cannot be told apart from a wrong finger by its name.
* A verification that reported its result still has to be stopped.

It also owns logind's name, to announce a suspend. Only ever run it on a private
bus: it claims well-known system names.
"""

from __future__ import annotations

from gi.repository import Gio, GLib

BUS_NAME = "net.reactivated.Fprint"
LOGIN1_BUS = "org.freedesktop.login1"
LOGIN1_PATH = "/org/freedesktop/login1"
MANAGER_PATH = "/net/reactivated/Fprint/Manager"
DEVICE_PATH = "/net/reactivated/Fprint/Device/0"
ERROR = "net.reactivated.Fprint.Error."

MANAGER_XML = """<node><interface name="net.reactivated.Fprint.Manager">
  <method name="GetDefaultDevice"><arg type="o" direction="out"/></method>
</interface></node>"""

DEVICE_XML = """<node><interface name="net.reactivated.Fprint.Device">
  <method name="ListEnrolledFingers">
    <arg type="s" direction="in"/><arg type="as" direction="out"/>
  </method>
  <method name="Claim"><arg type="s" direction="in"/></method>
  <method name="Release"/>
  <method name="VerifyStart"><arg type="s" direction="in"/></method>
  <method name="VerifyStop"/>
  <signal name="VerifyStatus"><arg type="s"/><arg type="b"/></signal>
</interface></node>"""

# What a check uses to touch the sensor and to look at what happened.
CONTROL_XML = """<node><interface name="io.github.steeb_k.Cipher.FakeFprint">
  <method name="Status">
    <arg type="s" direction="in"/><arg type="b" direction="in"/>
  </method>
  <method name="GetState">
    <arg type="b" direction="out"/><arg type="b" direction="out"/>
  </method>
  <method name="TakeLog"><arg type="as" direction="out"/></method>
  <method name="PrepareForSleep"><arg type="b" direction="in"/></method>
</interface></node>"""


class FakeFprintd:
    def __init__(self, connection: Gio.DBusConnection) -> None:
        self.connection = connection
        self.holder: str | None = None
        self.verifying = False
        self.reported = False
        self.log: list[str] = []

        for path, xml, handler in (
            (MANAGER_PATH, MANAGER_XML, self.on_manager_call),
            (DEVICE_PATH, DEVICE_XML, self.on_device_call),
            (DEVICE_PATH, CONTROL_XML, self.on_control_call),
        ):
            info = Gio.DBusNodeInfo.new_for_xml(xml).interfaces[0]
            connection.register_object(path, info, handler, None, None)

    def report(self, result: str, done: bool) -> None:
        self.log.append(result)
        self.connection.emit_signal(
            None,
            DEVICE_PATH,
            "net.reactivated.Fprint.Device",
            "VerifyStatus",
            GLib.Variant("(sb)", (result, done)),
        )
        # Nothing was reported about a verification of ours if none is running:
        # that is how a check plays the part of another program's.
        self.reported = self.reported or (done and self.verifying)

    def interrupt(self) -> None:
        if self.verifying and not self.reported:
            self.report("verify-no-match", True)
        self.verifying = False
        self.reported = False

    def on_manager_call(self, _con, _sender, _path, _iface, _method, _args, invocation):
        invocation.return_value(GLib.Variant("(o)", (DEVICE_PATH,)))

    def on_device_call(self, _con, sender, _path, _iface, method, _args, invocation):
        def fail(name: str, message: str) -> None:
            self.log.append(f"{method}: {name}")
            invocation.return_dbus_error(ERROR + name, message)

        if method == "ListEnrolledFingers":
            invocation.return_value(GLib.Variant("(as)", (["right-index-finger"],)))
            return

        if self.holder is None:
            if method != "Claim":
                fail("ClaimDevice", "Device was not claimed before use")
                return
        elif method == "Claim":
            fail("AlreadyInUse", "Device was already claimed")
            return
        elif sender != self.holder:
            fail("AlreadyInUse", "Device already in use by another user")
            return

        if method == "VerifyStart" and self.verifying:
            fail("AlreadyInUse", "Verification already in progress")
            return
        if method == "VerifyStop" and not self.verifying:
            fail("NoActionInProgress", "No verification in progress")
            return

        self.log.append(method)
        if method == "Claim":
            self.holder = sender
        elif method == "VerifyStart":
            self.verifying = True
        else:
            self.interrupt()
            if method == "Release":
                self.holder = None

        invocation.return_value(None)

    def on_control_call(self, _con, _sender, _path, _iface, method, args, invocation):
        reply = None
        if method == "Status":
            self.report(*args.unpack())
        elif method == "GetState":
            reply = GLib.Variant(
                "(bb)",
                (self.holder is not None, self.verifying and not self.reported),
            )
        elif method == "TakeLog":
            reply = GLib.Variant("(as)", (self.log,))
            self.log = []
        elif method == "PrepareForSleep":
            self.connection.emit_signal(
                None,
                LOGIN1_PATH,
                "org.freedesktop.login1.Manager",
                "PrepareForSleep",
                args,
            )
        invocation.return_value(reply)


def main() -> None:
    connection = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    service = FakeFprintd(connection)  # noqa: F841
    for name in (LOGIN1_BUS, BUS_NAME):
        Gio.bus_own_name_on_connection(
            connection, name, Gio.BusNameOwnerFlags.NONE, None, None
        )
    GLib.MainLoop().run()


if __name__ == "__main__":
    main()
