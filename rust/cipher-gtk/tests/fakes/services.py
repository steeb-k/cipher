# SPDX-License-Identifier: GPL-3.0-only
"""Stand-ins for fprintd, logind, the screen saver, the status notifier watcher
and the background portal, on the private bus of a test session only.

Each service has a connection of its own, so that it can die. A test steers
them through io.github.cipher.Test at /Test.
"""

import os
import select
import sys

from gi.repository import Gio, GLib

SCRATCH = os.environ.get("CIPHER_HEADLESS", "")
ADDRESS = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
# Never anywhere but on the bus of a test session.
if not SCRATCH or SCRATCH not in ADDRESS:
    sys.exit("not in a test session")

DEVICE = "/net/reactivated/Fprint/Device/0"

XML = """
<node>
 <interface name="net.reactivated.Fprint.Manager">
  <method name="GetDefaultDevice"><arg type="o" direction="out"/></method>
 </interface>
 <interface name="net.reactivated.Fprint.Device">
  <method name="Claim"><arg type="s" direction="in"/></method>
  <method name="Release"/>
  <method name="VerifyStart"><arg type="s" direction="in"/></method>
  <method name="VerifyStop"/>
  <signal name="VerifyStatus"><arg type="s"/><arg type="b"/></signal>
 </interface>
 <interface name="org.freedesktop.login1.Manager">
  <method name="Inhibit">
   <arg type="s" direction="in"/><arg type="s" direction="in"/>
   <arg type="s" direction="in"/><arg type="s" direction="in"/>
   <arg type="h" direction="out"/>
  </method>
  <signal name="PrepareForSleep"><arg type="b"/></signal>
 </interface>
 <interface name="org.freedesktop.ScreenSaver">
  <method name="GetActive"><arg type="b" direction="out"/></method>
  <signal name="ActiveChanged"><arg type="b"/></signal>
 </interface>
 <interface name="org.gnome.ScreenSaver">
  <method name="GetActive"><arg type="b" direction="out"/></method>
  <signal name="ActiveChanged"><arg type="b"/></signal>
 </interface>
 <interface name="org.kde.StatusNotifierWatcher">
  <property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
  <method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
  <signal name="StatusNotifierHostUnregistered"/>
 </interface>
 <interface name="org.freedesktop.portal.Background">
  <method name="RequestBackground">
   <arg type="s" direction="in"/><arg type="a{sv}" direction="in"/>
   <arg type="o" direction="out"/>
  </method>
 </interface>
 <interface name="io.github.cipher.Test">
  <method name="Start"><arg type="s" direction="in"/></method>
  <method name="Stop"><arg type="s" direction="in"/></method>
  <method name="Mode"><arg type="s" direction="in"/><arg type="s" direction="in"/></method>
  <method name="Status"><arg type="s" direction="in"/><arg type="b" direction="in"/></method>
  <method name="Emit"><arg type="s" direction="in"/><arg type="b" direction="in"/></method>
  <method name="Calls"><arg type="as" direction="out"/></method>
  <method name="Inhibitors"><arg type="u" direction="out"/></method>
  <method name="Reset"/>
 </interface>
</node>
"""

NODE = Gio.DBusNodeInfo.new_for_xml(XML)

SERVICES = {
    "fprintd": (
        "net.reactivated.Fprint",
        [
            ("/net/reactivated/Fprint/Manager", "net.reactivated.Fprint.Manager"),
            (DEVICE, "net.reactivated.Fprint.Device"),
        ],
    ),
    "logind": (
        "org.freedesktop.login1",
        [("/org/freedesktop/login1", "org.freedesktop.login1.Manager")],
    ),
    "screensaver": (
        "org.freedesktop.ScreenSaver",
        [("/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver")],
    ),
    "gnome-screensaver": (
        "org.gnome.ScreenSaver",
        [("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver")],
    ),
    "watcher": (
        "org.kde.StatusNotifierWatcher",
        [("/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher")],
    ),
    "portal": (
        "org.freedesktop.portal.Desktop",
        [("/org/freedesktop/portal/desktop", "org.freedesktop.portal.Background")],
    ),
}


def connect():
    return Gio.DBusConnection.new_for_address_sync(
        ADDRESS,
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None,
        None,
    )


def own(connection, name):
    connection.call_sync(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "RequestName",
        GLib.Variant("(su)", (name, 4)),
        None,
        Gio.DBusCallFlags.NONE,
        -1,
        None,
    )


class Fakes:
    def __init__(self):
        self.running = {}
        self.modes = {}
        self.calls = []
        self.locks = []
        self.claimed = False
        self.verifying = False
        self.owner = None
        # Held, so that they are not answered.
        self.unanswered = []
        self.control = connect()
        self.control.register_object(
            "/Test", NODE.lookup_interface("io.github.cipher.Test"), self.steer
        )
        own(self.control, "io.github.cipher.Test")
        self.stranger = connect()
        # The application's own name, once it has called something.
        self.application = None

    def start(self, service):
        if service in self.running:
            return
        name, objects = SERVICES[service]
        connection = connect()
        for path, interface in objects:
            connection.register_object(
                path,
                NODE.lookup_interface(interface),
                self.method,
                self.property,
            )
        own(connection, name)
        self.running[service] = connection

    def stop(self, service):
        connection = self.running.pop(service, None)
        if connection is not None:
            connection.close_sync(None)
        if service == "fprintd":
            self.claimed = self.verifying = False

    def emit(self, connection, path, interface, signal, value, to=None):
        connection.emit_signal(to, path, interface, signal, value)
        connection.flush_sync(None)

    def status(self, result, done, forged=False, to=None):
        connection = self.stranger if forged else self.running.get("fprintd")
        if connection is None:
            return
        if done and not forged:
            self.verifying = False
        self.emit(
            connection,
            DEVICE,
            "net.reactivated.Fprint.Device",
            "VerifyStatus",
            GLib.Variant("(sb)", (result, done)),
            to,
        )

    def steer(self, _c, _sender, _path, _interface, method, params, invocation):
        args = params.unpack()
        result = None
        if method == "Start":
            self.start(args[0])
        elif method == "Stop":
            self.stop(args[0])
        elif method == "Mode":
            self.modes[args[0]] = args[1]
        elif method == "Status":
            self.status(args[0], args[1])
        elif method == "Emit":
            what, value = args
            # A signal sent straight to the application passes by the match
            # rules of the bus.
            to = self.application if what.endswith("-direct") else None
            what = what.removesuffix("-direct")
            if what in ("sleep", "forged-sleep"):
                forged = what == "forged-sleep"
                connection = self.stranger if forged else self.running.get("logind")
                if connection is not None:
                    self.emit(
                        connection,
                        "/org/freedesktop/login1",
                        "org.freedesktop.login1.Manager",
                        "PrepareForSleep",
                        GLib.Variant("(b)", (value,)),
                        to,
                    )
            elif what == "tray-host-gone":
                name, objects = SERVICES["watcher"]
                self.emit(
                    self.running["watcher"],
                    objects[0][0],
                    name,
                    "StatusNotifierHostUnregistered",
                    None,
                )
            elif what == "forged-match":
                self.status("verify-match", True, forged=True, to=to)
            elif what == "screensaver":
                for service in ("screensaver", "gnome-screensaver"):
                    name, objects = SERVICES[service]
                    if service in self.running:
                        self.emit(
                            self.running[service],
                            objects[0][0],
                            name,
                            "ActiveChanged",
                            GLib.Variant("(b)", (value,)),
                        )
        elif method == "Calls":
            result = GLib.Variant("(as)", (self.calls,))
        elif method == "Inhibitors":
            result = GLib.Variant("(u)", (self.held(),))
        elif method == "Reset":
            for service in list(self.running):
                self.stop(service)
            for fd in self.locks:
                os.close(fd)
            self.locks = []
            self.calls = []
            self.modes = {}
            self.unanswered = []
        invocation.return_value(result)

    def held(self):
        """The inhibitors whose other end is still open."""
        open_ones = 0
        for fd in self.locks:
            readable, _, _ = select.select([fd], [], [], 0)
            if not readable or os.read(fd, 1):
                open_ones += 1
        return open_ones

    def property(self, _c, _sender, _path, _interface, name):
        """The mode "no" of a property makes it false."""
        return GLib.Variant("b", self.modes.get(name) != "no")

    def method(self, connection, sender, path, interface, method, params, invocation):
        args = params.unpack() if method != "RequestBackground" else ()
        entry = method
        if method == "RequestBackground":
            options = params.unpack()[1]
            entry += " autostart=%s commandline=%s" % (
                options.get("autostart"),
                ",".join(options.get("commandline", [])),
            )
        elif method == "RegisterStatusNotifierItem":
            entry += " " + args[0]
        elif method == "Inhibit":
            entry += " " + args[0] + " " + args[3]
        self.calls.append(entry)
        self.application = sender

        mode = self.modes.get(method, "ok")
        if mode.endswith("-once"):
            del self.modes[method]
            mode = mode[: -len("-once")]
        if mode == "hang":
            self.unanswered.append(invocation)
            return
        if mode == "slow":
            GLib.timeout_add(
                800, self.answer, connection, sender, method, params, invocation, "ok"
            )
            return
        self.answer(connection, sender, method, params, invocation, mode)

    def answer(self, connection, sender, method, params, invocation, mode):
        service = next((s for s, c in self.running.items() if c == connection), None)
        if mode == "die":
            self.unanswered.append(invocation)
            self.stop(service)
            return
        if mode == "denied":
            invocation.return_dbus_error(
                "net.reactivated.Fprint.Error.PermissionDenied", "Not authorized"
            )
            return
        if mode == "claimed":
            invocation.return_dbus_error(
                "net.reactivated.Fprint.Error.AlreadyInUse",
                "Device was already claimed",
            )
            return
        if mode == "other-user":
            invocation.return_dbus_error(
                "net.reactivated.Fprint.Error.AlreadyInUse",
                "Device already in use by another user",
            )
            return
        if mode == "no-device":
            invocation.return_dbus_error(
                "net.reactivated.Fprint.Error.NoSuchDevice", "No devices available"
            )
            return
        if mode == "garbage":
            # Past the check of the type, which would swallow the reply.
            reply = Gio.DBusMessage.new_method_reply(invocation.get_message())
            reply.set_body(GLib.Variant("(sas)", ("?", ["?"])))
            connection.send_message(reply, Gio.DBusSendMessageFlags.NONE)
            self.unanswered.append(invocation)
            return

        if method == "GetDefaultDevice":
            invocation.return_value(GLib.Variant("(o)", (DEVICE,)))
        elif method == "Claim":
            self.claimed = True
            invocation.return_value(None)
        elif method == "Release":
            self.claimed = self.verifying = False
            invocation.return_value(None)
        elif method == "VerifyStart":
            self.verifying = True
            invocation.return_value(None)
        elif method == "VerifyStop":
            # As fprintd does: an interrupted verification looks like a wrong
            # finger.
            if self.verifying:
                self.status("verify-no-match", True)
            invocation.return_value(None)
        elif method == "Inhibit":
            read, write = os.pipe()
            fds = Gio.UnixFDList.new()
            index = fds.append(write)
            os.close(write)
            self.locks.append(read)
            invocation.return_value_with_unix_fd_list(
                GLib.Variant("(h)", (index,)), fds
            )
        elif method == "GetActive":
            invocation.return_value(GLib.Variant("(b)", (False,)))
        elif method == "RegisterStatusNotifierItem":
            invocation.return_value(None)
        elif method == "RequestBackground":
            options = params.unpack()[1]
            handle = "/org/freedesktop/portal/desktop/request/%s/%s" % (
                sender[1:].replace(".", "_"),
                options["handle_token"],
            )
            invocation.return_value(GLib.Variant("(o)", (handle,)))
            response = 1 if mode == "cancel" else 0
            self.emit(
                connection,
                handle,
                "org.freedesktop.portal.Request",
                "Response",
                GLib.Variant("(ua{sv})", (response, {})),
            )


def main():
    fakes = Fakes()
    loop = GLib.MainLoop()
    # Gone with the session.
    fakes.control.set_exit_on_close(True)
    loop.run()


main()
