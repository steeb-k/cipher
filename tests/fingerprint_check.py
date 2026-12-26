#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check when fingerprint unlock is offered, and what counts as a try.

fprintd reports a verification that was interrupted as "verify-no-match", which
is also what a wrong finger looks like. Locking a safe used to start the reader
twice, the second start interrupting the first; the interruption counted as a
try, the retry it caused was interrupted in turn, and all three tries were gone
before anybody touched the sensor.

Runs against tests/fake_fprintd.py on a private bus, never the system's. The
verifier, the suspend handling and the unlock screen's own methods are the real
ones; the widget they belong to is a stand-in, as there is no display here. That
leaves out GTK itself: which of its events arrive, and in what order.

    tests/fingerprint_check.py
"""

from __future__ import annotations

import asyncio
import atexit
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

APP_ID = "io.github.steeb_k.Cipher.SelfTest"
SKIPPED = 77  # What meson takes to mean that a test was skipped.

BUS_CONFIG = """<busconfig>
  <listen>unix:dir={directory}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>"""

for tool in ("dbus-daemon", "glib-compile-resources"):
    if shutil.which(tool) is None:
        print(f"Skipped: {tool} is not available")
        sys.exit(SKIPPED)

TMPDIR = Path(tempfile.mkdtemp(prefix="cipher-fingerprint-"))
atexit.register(shutil.rmtree, TMPDIR, True)


def _install_schema() -> None:
    """Compile this application's GSettings schema into a temporary directory.

    Importing gsecrets.config_manager calls Gio.Settings.new(APP_ID) at module
    level, which aborts the process outright if the schema is not installed.
    """
    template = (REPO_ROOT / "data" / "org.gnome.World.Secrets.gschema.xml.in").read_text()
    schema = (
        template.replace("@APP_ID@", APP_ID)
        .replace("@APP_PATH@", "/" + APP_ID.replace(".", "/") + "/")
        .replace("@GETTEXT_PACKAGE@", "secrets")
    )
    (TMPDIR / f"{APP_ID}.gschema.xml").write_text(schema)

    subprocess.run(
        ["glib-compile-schemas", str(TMPDIR)], check=True, capture_output=True
    )
    os.environ["GSETTINGS_SCHEMA_DIR"] = str(TMPDIR)
    os.environ["GSETTINGS_BACKEND"] = "memory"


def _start_bus() -> None:
    """Start a private bus and the fake on it, in place of the system bus."""
    config = TMPDIR / "bus.conf"
    config.write_text(BUS_CONFIG.format(directory=TMPDIR))
    bus = subprocess.Popen(
        ["dbus-daemon", f"--config-file={config}", "--nofork", "--print-address"],
        stdout=subprocess.PIPE,
        text=True,
    )
    atexit.register(bus.terminate)
    address = bus.stdout.readline().strip()
    if not address:
        sys.exit("Could not start a private bus")
    os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = address

    fake = subprocess.Popen(
        [sys.executable, "-W", "ignore", str(REPO_ROOT / "tests" / "fake_fprintd.py")]
    )
    atexit.register(fake.terminate)


def _register_templates() -> None:
    """Make the templates available, which the widget classes load on import."""
    files = "".join(
        f"<file>gtk/{path.name}</file>"
        for path in sorted((REPO_ROOT / "data" / "gtk").glob("*.ui"))
    )
    source = TMPDIR / "templates.gresource.xml"
    source.write_text(
        '<gresources><gresource prefix="/org/gnome/World/Secrets">'
        f"{files}</gresource></gresources>"
    )
    target = TMPDIR / "templates.gresource"
    subprocess.run(
        [
            "glib-compile-resources",
            f"--sourcedir={REPO_ROOT / 'data'}",
            f"--target={target}",
            str(source),
        ],
        check=True,
    )
    Gio.resources_register(Gio.resource_load(str(target)))


_install_schema()
_start_bus()

module = types.ModuleType("gsecrets.const")
module.APP_ID = APP_ID
module.VERSION = "test"
module.IS_DEVEL = False
module.NAME = "Cipher"
module.SHORT_NAME = "secrets"
module.PKCS11_LIB = ""
sys.modules["gsecrets.const"] = module

import gi  # noqa: E402

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("GtkSource", "5")

from gi.events import GLibEventLoopPolicy  # noqa: E402
from gi.repository import Gio, GLib, GObject  # noqa: E402

_register_templates()

import gsecrets  # noqa: E402

gsecrets.const = module

from gsecrets import config_manager, unlock_database  # noqa: E402
from gsecrets.database_manager import DatabaseManager  # noqa: E402
from gsecrets.sleep_lock import SleepLock  # noqa: E402

UnlockDatabase = unlock_database.UnlockDatabase

# Mapping is played by the stand-in below, so chaining up has nothing to do.
unlock_database.Gtk = types.SimpleNamespace(
    Widget=types.SimpleNamespace(do_map=lambda _: None, do_unmap=lambda _: None)
)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(name)
    mark = "PASS" if condition else "FAIL"
    print(f"  [{mark}] {name}" + (f" -- {detail}" if detail and not condition else ""))


class StubToast:
    def __init__(self, text: str) -> None:
        self.text = text
        self.dismissed = False

    def dismiss(self) -> None:
        self.dismissed = True


class StubWindow(GObject.Object):
    """The parts of the window the unlock screen looks at."""

    active = GObject.Property(type=bool, default=True)

    def __init__(self, application, database_manager) -> None:
        super().__init__()
        self.application = application
        self.unlocked_db = types.SimpleNamespace(database_manager=database_manager)
        self.toasts: list[StubToast] = []

    def connect(self, signal, handler):
        # GtkWindow's is-active cannot be set, and here it has to be.
        return super().connect(signal.replace("is-active", "active"), handler)

    def is_active(self) -> bool:
        return self.active

    def show_banner(self, _label) -> None:
        pass

    def send_notification(self, text: str) -> StubToast:
        self.toasts.append(StubToast(text))
        return self.toasts[-1]

    def visible_toasts(self) -> list[str]:
        return [toast.text for toast in self.toasts if not toast.dismissed]


class StubImage:
    def __init__(self) -> None:
        self.props = types.SimpleNamespace(visible=False)
        self.classes: set[str] = set()

    def add_css_class(self, name: str) -> None:
        self.classes.add(name)

    def remove_css_class(self, name: str) -> None:
        self.classes.discard(name)


class UnlockScreen:
    """An UnlockDatabase without the widget: every method is the real one."""

    FPRINT_MAX_TRIES = UnlockDatabase.FPRINT_MAX_TRIES

    def __init__(self, window: StubWindow) -> None:
        self.window = window
        self.database_manager = window.unlocked_db.database_manager
        self.fingerprint_img = StubImage()
        self.provider_group = types.SimpleNamespace(props=types.SimpleNamespace())
        self.event_controller = None
        self.quick_unlock_failed = False
        self.fprint = None
        self.fprint_tries = 0
        self.mapped = False
        self._fprint_toast = None
        self._focus_controller_attached = True
        self._window_active_handler = None
        self._suspending_handler = None
        self._progress = types.SimpleNamespace(end_pulse=lambda: None)

    def __getattr__(self, name: str):
        return types.MethodType(getattr(UnlockDatabase, name), self)

    def add_controller(self, _controller) -> None:
        pass

    def remove_controller(self, _controller) -> None:
        pass

    def _update_missing_file_banner(self) -> None:
        pass

    def get_mapped(self) -> bool:
        return self.mapped

    def show(self) -> None:
        """Be mapped and then focused, both at once, as locking a safe does."""
        self.mapped = True
        self.do_map()
        self.on_enter(None)

    def hide(self) -> None:
        self.mapped = False
        self.do_unmap()


class CheckApplication(Gio.Application):
    suspending = GObject.Property(type=bool, default=False)

    def __init__(self) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.windows: list[StubWindow] = []

    def get_windows(self):
        return self.windows

    def do_activate(self) -> None:  # pylint: disable=arguments-differ
        self.hold()
        self.create_asyncio_task(self.run_checks())

    async def run_checks(self) -> None:
        try:
            await run_checks(self)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            FAILED.append("the checks ran to the end")
        self.quit()


async def control(method: str, *args):
    signature = "(" + "".join("b" if isinstance(a, bool) else "s" for a in args) + ")"
    connection = await Gio.bus_get(Gio.BusType.SYSTEM, None)
    reply = await connection.call(
        "net.reactivated.Fprint",
        "/net/reactivated/Fprint/Device/0",
        "io.github.steeb_k.Cipher.FakeFprint",
        method,
        GLib.Variant(signature, args) if args else None,
        None,
        Gio.DBusCallFlags.NONE,
        1000,
        None,
    )
    return reply.unpack()


async def settle() -> None:
    await asyncio.sleep(0.4)


async def armed() -> bool:
    """Whether a finger on the sensor would be read right now."""
    return (await control("GetState"))[1]


async def claimed() -> bool:
    return (await control("GetState"))[0]


async def run_checks(app: CheckApplication) -> None:
    for _attempt in range(50):
        try:
            await control("GetState")
            break
        except GLib.Error:
            await asyncio.sleep(0.1)

    config_manager.set_fingerprint_quick_unlock(True)

    def locked_screen() -> UnlockScreen:
        manager = DatabaseManager(None, str(TMPDIR / "safe.kdbx"))
        manager.db = types.SimpleNamespace(password="check")
        manager.props.locked = True
        window = StubWindow(app, manager)
        app.windows = [window]
        return UnlockScreen(window)

    print("Locking a safe")
    screen = locked_screen()
    window = screen.window
    screen.show()
    await settle()
    log = (await control("TakeLog"))[0]
    check("no try is used up", screen.fprint_tries == 0, f"{screen.fprint_tries} used")
    check("nothing is said about using the password", not window.toasts,
          str(window.visible_toasts()))
    check("the reader is waiting for a finger", await armed())
    check("it was only started once", log == ["Claim", "VerifyStart"], str(log))

    print("\nHiding and showing the window")
    screen.hide()
    await settle()
    check("the reader is let go of while hidden", not await claimed())
    check("which is not a try either", screen.fprint_tries == 0)
    screen.show()
    await settle()
    check("the reader is back", await armed())
    check("and nothing is said about using the password", not window.visible_toasts())

    print("\nAnother window in front")
    window.active = False
    await settle()
    check("the reader is let go of", not await claimed())
    window.active = True
    await settle()
    check("it is back with the window", await armed())
    check("without using up a try", screen.fprint_tries == 0)

    print("\nFocus leaving and coming straight back")
    screen.on_leave(None)
    screen.on_enter(None)
    await settle()
    check("the reader is still waiting", await armed())
    check("without using up a try", screen.fprint_tries == 0)

    print("\nWrong fingers")
    for attempt in (1, 2):
        await control("Status", "verify-no-match", True)
        await settle()
        check(f"wrong finger {attempt} is one try", screen.fprint_tries == attempt,
              f"{screen.fprint_tries} used")
        check("and may be followed by another", await armed())
    check("the password is not asked for yet", not window.visible_toasts())
    await control("Status", "verify-no-match", True)
    await settle()
    check("the third is the last", screen.fprint_tries == 3 and not await claimed())
    check("and the password is asked for", len(window.visible_toasts()) == 1)

    print("\nResults that are not ours")
    await control("Status", "verify-no-match", True)
    await control("Status", "verify-match", True)
    await settle()
    check("a match for another program does not unlock the safe",
          screen.database_manager.props.locked is True)
    check("nor does a mismatch count", screen.fprint_tries == 3)

    print("\nStarting over")
    screen.hide()
    await settle()
    check("what was said about the tries goes with them", not window.visible_toasts())
    check("and so does the mark on the icon",
          "error" not in screen.fingerprint_img.classes)
    screen.show()
    await settle()
    check("the reader is back", await armed())
    await control("Status", "verify-match", True)
    await settle()
    check("the right finger unlocks the safe",
          screen.database_manager.props.locked is False)
    screen.hide()
    await settle()

    print("\nSuspending")
    guard = SleepLock(app)
    await guard.start()
    screen = locked_screen()
    manager = screen.database_manager
    manager.props.locked = False
    manager.connect("notify::locked", lambda *_: manager.props.locked and screen.show())
    await control("TakeLog")
    await control("PrepareForSleep", True)
    await settle()
    check("the safe is locked", manager.props.locked is True)
    check("the reader is not started on the way down",
          (await control("TakeLog"))[0] == [])
    await control("PrepareForSleep", False)
    await settle()
    check("it is once the machine is back", await armed())
    await control("PrepareForSleep", True)
    await settle()
    check("a reader already waiting is let go of", not await claimed())
    await control("PrepareForSleep", False)
    await settle()
    check("and picked up again", await armed())
    check("none of which is a try", screen.fprint_tries == 0)
    guard.stop()
    screen.hide()
    await settle()


def main() -> int:
    asyncio.set_event_loop_policy(GLibEventLoopPolicy())
    CheckApplication().run([])

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    return 1 if FAILED or not PASSED else 0


if __name__ == "__main__":
    sys.exit(main())
