// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/tray.py`: a StatusNotifierItem with a `com.canonical.dbusmenu`
//! menu, on GIO's D-Bus. It follows run-in-background, being how a hidden
//! window is brought back.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use adw::prelude::*;
use gettextrs::gettext;
use gtk::gdk::gdk_pixbuf;
use gtk::{gio, glib};

use crate::{config, config_manager};

pub const WATCHER_NAME: &str = "org.kde.StatusNotifierWatcher";
const WATCHER_PATH: &str = "/StatusNotifierWatcher";
pub const ITEM_PATH: &str = "/StatusNotifierItem";
pub const ITEM_INTERFACE: &str = "org.kde.StatusNotifierItem";
pub const MENU_PATH: &str = "/MenuBar";
pub const MENU_INTERFACE: &str = "com.canonical.dbusmenu";

/// Item ids of the menu. 0 is the root.
const MENU_SHOW: i32 = 1;
const MENU_SEPARATOR: i32 = 2;
const MENU_QUIT: i32 = 3;

const PIXMAP_SIZE: i32 = 64;

const ITEM_XML: &str = r#"<node><interface name="org.kde.StatusNotifierItem">
<property name="Category" type="s" access="read"/>
<property name="Id" type="s" access="read"/>
<property name="Title" type="s" access="read"/>
<property name="Status" type="s" access="read"/>
<property name="IconName" type="s" access="read"/>
<property name="IconPixmap" type="a(iiay)" access="read"/>
<property name="OverlayIconName" type="s" access="read"/>
<property name="AttentionIconName" type="s" access="read"/>
<property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
<property name="ItemIsMenu" type="b" access="read"/>
<property name="Menu" type="o" access="read"/>
<method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
<method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
<method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
<method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method>
<signal name="NewIcon"/>
<signal name="NewStatus"><arg type="s"/></signal>
<signal name="NewToolTip"/>
</interface></node>"#;

/// What a host needs to show a menu that does not change.
const MENU_XML: &str = r#"<node><interface name="com.canonical.dbusmenu">
<property name="Version" type="u" access="read"/>
<property name="Status" type="s" access="read"/>
<property name="TextDirection" type="s" access="read"/>
<property name="IconThemePath" type="as" access="read"/>
<method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/><arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method>
<method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method>
<method name="GetProperty"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
<method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method>
<method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method>
<method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
<method name="AboutToShowGroup"><arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/></method>
<signal name="ItemsPropertiesUpdated"><arg type="a(ia{sv})"/><arg type="a(ias)"/></signal>
<signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
<signal name="ItemActivationRequested"><arg type="i"/><arg type="u"/></signal>
</interface></node>"#;

struct Tray {
    connection: gio::DBusConnection,
    objects: Vec<gio::RegistrationId>,
    owner: Option<gio::OwnerId>,
    watch: Option<gio::WatcherId>,
    host_gone: Option<gio::SignalSubscription>,
}

thread_local! {
    static TRAY: RefCell<Option<Tray>> = const { RefCell::new(None) };
    /// Whether the icon last announced was the one of an unlocked safe.
    static UNLOCKED: Cell<bool> = const { Cell::new(false) };
}

pub fn is_published() -> bool {
    TRAY.with_borrow(Option::is_some)
}

/// Whether something shows tray icons right now. Without it a hidden window has
/// nothing to bring it back with, as on a GNOME without an extension for it.
pub fn has_host() -> bool {
    let Ok(connection) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else {
        return false;
    };
    let answer = connection.call_sync(
        Some(WATCHER_NAME),
        WATCHER_PATH,
        "org.freedesktop.DBus.Properties",
        "Get",
        Some(&(WATCHER_NAME, "IsStatusNotifierHostRegistered").to_variant()),
        None,
        gio::DBusCallFlags::NO_AUTO_START,
        1000,
        gio::Cancellable::NONE,
    );
    match answer {
        Ok(reply) => reply.child_value(0).as_variant().and_then(|v| v.get()) != Some(false),
        // A watcher that is there and does not know the question has a host:
        // that is what it is for. Anything else, such as a sandbox that does
        // not let it be asked, is no tray.
        Err(err) => {
            let unknown = [
                "org.freedesktop.DBus.Error.UnknownProperty",
                "org.freedesktop.DBus.Error.UnknownInterface",
                "org.freedesktop.DBus.Error.UnknownMethod",
                "org.freedesktop.DBus.Error.InvalidArgs",
            ];
            gio::DBusError::remote_error(&err).is_some_and(|name| unknown.contains(&name.as_str()))
        }
    }
}

/// Whether a window may be hidden: the application is to stay, and the icon
/// that brings the window back is there to be seen.
pub fn can_hide() -> bool {
    config_manager::get_run_in_background() && is_published() && has_host()
}

/// Follow run-in-background.
pub fn apply_setting() {
    if config_manager::get_run_in_background() {
        start();
    } else {
        stop();
        crate::application::show_hidden_windows();
    }
}

fn start() {
    if is_published() {
        return;
    }
    let connection = match gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) {
        Ok(connection) => connection,
        Err(err) => {
            log::warn!("No session bus for the tray icon: {err}");
            return;
        }
    };
    UNLOCKED.set(any_unlocked());
    let mut tray = Tray {
        connection: connection.clone(),
        objects: Vec::new(),
        owner: None,
        watch: None,
        host_gone: None,
    };
    match export_item(&connection) {
        Ok(id) => tray.objects.push(id),
        Err(err) => {
            log::warn!("Could not export the tray icon: {err}");
            return;
        }
    }
    // Without the menu a click still shows the window.
    match export_menu(&connection) {
        Ok(id) => tray.objects.push(id),
        Err(err) => log::warn!("Could not export the tray menu: {err}"),
    }
    // The sandbox of Flatpak grants no name that has a process id in it.
    let name = if std::path::Path::new("/.flatpak-info").exists() {
        connection
            .unique_name()
            .map(String::from)
            .unwrap_or_default()
    } else {
        let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        tray.owner = Some(gio::bus_own_name_on_connection(
            &connection,
            &name,
            gio::BusNameOwnerFlags::NONE,
            |_, _| {},
            |_, _| {},
        ));
        name
    };
    // Also for a panel that comes later, or is restarted. Python registers once.
    tray.watch = Some(gio::bus_watch_name_on_connection(
        &connection,
        WATCHER_NAME,
        gio::BusNameWatcherFlags::NONE,
        move |connection, _, _| register(&connection, &name),
        |_, _| crate::application::on_tray_gone(),
    ));
    // The watcher can outlive what shows the icons, as that of Plasma does.
    tray.host_gone = Some(connection.subscribe_to_signal(
        Some(WATCHER_NAME),
        Some(WATCHER_NAME),
        Some("StatusNotifierHostUnregistered"),
        Some(WATCHER_PATH),
        None,
        gio::DBusSignalFlags::NONE,
        |_| {
            if !has_host() {
                crate::application::on_tray_gone();
            }
        },
    ));
    TRAY.set(Some(tray));
}

fn register(connection: &gio::DBusConnection, name: &str) {
    connection.call(
        Some(WATCHER_NAME),
        WATCHER_PATH,
        WATCHER_NAME,
        "RegisterStatusNotifierItem",
        Some(&(name,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
        |result| {
            if let Err(err) = result {
                log::info!("No status notifier host available: {err}");
            }
        },
    );
}

pub fn stop() {
    let Some(mut tray) = TRAY.take() else {
        return;
    };
    tray.host_gone.take();
    if let Some(watch) = tray.watch.take() {
        gio::bus_unwatch_name(watch);
    }
    for id in tray.objects.drain(..) {
        if let Err(err) = tray.connection.unregister_object(id) {
            log::debug!("{err}");
        }
    }
    if let Some(owner) = tray.owner.take() {
        gio::bus_unown_name(owner);
    }
}

fn any_unlocked() -> bool {
    gio::Application::default()
        .and_downcast::<adw::Application>()
        .is_some_and(|app| {
            crate::application::windows(&app)
                .iter()
                .filter_map(crate::widgets::window::Window::unlocked_safe)
                .any(|safe| !safe.is_locked())
        })
}

/// The icon is gray once everything is locked. Called whenever that may have
/// changed.
pub fn refresh() {
    let unlocked = any_unlocked();
    if UNLOCKED.replace(unlocked) != unlocked {
        repaint();
    }
}

/// Have the host read the icon again.
pub fn repaint() {
    TRAY.with_borrow(|tray| {
        let Some(tray) = tray else {
            return;
        };
        for signal in ["NewIcon", "NewToolTip"] {
            if let Err(err) =
                tray.connection
                    .emit_signal(None, ITEM_PATH, ITEM_INTERFACE, signal, None)
            {
                log::debug!("Could not announce the new tray icon: {err}");
            }
        }
    });
}

/// The icon of the chosen color, gray while all is locked.
pub fn icon_name() -> String {
    let color = if any_unlocked() {
        config_manager::get_icon_color().to_string()
    } else {
        "locked".to_owned()
    };
    format!("{}-tray-{color}", config::APP_ID)
}

/// The pixels for hosts that do not find the name, as those of a build that is
/// not installed cannot: ARGB32 in network byte order.
fn pixmap(name: &str) -> Vec<(i32, i32, Vec<u8>)> {
    let path = format!(
        "{}/icons/scalable/apps/{name}.svg",
        config::RESOURCE_BASE_PATH
    );
    let Ok(svg) = gio::resources_lookup_data(&path, gio::ResourceLookupFlags::NONE) else {
        return Vec::new();
    };
    let loader = gdk_pixbuf::PixbufLoader::new();
    loader.set_size(PIXMAP_SIZE, PIXMAP_SIZE);
    let written = loader.write(&svg);
    let closed = loader.close();
    let (Ok(()), Ok(()), Some(picture)) = (written, closed, loader.pixbuf()) else {
        log::debug!("Could not draw the tray icon");
        return Vec::new();
    };
    let picture = if picture.has_alpha() {
        picture
    } else {
        match picture.add_alpha(false, 0, 0, 0) {
            Ok(picture) => picture,
            Err(_) => return Vec::new(),
        }
    };
    let (width, height) = (picture.width(), picture.height());
    let stride = picture.rowstride() as usize;
    let source = picture.read_pixel_bytes();
    let mut argb = Vec::with_capacity((width * height * 4) as usize);
    for row in source.chunks(stride).take(height as usize) {
        for pixel in row[..width as usize * 4].as_chunks::<4>().0 {
            argb.extend_from_slice(&[pixel[3], pixel[0], pixel[1], pixel[2]]);
        }
    }
    vec![(width, height, argb)]
}

fn interface(xml: &str, name: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(name)
        .ok_or_else(|| glib::Error::new(gio::IOErrorEnum::Failed, "no such interface"))
}

/// Show every window, or make one. Python shows one.
fn present() {
    let Some(app) = gio::Application::default().and_downcast::<adw::Application>() else {
        return;
    };
    let windows = crate::application::windows(&app);
    if windows.is_empty() {
        app.activate();
        return;
    }
    // The one used last comes first, and is to end up in front.
    for window in windows.iter().rev() {
        window.present();
    }
}

fn export_item(connection: &gio::DBusConnection) -> Result<gio::RegistrationId, glib::Error> {
    connection
        .register_object(ITEM_PATH, &interface(ITEM_XML, ITEM_INTERFACE)?)
        .method_call(|_, _, _, _, method, _, invocation| {
            // A host with a menu never calls ContextMenu; for one without,
            // doing something beats doing nothing.
            let show = method != "Scroll";
            invocation.return_value(None);
            if show {
                present();
            }
        })
        .property(|_, _, _, _, name| match name {
            "Category" => "ApplicationStatus".to_variant(),
            "Id" => config::APP_ID.to_variant(),
            "Title" => config::NAME.to_variant(),
            "Status" => "Active".to_variant(),
            "IconName" => icon_name().to_variant(),
            "IconPixmap" => pixmap(&icon_name()).to_variant(),
            "ToolTip" => (
                icon_name(),
                Vec::<(i32, i32, Vec<u8>)>::new(),
                config::NAME,
                "",
            )
                .to_variant(),
            // A left click is to arrive as Activate, not open the menu.
            "ItemIsMenu" => false.to_variant(),
            "Menu" => glib::variant::ObjectPath::try_from(MENU_PATH)
                .expect("a path")
                .to_variant(),
            _ => "".to_variant(),
        })
        .build()
}

type Properties = HashMap<String, glib::Variant>;

fn item_properties(id: i32) -> Properties {
    let mut properties = Properties::new();
    let label = match id {
        MENU_SHOW => gettext("Show Window"),
        MENU_QUIT => gettext("Quit"),
        MENU_SEPARATOR => {
            properties.insert("type".into(), "separator".to_variant());
            return properties;
        }
        _ => return properties,
    };
    properties.insert("label".into(), label.to_variant());
    properties.insert("enabled".into(), true.to_variant());
    properties.insert("visible".into(), true.to_variant());
    properties
}

fn layout() -> (i32, Properties, Vec<glib::Variant>) {
    let children = [MENU_SHOW, MENU_SEPARATOR, MENU_QUIT]
        .map(|id| (id, item_properties(id), Vec::<glib::Variant>::new()).to_variant())
        .to_vec();
    let mut root = Properties::new();
    root.insert("children-display".into(), "submenu".to_variant());
    (0, root, children)
}

fn clicked(id: i32) {
    // After the reply has gone out.
    glib::idle_add_local_once(move || match id {
        MENU_SHOW => present(),
        // The action, so that it is a quit and not a request to hide.
        MENU_QUIT => {
            if let Some(app) = gio::Application::default() {
                app.activate_action("quit", None);
            }
        }
        _ => {}
    });
}

fn export_menu(connection: &gio::DBusConnection) -> Result<gio::RegistrationId, glib::Error> {
    connection
        .register_object(MENU_PATH, &interface(MENU_XML, MENU_INTERFACE)?)
        .method_call(|_, _, _, _, method, parameters, invocation| {
            let reply = match method {
                "GetLayout" => Some((1u32, layout()).to_variant()),
                "GetGroupProperties" => {
                    let mut ids = parameters
                        .try_child_value(0)
                        .and_then(|ids| ids.get::<Vec<i32>>())
                        .unwrap_or_default();
                    if ids.is_empty() {
                        ids = vec![MENU_SHOW, MENU_SEPARATOR, MENU_QUIT];
                    }
                    // No more than there are, whatever is asked for.
                    ids.truncate(8);
                    let items: Vec<(i32, Properties)> = ids
                        .into_iter()
                        .map(|id| (id, item_properties(id)))
                        .collect();
                    Some((items,).to_variant())
                }
                "GetProperty" => {
                    let value = parameters
                        .get::<(i32, String)>()
                        .and_then(|(id, name)| item_properties(id).remove(&name))
                        .unwrap_or_else(|| "".to_variant());
                    Some((value,).to_variant())
                }
                "Event" => {
                    let id = parameters.child_value(0).get::<i32>();
                    let event = parameters.child_value(1);
                    if let (Some(id), Some("clicked")) = (id, event.str()) {
                        clicked(id);
                    }
                    None
                }
                "EventGroup" => {
                    for event in parameters.child_value(0).iter() {
                        let id = event.child_value(0).get::<i32>();
                        if let (Some(id), Some("clicked")) = (id, event.child_value(1).str()) {
                            clicked(id);
                        }
                    }
                    Some((Vec::<i32>::new(),).to_variant())
                }
                "AboutToShow" => Some((false,).to_variant()),
                "AboutToShowGroup" => Some((Vec::<i32>::new(), Vec::<i32>::new()).to_variant()),
                _ => None,
            };
            invocation.return_value(reply.as_ref());
        })
        .property(|_, _, _, _, name| match name {
            "Version" => 3u32.to_variant(),
            "Status" => "normal".to_variant(),
            "TextDirection" => {
                if gtk::Widget::default_direction() == gtk::TextDirection::Rtl {
                    "rtl".to_variant()
                } else {
                    "ltr".to_variant()
                }
            }
            "IconThemePath" => Vec::<String>::new().to_variant(),
            _ => "".to_variant(),
        })
        .build()
}
