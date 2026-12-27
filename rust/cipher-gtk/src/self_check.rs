// SPDX-License-Identifier: GPL-3.0-only
//! `--self-check`: builds every template, exercises its signals and compares the
//! result with the `.ui` files and the Python classes. Any GLib warning,
//! critical or error makes the check fail, because that is how GtkBuilder
//! reports a template it could not apply.

use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

use adw::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gio, glib};

use crate::registry::{Template, TEMPLATES};

/// What one `.ui` file and its Python class require. Derived by `build.rs`.
struct Expected {
    ui: &'static str,
    class: &'static str,
    parent: &'static str,
    types: &'static [&'static str],
    children: &'static [&'static str],
    /// (emitting class, signal, handler, class that the emitter is declared in)
    signals: &'static [(&'static str, &'static str, &'static str, &'static str)],
    actions: &'static [&'static str],
}

include!(concat!(env!("OUT_DIR"), "/expected.rs"));

static PROBLEMS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn capture_log_messages() {
    glib::log_set_writer_func(|level, fields| {
        if matches!(
            level,
            glib::LogLevel::Error | glib::LogLevel::Critical | glib::LogLevel::Warning
        ) {
            let field = |key: &str| {
                fields
                    .iter()
                    .find(|f| f.key() == key)
                    .and_then(|f| f.value_str())
                    .unwrap_or_default()
            };
            PROBLEMS.lock().unwrap().push(format!(
                "{level:?} {}: {}",
                field("GLIB_DOMAIN"),
                field("MESSAGE")
            ));
        }
        glib::log_writer_default(level, fields)
    });
}

fn take_problems() -> Vec<String> {
    std::mem::take(&mut PROBLEMS.lock().unwrap())
}

pub fn run() -> ExitCode {
    // Never the user's settings, whatever display this runs on.
    std::env::set_var("GSETTINGS_BACKEND", "memory");
    capture_log_messages();

    if let Err(err) = gtk::init() {
        eprintln!("self-check failed: cannot initialize GTK: {err}");
        return ExitCode::FAILURE;
    }

    // NON_UNIQUE: never hand the check over to an already running instance.
    let app = crate::application::build(gio::ApplicationFlags::NON_UNIQUE);
    if let Err(err) = app.register(gio::Cancellable::NONE) {
        eprintln!("self-check failed: cannot register the application: {err}");
        return ExitCode::FAILURE;
    }

    // Whatever starting up logged, such as errors in style.css.
    let mut failures = take_problems();

    // Proves that the log capture sees what it is meant to see.
    glib::g_warning!("cipher-gtk", "canary (expected)");
    if take_problems().len() != 1 {
        failures.push("the log capture does not work".to_string());
    }

    check_resources(&mut failures);

    // Everything that would make GTK abort while building a template is
    // checked for all types first, because templates instantiate each other.
    for expected in EXPECTED {
        match TEMPLATES.iter().find(|t| t.ui == expected.ui) {
            Some(template) => preflight(expected, template, &mut failures),
            None => failures.push(format!("{}.ui: no Rust type", expected.ui)),
        }
    }
    if !failures.is_empty() {
        for failure in &failures {
            eprintln!("self-check failed: {failure}");
        }
        eprintln!("self-check: stopped before building any template");
        return ExitCode::FAILURE;
    }

    // A window to hold whatever cannot be presented by itself.
    let host = host_window(&app);

    let mut loaded = 0;
    for expected in EXPECTED {
        if let Some(template) = TEMPLATES.iter().find(|t| t.ui == expected.ui) {
            if check_template(expected, template, &app, &mut failures) {
                loaded += 1;
            }
        }
    }
    for template in TEMPLATES {
        if !EXPECTED.iter().any(|e| e.ui == template.ui) {
            failures.push(format!("{}.ui: registered but not expected", template.ui));
        }
    }
    for ui in PLAIN_UI {
        if check_plain_ui(ui, &host, &mut failures) {
            loaded += 1;
        }
    }
    let total = EXPECTED.len() + PLAIN_UI.len();

    check_widgets(&host, &mut failures);
    host.destroy();

    let window = crate::widgets::window::Window::new(&app);
    window.invoke_initial_screen();
    let before = PROBLEMS.lock().unwrap().len();
    window.present();
    spin(Duration::from_millis(500));
    let mapped = window.is_mapped();
    let clean = PROBLEMS.lock().unwrap().len() == before;
    println!("main window: mapped {mapped}, clean {clean}");
    if !mapped {
        failures.push("the main window was not mapped".into());
    }
    window.destroy();
    spin(Duration::from_millis(100));

    failures.extend(take_problems());
    println!(
        "GTK {}.{}.{}, libadwaita {}.{}.{}",
        gtk::major_version(),
        gtk::minor_version(),
        gtk::micro_version(),
        adw::major_version(),
        adw::minor_version(),
        adw::micro_version()
    );
    println!("{loaded} of {total} .ui files loaded");
    if failures.is_empty() {
        println!("self-check passed");
        ExitCode::SUCCESS
    } else {
        for failure in &failures {
            eprintln!("self-check failed: {failure}");
        }
        eprintln!("self-check: {} failure(s)", failures.len());
        ExitCode::FAILURE
    }
}

/// A window large enough for any dialog.
fn host_window(app: &adw::Application) -> adw::ApplicationWindow {
    adw::ApplicationWindow::builder()
        .application(app)
        .default_width(900)
        .default_height(700)
        .build()
}

fn spin(duration: Duration) {
    let main_loop = glib::MainLoop::new(None, false);
    let quit = main_loop.clone();
    glib::timeout_add_local_once(duration, move || quit.quit());
    main_loop.run();
}

/// Waits until the widget is laid out, which takes long on a busy machine.
fn wait_for_size(widget: &impl IsA<gtk::Widget>) {
    for _ in 0..100 {
        spin(Duration::from_millis(100));
        if widget.is_mapped() && widget.width() > 0 {
            break;
        }
    }
}

fn check_resources(failures: &mut Vec<String>) {
    let base = crate::RESOURCE_BASE_PATH;
    if let Err(err) =
        gio::resources_lookup_data(&format!("{base}/style.css"), gio::ResourceLookupFlags::NONE)
    {
        failures.push(format!("style.css: {err}"));
    }

    let Some(display) = gtk::gdk::Display::default() else {
        failures.push("no display".into());
        return;
    };
    let theme = gtk::IconTheme::for_display(&display);
    let (mut bundled, mut system) = (0, 0);
    let app_icon = [crate::APP_ID];
    for name in ICONS.iter().chain(&app_icon) {
        let in_bundle = ["status", "apps"].iter().any(|dir| {
            gio::resources_get_info(
                &format!("{base}/icons/scalable/{dir}/{name}.svg"),
                gio::ResourceLookupFlags::NONE,
            )
            .is_ok()
        });
        if !theme.has_icon(name) {
            failures.push(format!("icon {name} does not resolve"));
        } else if in_bundle {
            bundled += 1;
        } else {
            system += 1;
        }
    }
    println!("icons: {bundled} from the bundle, {system} from the system theme");
}

fn preflight(expected: &Expected, template: &Template, failures: &mut Vec<String>) {
    let ui = expected.ui;
    let mut fail = |what: String| failures.push(format!("{ui}.ui: {what}"));

    let gtype = (template.gtype)();
    if gtype.name() != expected.class {
        fail(format!("the Rust type is named {}", gtype.name()));
    }
    let builder = gtk::Builder::new();
    if gtype.parent() != Some(builder.type_from_name(expected.parent)) {
        fail(format!("parent is not {}", expected.parent));
    }
    for name in expected.types {
        if !builder.type_from_name(name).is_valid() {
            fail(format!("type {name} is not registered"));
        }
    }
    let handlers = (template.handlers)();
    for (_, signal, handler, _) in expected.signals {
        if !handlers.contains(handler) {
            fail(format!("no callback {handler} for {signal}"));
        }
    }
}

/// Returns whether the template was built with all its children.
fn check_template(
    expected: &Expected,
    template: &Template,
    app: &adw::Application,
    failures: &mut Vec<String>,
) -> bool {
    let ui = expected.ui;
    let fail = |failures: &mut Vec<String>, what: String| {
        failures.push(format!("{ui}.ui: {what}"));
    };
    let gtype = (template.gtype)();

    let problems_before = PROBLEMS.lock().unwrap().len();
    let widget = (template.construct)();

    let mut unbound = 0;
    for name in expected.children {
        if template_child(&widget, gtype, name).is_none() {
            fail(failures, format!("child {name} is not bound"));
            unbound += 1;
        }
    }

    // A new window each time, so that no focus is carried over from the
    // previous widget.
    let host = host_window(app);
    present(&widget, &host, ui, failures);

    crate::RECORD_CALLS.set(true);
    crate::HANDLER_CALLS.with_borrow_mut(Vec::clear);
    let mut objects = Vec::new();
    collect_objects(&widget, &mut objects);
    for (emitter, signal, handler, owner) in expected.signals {
        let emitters: Vec<&glib::Object> = objects
            .iter()
            // GTK's own widgets have gestures of the same classes, which
            // cannot be emitted without a real event.
            .filter(|(object, on)| !object.is::<gtk::EventController>() || on == owner)
            .map(|(object, _)| object)
            .filter(|object| {
                if *emitter == expected.parent || *emitter == expected.class {
                    object.as_ptr() == widget.upcast_ref::<glib::Object>().as_ptr()
                } else {
                    object.type_().name() == *emitter
                }
            })
            .collect();
        for object in emitters {
            emit(object, signal);
        }
        if !called(expected.class, handler) {
            fail(failures, format!("{signal} does not reach {handler}"));
        }
    }
    for action in expected.actions {
        if widget.activate_action(action, None).is_err() || !called(expected.class, action) {
            fail(failures, format!("action {action} is not installed"));
        }
    }

    dismiss(&widget);
    host.destroy();
    spin(Duration::from_millis(50));
    let logged = PROBLEMS.lock().unwrap().len() - problems_before;
    println!(
        "{ui}.ui: {}: {}/{} children, {} signal(s), {} action(s){}",
        expected.class,
        expected.children.len() - unbound,
        expected.children.len(),
        expected.signals.len(),
        expected.actions.len(),
        if logged > 0 {
            format!(", {logged} WARNING(S)")
        } else {
            String::new()
        }
    );
    unbound == 0
}

fn called(class: &str, name: &str) -> bool {
    crate::HANDLER_CALLS.with_borrow(|calls| calls.iter().any(|(c, n)| *c == class && n == name))
}

/// `gtk_widget_get_template_child`, which the bindings only offer for children
/// known at compile time.
fn template_child(widget: &gtk::Widget, gtype: glib::Type, name: &str) -> Option<glib::Object> {
    use glib::translate::{from_glib_none, IntoGlib, ToGlibPtr};
    // SAFETY: the pointers are valid for the duration of the call, and the
    // returned object is borrowed from the widget, so a new reference is taken.
    unsafe {
        from_glib_none(gtk::ffi::gtk_widget_get_template_child(
            widget.to_glib_none().0,
            gtype.into_glib(),
            name.to_glib_none().0,
        ))
    }
}

/// The widget, its descendants and all their event controllers. Window
/// controls are left out, and those of a dialog: emitting `clicked` there would
/// close the window or the dialog.
///
/// Of a dialog only its content is looked at. Around it is what libadwaita
/// shows it in, which on a narrow window is a bottom sheet with a button that no
/// user can reach: `clicked` there opens the sheet again after it was closed,
/// and closing it a second time is an assertion failure in libadwaita.
fn collect_objects(widget: &gtk::Widget, objects: &mut Vec<(glib::Object, &'static str)>) {
    if widget.is::<gtk::WindowControls>() || widget.type_().name() == "AdwSheetControls" {
        return;
    }
    objects.push((widget.clone().upcast(), ""));
    let controllers = widget.observe_controllers();
    let owner = widget.type_().name();
    objects.extend(
        (0..controllers.n_items())
            .filter_map(|i| controllers.item(i))
            .map(|controller| (controller, owner)),
    );
    if let Some(dialog) = widget.downcast_ref::<adw::Dialog>() {
        if let Some(content) = dialog.child() {
            collect_objects(&content, objects);
        }
        return;
    }
    let mut child = widget.first_child();
    while let Some(widget) = child {
        collect_objects(&widget, objects);
        child = widget.next_sibling();
    }
}

/// Emits `signal`, which may carry a detail, with placeholder arguments.
fn emit(object: &glib::Object, signal: &str) {
    let (name, detail) = match signal.split_once("::") {
        Some((name, detail)) => (name, Some(detail)),
        None => (signal, None),
    };
    let Some(id) = glib::subclass::signal::SignalId::lookup(name, object.type_()) else {
        return;
    };
    let args: Vec<glib::Value> = id
        .query()
        .param_types()
        .iter()
        .map(|param| {
            let param = param.type_();
            if param == glib::Type::STRING {
                detail.unwrap_or("x").to_value()
            } else if param == gtk::ListBoxRow::static_type() {
                gtk::ListBoxRow::new().to_value()
            } else {
                // Zero, the first enum value, or no object.
                glib::Value::from_type(param)
            }
        })
        .collect();
    match detail {
        Some(detail) => {
            object.emit_with_details::<()>(id, glib::Quark::from_str(detail), &to_dyn(&args))
        }
        None => {
            object.emit_by_name_with_values(name, &args);
        }
    }
}

fn to_dyn(values: &[glib::Value]) -> Vec<&dyn ToValue> {
    values.iter().map(|value| value as &dyn ToValue).collect()
}

/// Puts the widget on screen so that layout and CSS problems show up.
fn present(
    widget: &gtk::Widget,
    host: &adw::ApplicationWindow,
    ui: &str,
    failures: &mut Vec<String>,
) {
    if let Some(window) = widget.downcast_ref::<gtk::Window>() {
        window.present();
    } else {
        host.present();
        if let Some(dialog) = widget.downcast_ref::<adw::Dialog>() {
            host.set_content(Some(&gtk::Box::new(gtk::Orientation::Vertical, 0)));
            // Until the window has a size libadwaita does not know that it is
            // too narrow for a floating dialog, and changing over logs warnings.
            wait_for_size(host);
            dialog.present(Some(host));
        } else if let Some(popover) = widget.downcast_ref::<gtk::Popover>() {
            // Small, so that there is room beside it: GTK 4.22 takes a popover
            // down again that is left with none.
            let anchor = gtk::Button::builder()
                .halign(gtk::Align::Center)
                .valign(gtk::Align::Center)
                .build();
            host.set_content(Some(&anchor));
            // Popping up before the window is on screen blocks in Wayland.
            wait_for_size(host);
            popover.set_parent(&anchor);
            popover.popup();
        } else if widget.is::<gtk::FlowBoxChild>() {
            let parent = gtk::FlowBox::new();
            parent.append(widget);
            host.set_content(Some(&parent));
        } else if widget.is::<gtk::ListBoxRow>() {
            let parent = gtk::ListBox::new();
            parent.append(widget);
            host.set_content(Some(&parent));
        } else {
            host.set_content(Some(widget));
        }
    }
    wait_for_size(widget);
    // A dialog is given its own size while it opens.
    let content = widget.downcast_ref::<adw::Dialog>().and_then(|d| d.child());
    if let Some(content) = content {
        wait_for_size(&content);
    }
    if !widget.is_mapped() {
        failures.push(format!("{ui}.ui: was not mapped"));
    }
}

fn dismiss(widget: &gtk::Widget) {
    if let Some(window) = widget.downcast_ref::<gtk::Window>() {
        window.destroy();
    } else if let Some(dialog) = widget.downcast_ref::<adw::Dialog>() {
        dialog.force_close();
    } else if let Some(popover) = widget.downcast_ref::<gtk::Popover>() {
        popover.popdown();
        popover.unparent();
    }
    spin(Duration::from_millis(50));
}

/// A `.ui` file without a template: the shortcuts dialog, which libadwaita
/// loads by itself from the resource base path.
fn check_plain_ui(ui: &str, host: &adw::ApplicationWindow, failures: &mut Vec<String>) -> bool {
    let name = ui.replace('_', "-");
    let builder = gtk::Builder::new();
    let path = format!("{}/{name}.ui", crate::RESOURCE_BASE_PATH);
    if let Err(err) = builder.add_from_resource(&path) {
        failures.push(format!("{ui}.ui: {err}"));
        return false;
    }
    let Some(dialog) = builder.object::<adw::Dialog>(ui).or_else(|| {
        builder
            .objects()
            .into_iter()
            .find_map(|o| o.downcast::<adw::Dialog>().ok())
    }) else {
        failures.push(format!("{ui}.ui: contains no dialog"));
        return false;
    };
    let widget: gtk::Widget = dialog.upcast();
    present(&widget, host, ui, failures);
    dismiss(&widget);
    println!("{ui}.ui: no template, built with GtkBuilder");
    true
}

/// Behavior of the custom widgets and of the bindings that the templates
/// declare on their properties.
fn check_widgets(host: &adw::ApplicationWindow, failures: &mut Vec<String>) {
    use crate::create_database::CreateDatabase;
    use crate::entry_row::EntryRow;
    use crate::group_row::GroupRow;
    use crate::provider::pkcs11_provider::SmartCardRow;
    use crate::provider::sim::{SimKey, SimKeys};
    use crate::provider::yubikey_provider::{YubiKeyInfo, YubiKeyRow};
    use crate::widgets::add_list_box::AddListBox;
    use crate::widgets::error_revealer::ErrorRevealer;
    use crate::widgets::password_level_bar::PasswordLevelBar;
    use crate::widgets::progress_icon::ProgressIcon;

    let mut check = |what: &str, ok: bool| {
        println!("{what}: {}", if ok { "ok" } else { "FAILED" });
        if !ok {
            failures.push(what.to_string());
        }
    };

    let page: CreateDatabase = glib::Object::new();
    page.imp()
        .password_row
        .set_text("correct horse battery staple");
    spin(Duration::from_secs(3));
    let mut objects = Vec::new();
    collect_objects(page.upcast_ref(), &mut objects);
    let level_bar = objects
        .iter()
        .find_map(|(o, _)| o.downcast_ref::<PasswordLevelBar>());
    check(
        "password_row text reaches PasswordLevelBar.password",
        level_bar.is_some_and(|bar| {
            bar.password() == "correct horse battery staple" && bar.value() == 4.0
        }),
    );

    let row: EntryRow = glib::Object::new();
    row.set_title("A title");
    row.set_subtitle("A subtitle");
    let mut objects = Vec::new();
    collect_objects(row.upcast_ref(), &mut objects);
    let texts: Vec<String> = objects
        .iter()
        .map(|(object, _)| object)
        .filter_map(|o| o.downcast_ref::<gtk::Inscription>())
        .filter_map(|i| i.text())
        .map(Into::into)
        .collect();
    check(
        "EntryRow.title and subtitle reach the inscriptions",
        texts == ["A title", "A subtitle"],
    );

    let row: GroupRow = glib::Object::new();
    row.set_title("A group");
    let mut objects = Vec::new();
    collect_objects(row.upcast_ref(), &mut objects);
    let shown = objects
        .iter()
        .filter_map(|(object, _)| object.downcast_ref::<gtk::Inscription>())
        .any(|inscription| inscription.text().as_deref() == Some("A group"));
    check("GroupRow.title reaches the inscription", shown);

    let revealer: ErrorRevealer = glib::Object::new();
    revealer.reveal(true, Some("Broken"));
    let mut objects = Vec::new();
    collect_objects(revealer.upcast_ref(), &mut objects);
    let shown = objects
        .iter()
        .map(|(object, _)| object)
        .filter_map(|o| o.downcast_ref::<gtk::Label>())
        .any(|label| label.label() == "Broken");
    check(
        "ErrorRevealer.label reaches the label and reveals",
        shown && revealer.imp()._revealer.reveals_child(),
    );

    let list: AddListBox = glib::Object::builder()
        .property("label", "Add")
        .property("action-name", "test.add")
        .build();
    let model = gtk::StringList::new(&["one", "two"]);
    list.set_model(&model, |_| adw::ActionRow::new().upcast());
    let filled = list.n_items() == 2;
    model.splice(0, 1, &[]);
    let activated = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = activated.clone();
    list.connect_local("row-activated", false, move |_| {
        seen.set(true);
        None
    });
    if let Some(inner) = list.child().and_downcast::<gtk::ListBox>() {
        if let Some(row) = inner.row_at_index(0) {
            inner.emit_by_name::<()>("row-activated", &[&row]);
        }
    }
    check(
        "AddListBox follows its model and forwards row-activated",
        filled && list.n_items() == 1 && activated.get(),
    );

    let history: crate::widgets::history_row::HistoryRow = glib::Object::new();
    let toggled = history.activate_action("historyrow.reveal", None).is_ok();
    check(
        "historyrow.reveal toggles HistoryRow.reveal",
        toggled
            && history.reveal()
            && history.imp().visibility_button.icon_name().as_deref()
                == Some("eye-not-looking-symbolic"),
    );

    let icon: ProgressIcon = glib::Object::new();
    icon.set_progress(0.4);
    let snapshot = gtk::Snapshot::new();
    icon.snapshot(&snapshot, 16.0, 16.0);
    check("ProgressIcon draws", snapshot.to_node().is_some());

    let progress: crate::widgets::osd_progress_bar::OsdProgressBar = glib::Object::new();
    let content = gtk::Label::new(None);
    progress.set_content(Some(content.clone()));
    host.set_content(Some(&progress));
    progress.start_pulse();
    spin(Duration::from_millis(100));
    progress.end_pulse();
    check(
        "OsdProgressBar holds its content and pulses",
        progress.content().as_ref() == Some(content.upcast_ref()),
    );

    // A simulated key, so that no device is looked for.
    crate::provider::set_yubikeys(std::sync::Arc::new(SimKeys(vec![SimKey::new(
        123456,
        None,
        Some(b"self check"),
    )])));
    let unlock = YubiKeyRow::for_unlocking(None);
    let create = YubiKeyRow::for_creating();
    let smart_card = SmartCardRow::for_creating();
    let group = adw::PreferencesGroup::new();
    group.add(unlock.widget());
    group.add(create.widget());
    group.add(smart_card.widget());
    host.set_content(Some(&group));
    host.present();
    spin(Duration::from_millis(300));
    let listed = unlock
        .widget()
        .model()
        .and_then(|model| model.item(1))
        .and_downcast::<YubiKeyInfo>();
    check(
        "YubiKey rows list a key and preselect none",
        listed.is_some_and(|info| info.label() == "YubiKey 5 [123456] - Slot 2")
            && unlock.widget().is_visible()
            && unlock.widget().selected() == 0
            && create.widget().selected() == 0
            && unlock.token().is_none(),
    );
    check(
        "The smart card row offers no card until one is read",
        smart_card.widget().selected() == 0 && smart_card.selected_label().is_none(),
    );
    crate::provider::set_yubikeys(std::sync::Arc::new(crate::provider::otp::NoKeys));
    host.set_content(gtk::Widget::NONE);
}
