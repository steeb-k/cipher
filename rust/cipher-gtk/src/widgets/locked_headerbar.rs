// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/locked_headerbar.py`.

use adw::subclass::prelude::*;
use gtk::glib;

use crate::recent_files_menu::recent_files_menu;
use crate::recent_manager::RecentManager;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/locked_headerbar.ui")]
    pub struct LockedHeaderBar {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub split_button: TemplateChild<adw::SplitButton>,

        pub recents: std::cell::OnceCell<RecentManager>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for LockedHeaderBar {
        const NAME: &'static str = "LockedHeaderBar";
        type Type = super::LockedHeaderBar;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    #[gtk::template_callbacks]
    impl LockedHeaderBar {}

    impl ObjectImpl for LockedHeaderBar {
        fn constructed(&self) {
            self.parent_constructed();
            let recents = self.recents.get_or_init(RecentManager::new);
            let weak = self.obj().downgrade();
            recents.connect_changed(move || {
                if let Some(bar) = weak.upgrade() {
                    bar.set_menu();
                }
            });
            self.obj().set_menu();
        }
    }
    impl WidgetImpl for LockedHeaderBar {}
    impl BinImpl for LockedHeaderBar {}
}

glib::wrapper! {
    pub struct LockedHeaderBar(ObjectSubclass<imp::LockedHeaderBar>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl LockedHeaderBar {
    fn set_menu(&self) {
        let imp = self.imp();
        let menu = imp.recents.get().and_then(recent_files_menu);
        imp.split_button.set_menu_model(menu.as_ref());
    }
}
