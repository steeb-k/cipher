// SPDX-License-Identifier: GPL-3.0-only
//! Skeleton of `gsecrets/unlocked_database.py`: template bindings only, no behavior.
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/org/gnome/World/Secrets/gtk/unlocked_database.ui")]
    pub struct UnlockedDatabase {
        #[template_child]
        pub _problem_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub headerbar_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _split_view: TemplateChild<adw::NavigationSplitView>,
        #[template_child]
        pub toolbar_view: TemplateChild<adw::ToolbarView>,
        #[template_child]
        pub _select_entry_status_page: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub _empty_page: TemplateChild<adw::NavigationPage>,
        #[template_child]
        pub _search_bar: TemplateChild<gtk::SearchBar>,
        #[template_child]
        pub _search_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub _selection_mode_headerbar: TemplateChild<adw::HeaderBar>,
        #[template_child]
        pub _selection_mode_action_bar: TemplateChild<gtk::ActionBar>,
        #[template_child]
        pub _delete_selection_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _cut_selection_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _paste_selection_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub _selection_mode_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub _cut_paste_button_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub _clear_selection_button: TemplateChild<gtk::Button>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for UnlockedDatabase {
        const NAME: &'static str = "UnlockedDatabase";
        type Type = super::UnlockedDatabase;
        type ParentType = adw::BreakpointBin;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.bind_template_callbacks();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    // The handlers receive the template instance as the last argument.
    #[gtk::template_callbacks]
    impl UnlockedDatabase {
        #[template_callback]
        fn _on_selection_go_back_button_clicked(
            _emitter: &gtk::Button,
            page: &super::UnlockedDatabase,
        ) {
            crate::handler_called(page, "_on_selection_go_back_button_clicked");
        }

        #[template_callback]
        fn _on_selection_cancel_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::handler_called(page, "_on_selection_cancel_clicked");
        }

        #[template_callback]
        fn _on_problem_banner_button_clicked(
            _emitter: &adw::Banner,
            page: &super::UnlockedDatabase,
        ) {
            crate::handler_called(page, "_on_problem_banner_button_clicked");
        }

        #[template_callback]
        fn _on_clear_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::handler_called(page, "_on_clear_selection_clicked");
        }

        #[template_callback]
        fn _on_delete_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::handler_called(page, "_on_delete_selection_clicked");
        }

        #[template_callback]
        fn _on_cut_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::handler_called(page, "_on_cut_selection_clicked");
        }

        #[template_callback]
        fn _on_paste_selection_clicked(_emitter: &gtk::Button, page: &super::UnlockedDatabase) {
            crate::handler_called(page, "_on_paste_selection_clicked");
        }
    }

    impl ObjectImpl for UnlockedDatabase {
        fn constructed(&self) {
            self.parent_constructed();
            // The Python class builds these two and puts them into the template.
            let headerbar: crate::unlocked_headerbar::UnlockedHeaderBar = glib::Object::new();
            self.headerbar_stack.add_child(&headerbar);
            self.headerbar_stack.set_visible_child(&headerbar);
            let panel: crate::widgets::browsing_panel::BrowsingPanel = glib::Object::new();
            self.toolbar_view.set_content(Some(&panel));
        }
    }
    impl WidgetImpl for UnlockedDatabase {}
    impl BreakpointBinImpl for UnlockedDatabase {}
}

glib::wrapper! {
    pub struct UnlockedDatabase(ObjectSubclass<imp::UnlockedDatabase>)
        @extends adw::BreakpointBin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}
