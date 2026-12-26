// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/osd_progress_bar.py`: a pulsing progress bar overlaid on
//! whatever is assigned to `content`.

use std::marker::PhantomData;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::glib;

mod imp {
    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::OsdProgressBar)]
    pub struct OsdProgressBar {
        #[property(name = "content", get = Self::content, set = Self::set_content, nullable)]
        content: PhantomData<Option<gtk::Widget>>,
        pub progress: gtk::ProgressBar,
        pub overlay: gtk::Overlay,
        pub animation: std::cell::OnceCell<adw::TimedAnimation>,
    }

    impl OsdProgressBar {
        fn content(&self) -> Option<gtk::Widget> {
            self.overlay.child()
        }

        fn set_content(&self, content: Option<&gtk::Widget>) {
            self.overlay.set_child(content);
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for OsdProgressBar {
        const NAME: &'static str = "OsdProgressBar";
        type Type = super::OsdProgressBar;
        type ParentType = adw::Bin;
    }

    #[glib::derived_properties]
    impl ObjectImpl for OsdProgressBar {
        fn constructed(&self) {
            self.parent_constructed();
            let obj = self.obj();

            self.progress.set_visible(false);
            self.progress.set_halign(gtk::Align::Fill);
            self.progress.set_valign(gtk::Align::Start);
            self.progress.set_pulse_step(0.01);
            self.progress.add_css_class("osd");
            self.overlay.add_overlay(&self.progress);
            obj.set_child(Some(&self.overlay));

            // An endless animation that is only used as a frame clock.
            let progress = self.progress.downgrade();
            let target = adw::CallbackAnimationTarget::new(move |_| {
                if let Some(progress) = progress.upgrade() {
                    progress.pulse();
                }
            });
            let animation =
                adw::TimedAnimation::new(&*obj, 0.0, 0.0, adw::ffi::ADW_DURATION_INFINITE, target);
            self.animation
                .set(animation)
                .expect("constructed runs only once");
        }
    }
    impl WidgetImpl for OsdProgressBar {}
    impl BinImpl for OsdProgressBar {}
}

glib::wrapper! {
    pub struct OsdProgressBar(ObjectSubclass<imp::OsdProgressBar>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl OsdProgressBar {
    pub fn start_pulse(&self) {
        let imp = self.imp();
        imp.progress.set_visible(true);
        if let Some(animation) = imp.animation.get() {
            animation.play();
        }
    }

    pub fn end_pulse(&self) {
        let imp = self.imp();
        imp.progress.set_visible(false);
        if let Some(animation) = imp.animation.get() {
            animation.pause();
            animation.reset();
        }
    }
}
