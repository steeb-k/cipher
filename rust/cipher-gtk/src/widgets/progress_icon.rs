// SPDX-License-Identifier: GPL-3.0-only
//! `gsecrets/widgets/progress_icon.py`: a pie chart paintable for the OTP
//! countdown. Not a widget.

use std::f64::consts::PI;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{gdk, glib, graphene};

mod imp {
    use std::cell::Cell;

    use super::*;

    #[derive(Default, glib::Properties)]
    #[properties(wrapper_type = super::ProgressIcon)]
    pub struct ProgressIcon {
        #[property(get, set = Self::set_progress, explicit_notify, minimum = 0.0, maximum = 1.0)]
        progress: Cell<f64>,
    }

    impl ProgressIcon {
        fn set_progress(&self, progress: f64) {
            let progress = progress.clamp(0.0, 1.0);
            if self.progress.replace(progress) != progress {
                self.obj().invalidate_contents();
                self.obj().notify_progress();
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ProgressIcon {
        const NAME: &'static str = "ProgressIcon";
        type Type = super::ProgressIcon;
        type Interfaces = (gdk::Paintable, gtk::SymbolicPaintable);
    }

    #[glib::derived_properties]
    impl ObjectImpl for ProgressIcon {}

    impl PaintableImpl for ProgressIcon {
        // GTK calls this where it does not use the symbolic variant.
        fn snapshot(&self, snapshot: &gdk::Snapshot, width: f64, height: f64) {
            let gray = gdk::RGBA::new(0.5, 0.5, 0.5, 1.0);
            self.snapshot_symbolic(snapshot, width, height, &[gray]);
        }
    }

    impl SymbolicPaintableImpl for ProgressIcon {
        fn snapshot_symbolic(
            &self,
            snapshot: &gdk::Snapshot,
            width: f64,
            height: f64,
            colors: &[gdk::RGBA],
        ) {
            let Some(snapshot) = snapshot.downcast_ref::<gtk::Snapshot>() else {
                return;
            };
            let Some(color) = colors.first() else {
                return;
            };
            let bounds = graphene::Rect::new(0.0, 0.0, width as f32, height as f32);
            let cr = snapshot.append_cairo(&bounds);
            let set_color = |alpha: f64| {
                cr.set_source_rgba(
                    color.red().into(),
                    color.green().into(),
                    color.blue().into(),
                    alpha,
                )
            };
            let (x, y, radius) = (width / 2.0, height / 2.0, width / 2.0);

            set_color(0.15);
            cr.arc(x, y, radius, 0.0, 2.0 * PI);
            // Drawing errors leave nothing to do but to skip the frame.
            let _ = cr.fill();

            let progress = self.progress.get();
            if progress > 0.0 {
                set_color(1.0);
                cr.arc(x, y, radius, -0.5 * PI, 2.0 * progress * PI - 0.5 * PI);
                if progress != 1.0 {
                    cr.line_to(x, y);
                    cr.line_to(x, 0.0);
                }
                let _ = cr.fill();
            }
        }
    }
}

glib::wrapper! {
    pub struct ProgressIcon(ObjectSubclass<imp::ProgressIcon>)
        @implements gdk::Paintable, gtk::SymbolicPaintable;
}
