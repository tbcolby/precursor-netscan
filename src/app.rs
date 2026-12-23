//! Keys, worker control and drawing for Net Check. Rules, parsing and the connect logic
//! are in `netscan-core`; the worker thread is in `net.rs`.

use crate::net::{Check, EV_DONE, EV_PORT, EV_RESOLVED, EV_RESOLVE_FAILED};
use gam::menu::{PixelColor, Point};
use gam::GlyphStyle;
use netscan_core::app::{NetApp, HOME_ITEMS};
use netscan_core::check::{Event, PortResult, Status};
use netscan_core::{Action as CoreAction, Screen as View};
use precursor_appkit::screen::Screen;
use std::net::Ipv4Addr;

pub use precursor_appkit::keys::Key;

const MARGIN: isize = 8;

#[derive(PartialEq, Eq)]
pub enum Action {
    Stay,
    Leave,
}

pub struct App {
    screen: Screen,
    core: NetApp,
    check: Option<Check>,
    next_id: usize,
    self_cid: xous::CID,
    check_op: usize,
}

impl App {
    pub fn new(screen: Screen, self_cid: xous::CID, check_op: usize) -> Self {
        Self { screen, core: NetApp::new(), check: None, next_id: 1, self_cid, check_op }
    }

    pub fn screen(&self) -> &Screen { &self.screen }

    pub fn on_foreground(&mut self) {
        self.screen.refresh_size();
        self.draw();
    }

    /// Stop a running check when the app quits.
    pub fn leaving(&mut self) { self.cancel_check(); }

    fn cancel_check(&mut self) {
        if let Some(c) = self.check.take() {
            c.cancel();
        }
    }

    pub fn on_key(&mut self, key: Key) -> Action {
        match self.core.on_key(key) {
            CoreAction::Stay => Action::Stay,
            CoreAction::Leave => Action::Leave,
            CoreAction::CancelCheck => {
                self.cancel_check();
                Action::Stay
            }
            CoreAction::StartCheck(plan) => {
                // The user pressed Enter on the confirmation screen.
                self.cancel_check();
                let id = self.next_id;
                self.next_id += 1;
                self.check = Some(Check::start(id, plan, self.self_cid, self.check_op));
                Action::Stay
            }
        }
    }

    /// A worker message. Events from a cancelled or finished check (older id) are ignored.
    pub fn check_event(&mut self, id: usize, kind: usize, a: usize, b: usize) {
        if self.check.as_ref().map(|c| c.id) != Some(id) {
            return;
        }
        let ev = match kind {
            EV_RESOLVED => Event::Resolved(Ipv4Addr::from(a as u32)),
            EV_RESOLVE_FAILED => Event::ResolveFailed,
            EV_PORT => Event::Port(PortResult { port: a as u16, status: Status::from_code(b) }),
            EV_DONE => Event::Done { cancelled: a != 0 },
            _ => return,
        };
        let finished = matches!(ev, Event::Done { .. } | Event::ResolveFailed);
        self.core.on_event(ev);
        if finished {
            self.check = None;
        }
    }

    // ---------------------------------------------------------------- drawing

    fn text(&self, y: isize, style: GlyphStyle, text: &str) -> isize {
        let w = self.screen.size().x;
        y + self.screen.text_in(Point::new(MARGIN, y), Point::new(w - MARGIN, y + 300), style, text) + 2
    }

    pub fn draw(&mut self) {
        self.screen.clear();
        match self.core.screen {
            View::Home => self.draw_home(),
            View::HostInput => self.draw_input("Host", "IPv4 address or host name:", &self.core.host.display_with_cursor('|'), "⏎ next · F3 clear · Backspace back"),
            View::PortsInput => {
                let host = self.core.host.as_str().to_string();
                self.draw_input(
                    &format!("Ports on {host}"),
                    "Ports (like 22,80,8000-8003; up to 16):",
                    &self.core.ports.display_with_cursor('|'),
                    "⏎ review · F1 22,80,443 · F3 clear · Backspace back",
                );
            }
            View::Confirm => self.draw_confirm(),
            View::Running => self.draw_running(),
            View::Results => self.draw_results(),
            View::SubnetInput => self.draw_input(
                "Subnet calculator",
                "a.b.c.d/n, or press Enter for an example:",
                &self.core.subnet.display_with_cursor('|'),
                "⏎ calculate · F3 clear · Backspace back",
            ),
            View::SubnetResult => self.draw_subnet(),
            View::PortRef => self.draw_ports(),
        }
        self.screen.flush();
    }

    fn draw_home(&self) {
        let top = self.screen.header("Net Check");
        let bottom = self.screen.footer("↑↓ · ⏎ open · Backspace quit");
        let items: Vec<&str> = HOME_ITEMS.to_vec();
        self.screen.list(top, bottom - 70, &items, &self.core.home);
        self.screen.para(
            bottom - 66,
            bottom,
            GlyphStyle::Small,
            "Not a scanner: connects to one host you type, one port at a time, only after you confirm.",
        );
    }

    fn draw_input(&self, title: &str, prompt: &str, field: &str, hint: &str) {
        let top = self.screen.header(title);
        self.screen.footer(hint);
        let mut y = self.text(top + 4, GlyphStyle::Regular, prompt);
        y = self.text(y + 8, GlyphStyle::Monospace, field);
        if let Some(err) = &self.core.error {
            self.text(y + 8, GlyphStyle::Bold, err);
        }
    }

    fn draw_confirm(&self) {
        let top = self.screen.header("Confirm check");
        let bottom = self.screen.footer("⏎ START · Backspace cancel");
        let mut y = top;
        for (i, line) in self.core.confirm_lines().iter().enumerate() {
            let style = if i == 0 { GlyphStyle::Bold } else { GlyphStyle::Regular };
            y = self.screen.para(y, bottom, style, line);
        }
    }

    fn draw_running(&self) {
        let top = self.screen.header("Checking…");
        let bottom = self.screen.footer("Backspace cancel");
        let Some(plan) = &self.core.plan else { return };
        let mut y = self.screen.para(top, bottom, GlyphStyle::Bold, &plan.target.to_string());
        if let Some(ip) = self.core.resolved {
            y = self.screen.para(y, bottom, GlyphStyle::Small, &format!("resolved to {ip}"));
        }
        y = self.screen.para(y, bottom, GlyphStyle::Small, &format!("{} of {} ports tried", self.core.results.len(), plan.ports.len()));
        for line in self.core.result_labels() {
            if y + 20 > bottom {
                break;
            }
            y = self.screen.para(y, bottom, GlyphStyle::Regular, &line);
        }
    }

    fn draw_results(&mut self) {
        let top = self.screen.header(if self.core.cancelled { "Cancelled" } else { "Results" });
        let mut bottom = self.screen.footer("↑↓ · F1 check again · Backspace done");
        let h = self.screen.line_height(GlyphStyle::Small);
        let mut note = self.core.summary();
        if self.core.cancelled {
            note += &format!(" ({} not tried)", self.core.not_tried());
        }
        let legend = self.core.legend();
        if !legend.is_empty() {
            let legend_h = legend.lines().count() as isize * h;
            self.screen.para(bottom - legend_h, bottom, GlyphStyle::Small, &legend);
            bottom -= legend_h + 4;
        }
        bottom -= 2 * h + 4;
        self.screen.text_in(Point::new(MARGIN, bottom + 2), Point::new(self.screen.size().x - MARGIN, bottom + 2 + h), GlyphStyle::Small, &note);
        if let Some(ip) = self.core.resolved {
            let t = self.core.plan.as_ref().map(|p| p.target.to_string()).unwrap_or_default();
            self.screen.text_in(
                Point::new(MARGIN, bottom + 2 + h),
                Point::new(self.screen.size().x - MARGIN, bottom + 2 + 2 * h),
                GlyphStyle::Small,
                &format!("{t} = {ip}"),
            );
        }
        let labels = self.core.result_labels();
        self.core.rows = self.screen.list(top, bottom, &labels, &self.core.results_list);
    }

    /// The address as 32 bits, network in black and host in white, and what follows
    /// from it.
    fn draw_subnet(&self) {
        let s = &self.screen;
        let top = s.header("Subnet");
        s.footer("←→ move the line · Backspace back");
        let Some((info, _)) = &self.core.subnet_info else { return };
        let addr = u32::from(info.address);
        let (w, h) = (17, 19);
        for byte in 0..4 {
            let y = top + 6 + byte * (h + 5);
            let octet = info.address.octets()[byte as usize];
            s.text_in(Point::new(MARGIN, y + 1), Point::new(MARGIN + 36, y + h), GlyphStyle::Bold, &octet.to_string());
            for bit in 0..8 {
                let n = byte * 8 + bit;
                let x = MARGIN + 44 + bit * w + if bit > 3 { 4 } else { 0 };
                let one = addr >> (31 - n) & 1 == 1;
                let (a, b) = (Point::new(x, y), Point::new(x + w - 3, y + h - 2));
                let network = n < info.prefix as isize;
                if network { s.fill(a, b, PixelColor::Dark) } else { s.frame(a, b, 1) }
                // A one is a bar, a nought a ring, in the other colour.
                let ink = if network { PixelColor::Light } else { PixelColor::Dark };
                if one {
                    s.fill(Point::new(x + 6, y + 4), Point::new(x + 8, y + h - 6), ink);
                } else {
                    s.fill(Point::new(x + 4, y + 5), Point::new(x + 10, y + h - 7), ink);
                    s.fill(Point::new(x + 6, y + 7), Point::new(x + 8, y + h - 9), if network { PixelColor::Dark } else { PixelColor::Light });
                }
            }
            let mask = info.mask.octets()[byte as usize];
            s.text_in(Point::new(MARGIN + 196, y + 1), Point::new(MARGIN + 240, y + h), GlyphStyle::Small, &mask.to_string());
        }
        let y = top + 6 + 4 * (h + 5);
        let key = Point::new(MARGIN + 240, top + 7);
        s.text_in(key, Point::new(s.size().x - 4, key.y + 80), GlyphStyle::Small, &format!("{} bits of\nnetwork,\n{} of host", info.prefix, 32 - info.prefix));
        let mut y = y + 6;
        for line in self.core.subnet_lines() {
            // Name and value each in their column: spaces are narrower than letters.
            let (name, value) = line.split_at(line.len().min(10));
            let (name, value) = if name.starts_with('/') { (line.as_str(), "") } else { (name.trim_end(), value) };
            let h = s.line_height(GlyphStyle::Monospace);
            let x = MARGIN + 84;
            s.text_in(Point::new(MARGIN, y), Point::new(if value.is_empty() { s.size().x - 4 } else { x - 2 }, y + h), GlyphStyle::Monospace, name);
            if !value.is_empty() {
                s.text_in(Point::new(x, y), Point::new(s.size().x - 4, y + h), GlyphStyle::Monospace, value);
            }
            y += h + 2;
        }
    }

    fn draw_ports(&mut self) {
        let found = self.core.ports_found();
        let s = &self.screen;
        let top = s.header(&if self.core.port_find.is_empty() { "Ports".to_string() } else { format!("Ports: {}", self.core.port_find.as_str()) });
        let bottom = s.footer("Type to find · ↑↓ scroll · Backspace back");
        let h = s.line_height(GlyphStyle::Regular) + 5;
        let rows = (((bottom - top) / h).max(1)) as usize;
        let right = s.size().x - MARGIN;
        if found.is_empty() {
            s.para(top + 10, bottom, GlyphStyle::Regular, "Not in this list. Any program may use any port; these are the usual ones.");
        }
        for (row, i) in self.core.port_list.visible_range(found.len(), rows).enumerate() {
            let (p, y) = (found[i], top + row as isize * h);
            let number = p.port.to_string();
            // Numbers set to the right, so the digits line up.
            let x = MARGIN + 8 + (5 - number.len() as isize) * 8;
            s.text_in(Point::new(x, y + 2), Point::new(MARGIN + 60, y + h - 2), GlyphStyle::Monospace, &number);
            s.text_in(Point::new(MARGIN + 68, y + 2), Point::new(right - 64, y + h - 2), GlyphStyle::Regular, p.service);
            s.text_in(Point::new(right - 60, y + 3), Point::new(right - 4, y + h - 2), GlyphStyle::Small, p.protocol);
            if i == self.core.port_list.selected {
                s.frame(Point::new(MARGIN - 4, y), Point::new(right + 3, y + h - 1), 1);
            }
        }
        self.core.rows = rows;
    }
}
