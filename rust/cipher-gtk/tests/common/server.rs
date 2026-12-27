// SPDX-License-Identifier: GPL-3.0-only
//! A web server of the test's own, on 127.0.0.1.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gtk::prelude::*;
use gtk::{gdk, glib};

/// What the server does with a path.
pub enum Reply {
    Body(u16, Vec<u8>),
    Redirect(String),
    /// Closes without a word.
    Drop,
    /// Says nothing for this long.
    Stall(Duration),
    /// These bytes and nothing else.
    Raw(Vec<u8>),
    /// These bytes, and then the last ones again and again, with a pause
    /// between, until the client has had enough.
    Endless(Vec<u8>, Vec<u8>, Duration),
}

type Handler = Box<dyn Fn(&str) -> Reply + Send>;

pub struct Server {
    pub port: u16,
    /// The head of every request.
    requests: Arc<Mutex<Vec<String>>>,
    handler: Arc<Mutex<Handler>>,
}

impl Server {
    pub fn start(handler: impl Fn(&str) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = listener.local_addr().unwrap().port();
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let handler: Arc<Mutex<Handler>> = Arc::new(Mutex::new(Box::new(handler)));
        let (seen, serve) = (requests.clone(), handler.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (seen, serve) = (seen.clone(), serve.clone());
                std::thread::spawn(move || answer(stream, &seen, &serve));
            }
        });
        Self {
            port,
            requests,
            handler,
        }
    }

    pub fn set(&self, handler: impl Fn(&str) -> Reply + Send + 'static) {
        *self.handler.lock().unwrap() = Box::new(handler);
        self.requests.lock().unwrap().clear();
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    pub fn paths(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter_map(|head| head.split(' ').nth(1).map(str::to_owned))
            .collect()
    }
}

fn answer(mut stream: TcpStream, seen: &Mutex<Vec<String>>, serve: &Mutex<Handler>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        head.push_str(&line);
    }
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    seen.lock().unwrap().push(head);
    let reply = (serve.lock().unwrap())(&path);
    let (status, location, body) = match reply {
        Reply::Body(status, body) => (status, None, body),
        Reply::Redirect(to) => (302, Some(to), Vec::new()),
        Reply::Drop => return,
        Reply::Stall(time) => {
            std::thread::sleep(time);
            return;
        }
        Reply::Raw(bytes) => {
            let _ = stream.write_all(&bytes);
            return;
        }
        Reply::Endless(first, more, pause) => {
            let mut sent = stream.write_all(&first);
            while sent.is_ok() {
                std::thread::sleep(pause);
                sent = stream.write_all(&more);
            }
            return;
        }
    };
    let location = location.map_or(String::new(), |to| format!("Location: {to}\r\n"));
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\n{location}Set-Cookie: tracked=1\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(&body);
}

pub fn png() -> Vec<u8> {
    let pixels = glib::Bytes::from_owned(vec![200u8; 16 * 16 * 4]);
    gdk::MemoryTexture::new(16, 16, gdk::MemoryFormat::R8g8b8a8, &pixels, 16 * 4)
        .save_to_png_bytes()
        .to_vec()
}

/// A page that names its icon.
pub fn site(path: &str) -> Reply {
    match path {
        "/" => Reply::Body(
            200,
            b"<html><head><link rel=\"icon\" href=\"/moved\"></head></html>".to_vec(),
        ),
        "/moved" => Reply::Redirect("icon.png".into()),
        "/icon.png" => Reply::Body(200, png()),
        _ => Reply::Body(404, Vec::new()),
    }
}
