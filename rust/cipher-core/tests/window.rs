mod session_support;
mod support;
use cipher_core::*;
use session_support::*;
use std::sync::{atomic::*, Arc};
use std::time::*;
use support::*;
#[test]
fn window() {
    let secs = std::env::var("SECS")
        .map(|s| s.parse().unwrap())
        .unwrap_or(30u64);
    let handles: Vec<_> = (0..8u64)
        .map(|lane| {
            std::thread::spawn(move || {
                let dir = Directory::new("window");
                let path = dir.path("safe.kdbx");
                create(&path, &["a"]);
                let (path, host) = match std::env::var("WIN") {
                    Ok(l) => {
                        let v: Vec<String> = l.split(',').map(Into::into).collect();
                        let w = v[lane as usize].clone();
                        let (x, y) = w.split_once(':').unwrap();
                        create(y.as_ref(), &["a"]);
                        (std::path::PathBuf::from(x), std::path::PathBuf::from(y))
                    }
                    _ => (path.clone(), path),
                };
                let stop = Arc::new(AtomicBool::new(false));
                let (p, st) = (host.clone(), stop.clone());
                // a sync client: puts whole files in place, and forgets them
                let b = std::thread::spawn(move || {
                    let mut n = 0u64;
                    let mut r = lane * 77 + 1;
                    while !st.load(Ordering::SeqCst) {
                        r ^= r << 13;
                        r ^= r >> 7;
                        r ^= r << 17;
                        std::thread::sleep(Duration::from_micros(10000 + r % 60000));
                        let mut safe = on_disk(&p);
                        let root = root(&safe);
                        safe.add_entry(root, &format!("b{n}"), "u", "p").unwrap();
                        n += 1;
                        let bytes = safe.serialize(KdfSeed::Keep).unwrap();
                        let t = p.with_extension("dl");
                        std::fs::write(&t, bytes).unwrap();
                        std::fs::rename(&t, &p).unwrap();
                    }
                    n
                });
                let (mut s, _) = Session::open(
                    FileStorage::with_copies_in(&path, dir.path("copies")),
                    credentials(),
                )
                .unwrap();
                let end = Instant::now() + Duration::from_secs(secs);
                let mut saves = 0;
                let mut k = 0;
                while Instant::now() < end {
                    k += 1;
                    s.edit(|x| {
                        x.set_database_name(&format!("n{k}"));
                    });
                    if s.save().status == Status::Written {
                        saves += 1;
                    }
                }
                stop.store(true, Ordering::SeqCst);
                let n = b.join().unwrap();
                for _ in 0..5 {
                    s.refresh();
                    s.save();
                }
                s.lock();
                let (mut s, _) = Session::open(
                    FileStorage::with_copies_in(&path, dir.path("copies")),
                    credentials(),
                )
                .unwrap();
                s.save();
                let have: std::collections::BTreeSet<String> =
                    titles(&on_disk(&host)).into_iter().collect();
                let lost = (0..n).filter(|i| !have.contains(&format!("b{i}"))).count();
                (saves, n, lost)
            })
        })
        .collect();
    let (mut a, mut b, mut c) = (0, 0, 0);
    for h in handles {
        let (x, y, z) = h.join().unwrap();
        a += x;
        b += y;
        c += z;
    }
    println!("WINDOW saves {a} foreign writes {b} lost {c}");
}
