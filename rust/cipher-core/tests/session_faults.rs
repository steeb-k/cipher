// SPDX-License-Identifier: GPL-3.0-only
//! Random runs of the model in `session_model`, which the fuzz target `session`
//! explores further. `CIPHER_SESSION_RUNS` sets how many, `CIPHER_SESSION_RUN`
//! picks one, and `CIPHER_SESSION_TRACE` shows its steps.

mod session_model;

#[test]
fn nothing_said_to_be_safe_is_lost_whatever_fails() {
    let runs: u64 = std::env::var("CIPHER_SESSION_RUNS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1500);
    let one = std::env::var("CIPHER_SESSION_RUN").ok();
    let one = one.and_then(|n| n.parse().ok());
    for run in one.map_or(0..runs, |one| one..one + 1) {
        let mut state = run.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let input: Vec<u8> = (0..120)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        if let Err(panic) = std::panic::catch_unwind(|| session_model::run(&input)) {
            eprintln!("run {run}: {input:?}");
            std::panic::resume_unwind(panic);
        }
    }
}
