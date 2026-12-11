//! What our threads were doing while a frame of the title's ran long.
//!
//! The stall watcher (`crate::stall`) speaks when no frame has begun for
//! `LARP_STALL_S` seconds. A frame of 100 or 500 ms never gets there, and
//! the log's other lines count over many frames: a long frame is seen (the
//! longest time between presents) and not explained. One session's log had
//! 13 gaps of over 100 ms between the title's presents, and 7 of them
//! (110-190 ms) had no cause in any line.
//!
//! If asked (`LARP_LURCH_MS=<ms>`, 40 to 5000; off when unset), a thread of
//! ours ([`start`]) looks every 10 ms at how long the title's frame has been
//! open (`crate::frame::current`). Once it has been open for that many
//! milliseconds the thread notes, at that moment: what the submitting thread
//! is doing
//! (`crate::host::submitting_now`), the submissions started and not
//! finished, and every wait a thread of ours has noted (`crate::stall`'s
//! slots: a fence, the line of flights, a pipeline, the guards' and the
//! journal's locks). When the frame ends, one line says:
//!
//! - its length beside the usual one (the frames not noted, smoothed);
//! - the processors the process used while it ran beside the usual figure:
//!   near it, the frame was long with work; far under it, threads stood;
//! - the threads that ran most in it, with their time ([`Threads`]): one
//!   busy for the whole frame is a single thread's work, none busy means
//!   all of them stood, and the driver's and the title's own threads show
//!   here though they note nothing with us;
//! - the note made when the frame was `LARP_LURCH_MS` old.
//!
//! At most one line a second and 2,000 a run. Nothing changes for the
//! title: the thread reads counters, the threads' times (`GetThreadTimes`;
//! no thread is suspended) and, when a frame is long, the slots of
//! `crate::stall`. The threads' times move in steps of the system's tick
//! (15.6 ms as a rule), so they read well only for frames of 100 ms or more.
//!
//! Off unless asked: what the watching costs a frame has not been measured
//! on its own.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{FILETIME, HANDLE};

/// How often the watching thread looks at the frame count.
const LOOK: Duration = Duration::from_millis(10);
/// The lines said in one run at most, and the least time between two: a
/// load's run of long frames must not fill the log.
const MOST: u32 = 2000;
const APART: Duration = Duration::from_secs(1);
/// How old the list of the process's threads may get ([`Threads::list`]).
const RELIST: Duration = Duration::from_secs(5);
/// The threads whose times are read, at most.
const THREADS: usize = 1024;
/// The threads named in a line, at most.
const NAMED: usize = 6;

/// `LARP_LURCH_MS`'s value: the age in milliseconds at which a frame is
/// noted, or 0 for no watcher: when unset, `0` or not a whole number. Any
/// other number is held to 40..=5000 (the thread looks every 10 ms, and the
/// threads' times say nothing about a frame of a tick or two). Trimmed like
/// the other env numbers: `set LARP_LURCH_MS=90 && ...` in cmd keeps the
/// space, and a padded number must still be read.
fn parse(value: Option<&str>) -> u64 {
    match value.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(0) | None => 0,
        Some(ms) => ms.clamp(40, 5000),
    }
}

/// A `FILETIME` as its count of 100 ns.
fn ticks(t: &FILETIME) -> u64 {
    u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)
}

/// The process's time on processors so far (user and kernel), in
/// milliseconds; 0 when the system gives none.
fn process_cpu_ms() -> u64 {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut made, mut ended, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: a plain query of this process with four places to write.
    if unsafe { GetProcessTimes(GetCurrentProcess(), &mut made, &mut ended, &mut kernel, &mut user) } == 0 {
        return 0;
    }
    (ticks(&kernel) + ticks(&user)) / 10_000
}

/// Of the threads' times over one frame (microseconds, thread id), those
/// that ran for 1 ms or more: how many they are, their time in all, and the
/// [`NAMED`] that ran most, longest first (of two that ran as long, the
/// higher id first, so that the order is the same every time).
fn busiest(mut ran: Vec<(u64, u32)>) -> (usize, u64, Vec<(u64, u32)>) {
    ran.retain(|&(us, _)| us >= 1000);
    ran.sort_unstable_by(|a, b| b.cmp(a));
    let count = ran.len();
    let all: u64 = ran.iter().map(|r| r.0).sum();
    ran.truncate(NAMED);
    (count, all, ran)
}

/// The process's threads, each with its time on processors when the frame
/// now open began. Their ids come from a ToolHelp snapshot, taken anew
/// every 5 s, and their times from `GetThreadTimes`: reads only.
struct Threads {
    /// By thread id: a handle that may read the thread's times, and its
    /// time on processors (microseconds) when the frame began.
    known: HashMap<u32, (HANDLE, u64)>,
    /// When the threads were last listed.
    listed: Option<Instant>,
}

impl Threads {
    fn new() -> Self {
        Self { known: HashMap::new(), listed: None }
    }

    /// A thread's time on processors so far (user and kernel), in
    /// microseconds; `None` when the system gives none.
    fn micros(handle: HANDLE) -> Option<u64> {
        use windows_sys::Win32::System::Threading::GetThreadTimes;
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut made, mut ended, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: a handle this struct opened and holds, and four places to
        // write.
        if unsafe { GetThreadTimes(handle, &mut made, &mut ended, &mut kernel, &mut user) } == 0 {
            return None;
        }
        Some((ticks(&kernel) + ticks(&user)) / 10)
    }

    /// Lists the process's threads anew. Every handle is let go and each
    /// thread opened again, rather than kept by its id: the system gives an
    /// ended thread's id to a new one, and a kept handle would go on reading
    /// the thread that ended.
    fn list(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
        };
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcessId, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
        };
        self.listed = Some(Instant::now());
        // SAFETY: a snapshot read entry by entry and closed; the handles let
        // go are those this struct opened, each closed once; each thread of
        // this process is opened with the right to read its times only.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return;
            }
            for (_, (handle, _)) in self.known.drain() {
                CloseHandle(handle);
            }
            let process = GetCurrentProcessId();
            let mut entry: THREADENTRY32 = std::mem::zeroed();
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            let mut more = Thread32First(snapshot, &mut entry) != 0;
            while more {
                let id = entry.th32ThreadID;
                if entry.th32OwnerProcessID == process
                    && !self.known.contains_key(&id)
                    && self.known.len() < THREADS
                {
                    let handle = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, id);
                    if !handle.is_null() {
                        self.known.insert(id, (handle, Self::micros(handle).unwrap_or(0)));
                    }
                }
                more = Thread32Next(snapshot, &mut entry) != 0;
            }
            CloseHandle(snapshot);
        }
    }

    /// A frame begins: every thread's time is taken (the threads listed
    /// first, when the list is 5 s old).
    fn mark(&mut self) {
        if self.listed.is_none_or(|t| t.elapsed() >= RELIST) {
            self.list();
        }
        for (handle, began) in self.known.values_mut() {
            if let Some(now) = Self::micros(*handle) {
                *began = now;
            }
        }
    }

    /// The threads that ran since the frame began, in words ([`busiest`],
    /// each with its id and the name it was given).
    fn ran(&self) -> String {
        let ran: Vec<(u64, u32)> = self
            .known
            .iter()
            .filter_map(|(&id, &(handle, began))| Some((Self::micros(handle)?.saturating_sub(began), id)))
            .collect();
        let (count, all, most) = busiest(ran);
        let named: Vec<String> = most
            .iter()
            .map(|&(us, id)| format!("{id} \"{}\" {:.0} ms", crate::stall::name_of(id), us as f64 / 1000.0))
            .collect();
        format!(
            "{count} threads ran 1 ms or more, {:.0} ms in all; the busiest: {}",
            all as f64 / 1000.0,
            if named.is_empty() { "none".to_owned() } else { named.join(", ") }
        )
    }
}

/// What the layer's threads are doing at this moment, in words: the
/// submitting thread, the submissions on the card, and the waits noted.
fn note() -> String {
    let (waits, _idle) = crate::stall::waits();
    format!(
        "{}, {} submissions started and not finished; {}",
        crate::host::submitting_now(),
        crate::host::open_submissions(),
        if waits.is_empty() {
            "no thread of ours had noted a wait".to_owned()
        } else {
            format!("waits noted: {}", waits.join("; "))
        }
    )
}

/// The watching thread: `after` is `LARP_LURCH_MS`, not 0.
fn watch(after: u64) -> ! {
    let mut frame = crate::frame::current();
    let mut began = Instant::now();
    let mut cpu_began = process_cpu_ms();
    let mut threads = Threads::new();
    threads.mark();
    // The note of the frame now open, with the frame's age when it was made.
    let mut noted: Option<(u64, String)> = None;
    // The frames not noted: their length and processors, smoothed.
    let (mut usual_ms, mut usual_cpus) = (0.0_f64, 0.0_f64);
    let mut last_said: Option<Instant> = None;
    let mut said = 0u32;
    loop {
        std::thread::sleep(LOOK);
        crate::stall::coarse_tick();
        let now = crate::frame::current();
        if now != frame {
            let ms = began.elapsed().as_secs_f64() * 1000.0;
            let cpu = process_cpu_ms();
            let cpus = cpu.saturating_sub(cpu_began) as f64 / ms.max(1.0);
            match noted.take() {
                Some((at, note)) => {
                    if said < MOST && last_said.is_none_or(|t| t.elapsed() >= APART) {
                        said += 1;
                        last_said = Some(Instant::now());
                        tracing::info!(
                            "long frame (LARP_LURCH_MS={after}): {ms:.0} ms, usual {usual_ms:.0}; the process \
                             on {cpus:.1} processors while it ran, usual {usual_cpus:.1}; {}; {} frames began \
                             at its end; when it was {at} ms old: {note}",
                            threads.ran(),
                            now.wrapping_sub(frame)
                        );
                    }
                }
                None if usual_ms == 0.0 => (usual_ms, usual_cpus) = (ms, cpus),
                None => {
                    usual_ms = usual_ms * 0.95 + ms * 0.05;
                    usual_cpus = usual_cpus * 0.95 + cpus * 0.05;
                }
            }
            (frame, began, cpu_began) = (now, Instant::now(), cpu);
            threads.mark();
            continue;
        }
        if noted.is_none() {
            let age = began.elapsed().as_millis() as u64;
            if age >= after {
                noted = Some((age, note()));
            }
        }
    }
}

/// Starts the thread that watches for long frames, once, if `LARP_LURCH_MS`
/// asks for it. Called as each frame begins, beside `crate::stall::start`:
/// after the first call it is one look at a `Once`.
pub(crate) fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let after = parse(std::env::var("LARP_LURCH_MS").ok().as_deref());
        if after == 0 {
            return;
        }
        match std::thread::Builder::new().name("larp-lurch".into()).spawn(move || watch(after)) {
            Ok(_) => tracing::info!(
                "long frames: a frame of the title's open for {after} ms or more gets a line that says what \
                 the threads were doing (LARP_LURCH_MS)"
            ),
            Err(e) => tracing::warn!(error = %e, "LARP_LURCH_MS: no thread to watch for long frames"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{busiest, parse};

    #[test]
    fn parse_is_off_unless_a_number_is_given_and_bounds_it() {
        assert_eq!(parse(None), 0); // off unless asked
        assert_eq!(parse(Some("0")), 0);
        assert_eq!(parse(Some("0 ")), 0);
        assert_eq!(parse(Some("90")), 90);
        assert_eq!(parse(Some(" 120 ")), 120); // cmd keeps the space before `&&`
        assert_eq!(parse(Some("5")), 40);
        assert_eq!(parse(Some("60000")), 5000);
        assert_eq!(parse(Some("soon")), 0);
        assert_eq!(parse(Some("-1")), 0);
    }

    /// The line names the threads that ran most and counts the rest: a
    /// thread under 1 ms is left out of all three figures, and the time in
    /// all is that of every thread that ran, named or not.
    #[test]
    fn busiest_names_the_six_that_ran_most_and_counts_all_that_ran() {
        // (microseconds, thread id): two under 1 ms, eight at or over it.
        let ran = vec![
            (999, 1),
            (40_000, 2),
            (1_000, 3),
            (90_000, 4),
            (0, 5),
            (5_000, 6),
            (70_000, 7),
            (2_000, 8),
            (60_000, 9),
            (3_000, 10),
        ];
        let (count, all, most) = busiest(ran);
        assert_eq!(count, 8);
        assert_eq!(all, 271_000);
        let expected: Vec<(u64, u32)> =
            vec![(90_000, 4), (70_000, 7), (60_000, 9), (40_000, 2), (5_000, 6), (3_000, 10)];
        assert_eq!(most, expected);
    }

    #[test]
    fn busiest_of_threads_that_stood_is_none() {
        let (count, all, most) = busiest(vec![(0, 1), (400, 2)]);
        assert_eq!((count, all, most.len()), (0, 0, 0));
        // As long as each other: the same order every time.
        let tied: Vec<(u64, u32)> = vec![(2_000, 9), (2_000, 7)];
        assert_eq!(busiest(vec![(2_000, 7), (2_000, 9)]).2, tied);
    }
}
