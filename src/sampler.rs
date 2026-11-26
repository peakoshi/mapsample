//! The sampler thread, its stop handle and the dump requests it serves.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::profile::check_plain_name;
use crate::{Config, Error, Profile, Ring};

/// How long [`Sampler::dump_recent`] waits for the sampler thread to write a dump.
pub const DUMP_WAIT: Duration = Duration::from_secs(10);
/// The longest dump name accepted, in bytes.
pub const MAX_DUMP_NAME: usize = 128;

/// One sampler per process: the samplers would pause each other, and the placement slot
/// table is process-wide.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Holds [`ACTIVE`] until dropped (by the worker, when it exits).
#[derive(Debug)]
struct ActiveClaim;

impl ActiveClaim {
    fn claim() -> Result<Self, Error> {
        ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| Error::AlreadyRunning)
    }
}

impl Drop for ActiveClaim {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

/// A dump the sampler thread is asked to write.
#[derive(Debug)]
pub(crate) struct DumpRequest {
    dir: PathBuf,
    name: String,
    seconds: f64,
    /// Where a blocking caller waits for the result; none for fire-and-forget requests.
    reply: Option<SyncSender<Result<Vec<PathBuf>, Error>>>,
}

#[derive(Debug, Default)]
struct Queue {
    open: bool,
    asked: usize,
    requests: Vec<DumpRequest>,
}

/// State shared by the sampler thread, the [`Sampler`] and its [`DumpHandle`]s.
#[derive(Debug)]
pub(crate) struct Shared {
    stop: AtomicBool,
    /// Set when `queue` holds requests, so the sampler thread checks without locking.
    pending: AtomicBool,
    queue: Mutex<Queue>,
    max_dumps: usize,
}

impl Shared {
    fn new(max_dumps: usize) -> Self {
        Self {
            stop: AtomicBool::new(false),
            pending: AtomicBool::new(false),
            queue: Mutex::new(Queue {
                open: true,
                ..Queue::default()
            }),
            max_dumps,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Queue> {
        // A panic while holding the lock leaves the queue consistent (plain pushes and takes).
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
    pub(crate) fn stopping(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// The stop flag, for waits that check it.
    #[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
    pub(crate) fn stop_flag(&self) -> &AtomicBool {
        &self.stop
    }

    fn request(
        &self,
        dir: &Path,
        name: &str,
        seconds: f64,
        reply: Option<SyncSender<Result<Vec<PathBuf>, Error>>>,
    ) -> Result<(), Error> {
        validate_dump(name, seconds)?;
        let mut queue = self.lock();
        if !queue.open || self.stopping() {
            return Err(Error::NotRunning);
        }
        if queue.asked >= self.max_dumps {
            return Err(Error::DumpLimit {
                max: self.max_dumps,
            });
        }
        queue.asked += 1;
        queue.requests.push(DumpRequest {
            dir: dir.to_owned(),
            name: name.to_owned(),
            seconds,
            reply,
        });
        self.pending.store(true, Ordering::Release);
        Ok(())
    }

    /// The queued requests, if any (lock-free when there are none).
    #[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
    pub(crate) fn take_requests(&self) -> Vec<DumpRequest> {
        if !self.pending.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        std::mem::take(&mut self.lock().requests)
    }

    /// Every queued request, taken under the lock (for the last pass after a stop).
    #[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
    pub(crate) fn drain_requests(&self) -> Vec<DumpRequest> {
        let mut queue = self.lock();
        self.pending.store(false, Ordering::Release);
        std::mem::take(&mut queue.requests)
    }

    /// Refuse further requests, then tell the sampler thread to stop. Both happen under the
    /// queue lock, so every request accepted before is queued when the thread sees the stop
    /// and serves it in its last pass.
    fn begin_stop(&self) {
        let mut queue = self.lock();
        queue.open = false;
        self.stop.store(true, Ordering::Release);
    }

    /// Refuse further requests and drop the queued ones (their waiters see the sampler gone).
    fn close(&self) {
        let mut queue = self.lock();
        queue.open = false;
        queue.requests.clear();
        self.pending.store(false, Ordering::Release);
    }
}

fn validate_dump(name: &str, seconds: f64) -> Result<(), Error> {
    check_plain_name(name).map_err(Error::InvalidDump)?;
    if !(seconds.is_finite() && seconds > 0.0) {
        return Err(Error::InvalidDump(format!(
            "duration {seconds}: expected a positive number of seconds"
        )));
    }
    Ok(())
}

/// Write the requested dumps from `ring` (second `now` is the current one). Each dump carries
/// `stats` and `modules`. A failed fire-and-forget dump is recorded in `errors`.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
pub(crate) fn serve_dumps(
    requests: Vec<DumpRequest>,
    ring: &Ring,
    now: u64,
    template: &Profile,
    errors: &mut Vec<String>,
) {
    for request in requests {
        let mut profile = ring.recent(now, request.seconds, &template.spec, template.hz);
        profile.stats = template.stats;
        profile.set_modules(template.modules().to_vec());
        let result = profile.write_named(&request.dir, &request.name);
        match request.reply {
            Some(reply) => {
                // The waiter may have timed out and gone; the result is then dropped.
                let _ = reply.try_send(result);
            }
            None => {
                if let Err(error) = result {
                    errors.push(format!("{}: {error}", request.name));
                }
            }
        }
    }
}

/// Closes the queue and releases [`ACTIVE`] when the worker ends, however it ends.
#[derive(Debug)]
struct WorkerGuard {
    shared: Arc<Shared>,
    _claim: ActiveClaim,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.shared.close();
    }
}

/// A running sampler.
///
/// Stopping (with [`stop`](Self::stop), or by dropping) joins the sampler thread. Only one
/// sampler runs per process at a time.
#[derive(Debug)]
pub struct Sampler {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<Profile>>,
}

/// Asks the running sampler for dumps from any thread, for example a watchdog.
///
/// Cloneable, `Send` and `Sync`. Requests are refused once the sampler stops.
#[derive(Clone, Debug)]
pub struct DumpHandle {
    shared: Arc<Shared>,
}

impl DumpHandle {
    /// Ask the sampler to write the last `seconds` of samples as `<name>.folded`,
    /// `<name>.txt` and `<name>.modules.txt` in `dir`, without waiting. The write happens on
    /// the sampler thread within a pass, and a request accepted before [`Sampler::stop`] is
    /// written before `stop` returns; a failure is listed in the final
    /// [`Profile::dump_errors`]. Each request counts against
    /// [`Config::max_dumps`](crate::Config::max_dumps).
    pub fn request(&self, dir: &Path, name: &str, seconds: f64) -> Result<(), Error> {
        self.shared.request(dir, name, seconds, None)
    }
}

impl Sampler {
    /// Start sampling the threads `config` matches.
    ///
    /// Returns [`Error::UnsupportedPlatform`] except on Windows x86-64 and
    /// [`Error::AlreadyRunning`] if another sampler runs in this process.
    pub fn start(config: Config) -> Result<Self, Error> {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            let max_dumps = config.max_dumps();
            Self::launch(
                max_dumps,
                move |shared| crate::win64::run(&config, shared),
                |job| {
                    std::thread::Builder::new()
                        .name("mapsample".into())
                        .spawn(job)
                },
            )
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            drop(config);
            Err(Error::UnsupportedPlatform)
        }
    }

    /// Start from the `MAPSAMPLE` variables ([`Config::from_env`]); `Ok(None)` when unset.
    pub fn from_env() -> Result<Option<Self>, Error> {
        Config::from_env()?.map(Self::start).transpose()
    }

    #[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
    fn launch(
        max_dumps: usize,
        run: impl FnOnce(&Shared) -> Profile + Send + 'static,
        spawn: impl FnOnce(Box<dyn FnOnce() -> Profile + Send>) -> std::io::Result<JoinHandle<Profile>>,
    ) -> Result<Self, Error> {
        let claim = ActiveClaim::claim()?;
        let shared = Arc::new(Shared::new(max_dumps));
        let guard = WorkerGuard {
            shared: Arc::clone(&shared),
            _claim: claim,
        };
        // On a failed spawn the closure, and the guard in it, are dropped here: the claim is
        // released and the queue closed.
        let thread = spawn(Box::new(move || {
            let guard = guard;
            let mut profile = run(&guard.shared);
            // A run that ended without serving what it accepted: say so, never drop silently.
            for request in guard.shared.drain_requests() {
                match request.reply {
                    Some(reply) => {
                        let _ = reply.try_send(Err(Error::NotRunning));
                    }
                    None => profile.dump_errors.push(format!(
                        "{}: the sampler stopped before writing it",
                        request.name
                    )),
                }
            }
            profile
        }))
        .map_err(Error::Spawn)?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// A handle for asking for dumps from other threads.
    #[must_use]
    pub fn dump_handle(&self) -> DumpHandle {
        DumpHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Write the last `seconds` of samples as `<name>.folded`, `<name>.txt` and
    /// `<name>.modules.txt` in `dir`, waiting up to [`DUMP_WAIT`] for the sampler thread.
    /// Returns the paths written. Counts against
    /// [`Config::max_dumps`](crate::Config::max_dumps).
    pub fn dump_recent(&self, dir: &Path, name: &str, seconds: f64) -> Result<Vec<PathBuf>, Error> {
        let (reply, result) = sync_channel(1);
        self.shared.request(dir, name, seconds, Some(reply))?;
        match result.recv_timeout(DUMP_WAIT) {
            Ok(written) => written,
            Err(RecvTimeoutError::Timeout) => Err(Error::DumpTimeout),
            Err(RecvTimeoutError::Disconnected) => Err(Error::NotRunning),
        }
    }

    /// Stop sampling and return the profile. Dump requests accepted before the stop are
    /// written first.
    pub fn stop(mut self) -> Result<Profile, Error> {
        self.shared.begin_stop();
        match self.thread.take() {
            Some(thread) => thread.join().map_err(|_| Error::WorkerPanicked),
            None => Err(Error::NotRunning),
        }
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.shared.begin_stop();
        if let Some(thread) = self.thread.take() {
            // The profile is dropped: the caller did not ask for it.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Module, Stats};

    /// Tests that start a (fake) sampler share the process-wide claim.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn one_at_a_time() -> MutexGuard<'static, ()> {
        ONE_AT_A_TIME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[allow(clippy::unnecessary_wraps)]
    fn spawn_thread(
        job: Box<dyn FnOnce() -> Profile + Send>,
    ) -> std::io::Result<JoinHandle<Profile>> {
        Ok(std::thread::spawn(job))
    }

    /// A fake sampler body: serves dumps from a fixed ring until told to stop.
    fn fake_run(shared: &Shared) -> Profile {
        serving_run(shared, true)
    }

    /// Like the real body: serves dumps in its passes (when `in_passes`) and, after the stop,
    /// whatever is still queued.
    fn serving_run(shared: &Shared, in_passes: bool) -> Profile {
        let mut ring = Ring::new(10);
        for second in 0..5 {
            ring.add(second, "worker", true, 0x1000 + second, &[0x1000]);
        }
        let mut profile = Profile::new("fake", 100);
        profile.set_modules(vec![Module {
            name: "app.exe".into(),
            path: "app.exe".into(),
            base: 0x1000,
            size: 0x1000,
        }]);
        let serve = |requests: Vec<DumpRequest>, profile: &mut Profile| {
            if !requests.is_empty() {
                let mut errors = std::mem::take(&mut profile.dump_errors);
                serve_dumps(requests, &ring, 4, profile, &mut errors);
                profile.dump_errors = errors;
            }
        };
        while !shared.stopping() {
            if in_passes {
                serve(shared.take_requests(), &mut profile);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        serve(shared.drain_requests(), &mut profile);
        profile.stats = Stats::default();
        profile
    }

    #[test]
    fn dumps_accepted_before_stop_are_written() {
        let _one = one_at_a_time();
        let dir = temp_dir("before-stop");
        // The body serves nothing until it sees the stop, so every request below is still
        // queued when `stop` is called.
        let sampler =
            Sampler::launch(8, |shared| serving_run(shared, false), spawn_thread).unwrap();
        let handle = sampler.dump_handle();
        for name in ["a", "b", "c"] {
            handle.request(&dir, name, 1.0).unwrap();
        }
        let profile = sampler.stop().unwrap();
        assert!(profile.dump_errors.is_empty(), "{:?}", profile.dump_errors);
        for name in ["a", "b", "c"] {
            assert!(dir.join(format!("{name}.folded")).is_file(), "{name}");
        }
        assert!(matches!(
            handle.request(&dir, "late", 1.0),
            Err(Error::NotRunning)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_body_that_drops_accepted_dumps_is_reported() {
        let _one = one_at_a_time();
        let sampler = Sampler::launch(
            4,
            |shared| {
                while !shared.stopping() {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Profile::default()
            },
            spawn_thread,
        )
        .unwrap();
        sampler
            .dump_handle()
            .request(Path::new("."), "lost", 1.0)
            .unwrap();
        let profile = sampler.stop().unwrap();
        assert_eq!(
            profile.dump_errors,
            ["lost: the sampler stopped before writing it"]
        );
    }

    #[test]
    fn stopping_closes_admission_under_the_lock() {
        let shared = Shared::new(4);
        shared.request(Path::new("."), "queued", 1.0, None).unwrap();
        shared.begin_stop();
        assert!(shared.stopping());
        assert!(matches!(
            shared.request(Path::new("."), "after", 1.0, None),
            Err(Error::NotRunning)
        ));
        let drained = shared.drain_requests();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].name, "queued");
        assert!(shared.drain_requests().is_empty());
    }

    #[test]
    fn dump_names_share_the_profile_rules() {
        let shared = Shared::new(8);
        for bad in ["../up", "sub/x", "CON", "lpt1.txt", "/abs"] {
            assert!(
                matches!(
                    shared.request(Path::new("."), bad, 1.0, None),
                    Err(Error::InvalidDump(_))
                ),
                "{bad:?}"
            );
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mapsample-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn one_sampler_per_process() {
        let _one = one_at_a_time();
        let first = Sampler::launch(4, fake_run, spawn_thread).unwrap();
        assert!(matches!(
            Sampler::launch(4, fake_run, spawn_thread),
            Err(Error::AlreadyRunning)
        ));
        first.stop().unwrap();
        // Stopped: the next one starts.
        Sampler::launch(4, fake_run, spawn_thread)
            .unwrap()
            .stop()
            .unwrap();
    }

    #[test]
    fn failed_spawn_releases_the_claim() {
        let _one = one_at_a_time();
        let failed = Sampler::launch(4, fake_run, |_| Err(std::io::Error::other("no threads")));
        assert!(matches!(failed, Err(Error::Spawn(_))));
        assert!(!ACTIVE.load(Ordering::Acquire));
        Sampler::launch(4, fake_run, spawn_thread)
            .unwrap()
            .stop()
            .unwrap();
    }

    #[test]
    fn a_panicking_worker_reports_and_releases() {
        let _one = one_at_a_time();
        let sampler = Sampler::launch(
            4,
            |_| -> Profile { std::panic::panic_any("boom") },
            spawn_thread,
        )
        .unwrap();
        assert!(matches!(sampler.stop(), Err(Error::WorkerPanicked)));
        assert!(!ACTIVE.load(Ordering::Acquire));
    }

    #[test]
    fn blocking_dump_writes_files() {
        let _one = one_at_a_time();
        let dir = temp_dir("dump");
        let sampler = Sampler::launch(4, fake_run, spawn_thread).unwrap();
        let written = sampler.dump_recent(&dir, "stall-1", 2.0).unwrap();
        assert_eq!(written.len(), 3);
        let folded = std::fs::read_to_string(dir.join("stall-1.folded")).unwrap();
        // Seconds 2, 3 and 4 of the fake ring.
        assert_eq!(folded.lines().count(), 3, "{folded}");
        assert!(dir.join("stall-1.txt").is_file());
        let modules = std::fs::read_to_string(dir.join("stall-1.modules.txt")).unwrap();
        assert!(modules.contains("app.exe"), "{modules}");
        sampler.stop().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dump_budget_and_validation() {
        let _one = one_at_a_time();
        let dir = temp_dir("budget");
        let sampler = Sampler::launch(2, fake_run, spawn_thread).unwrap();
        let handle = sampler.dump_handle();
        for bad in ["", ".", "..", "a/b", "a\\b", "c:x", "nul\0", "line\nbreak"] {
            assert!(
                matches!(handle.request(&dir, bad, 1.0), Err(Error::InvalidDump(_))),
                "{bad:?}"
            );
        }
        let long = "x".repeat(MAX_DUMP_NAME + 1);
        assert!(handle.request(&dir, &long, 1.0).is_err());
        for seconds in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(handle.request(&dir, "ok", seconds).is_err(), "{seconds}");
        }
        // Refused requests do not spend the budget.
        handle.request(&dir, "one", 1.0).unwrap();
        sampler.dump_recent(&dir, "two", 1.0).unwrap();
        assert!(matches!(
            handle.request(&dir, "three", 1.0),
            Err(Error::DumpLimit { max: 2 })
        ));
        let profile = sampler.stop().unwrap();
        assert!(profile.dump_errors.is_empty(), "{:?}", profile.dump_errors);
        assert!(dir.join("one.folded").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_fire_and_forget_dumps_are_recorded() {
        let _one = one_at_a_time();
        let missing = temp_dir("missing").join("does-not-exist");
        let sampler = Sampler::launch(4, fake_run, spawn_thread).unwrap();
        sampler
            .dump_handle()
            .request(&missing, "lost", 1.0)
            .unwrap();
        // A blocking request after it is served after it, so the first one is done.
        assert!(matches!(
            sampler.dump_recent(&missing, "also-lost", 1.0),
            Err(Error::Io { .. })
        ));
        let profile = sampler.stop().unwrap();
        assert_eq!(profile.dump_errors.len(), 1, "{:?}", profile.dump_errors);
        assert!(profile.dump_errors[0].starts_with("lost: "));
    }

    #[test]
    fn handles_outliving_the_sampler_are_refused() {
        let _one = one_at_a_time();
        let sampler = Sampler::launch(4, fake_run, spawn_thread).unwrap();
        let handle = sampler.dump_handle();
        let clone = handle.clone();
        drop(sampler);
        assert!(matches!(
            handle.request(Path::new("."), "late", 1.0),
            Err(Error::NotRunning)
        ));
        assert!(clone.request(Path::new("."), "late", 1.0).is_err());
    }

    #[test]
    fn a_waiter_sees_a_sampler_that_never_serves() {
        let _one = one_at_a_time();
        // A worker that exits at once without serving: the waiter is told, not left hanging.
        let sampler = Sampler::launch(4, |_| Profile::default(), spawn_thread).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let result = sampler.dump_recent(Path::new("."), "never", 1.0);
        assert!(matches!(result, Err(Error::NotRunning)), "{result:?}");
        sampler.stop().unwrap();
    }

    #[test]
    fn stopping_wakes_pending_waiters() {
        let _one = one_at_a_time();
        let shared = Shared::new(4);
        let (reply, result) = sync_channel(1);
        shared
            .request(Path::new("."), "queued", 1.0, Some(reply))
            .unwrap();
        shared.close();
        assert!(matches!(
            result.recv_timeout(Duration::from_secs(1)),
            Err(RecvTimeoutError::Disconnected)
        ));
        assert!(shared.take_requests().is_empty());
        assert!(matches!(
            shared.request(Path::new("."), "x", 1.0, None),
            Err(Error::NotRunning)
        ));
    }

    #[test]
    fn handles_are_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<DumpHandle>();
        check::<Sampler>();
    }

    #[cfg(not(all(windows, target_arch = "x86_64")))]
    #[test]
    fn other_platforms_refuse_cleanly() {
        let config = Config::parse("*").unwrap();
        assert!(matches!(
            Sampler::start(config),
            Err(Error::UnsupportedPlatform)
        ));
    }
}
