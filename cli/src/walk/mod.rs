use std::fmt::{self, Debug};
use std::fs::{File, Metadata};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{io, thread};

use anyhow::{Context, bail};
use crossbeam::channel::{RecvTimeoutError, SendError, Sender, TryRecvError};
use ignore::overrides::OverrideBuilder;
use walkdir::WalkDir;

use crate::console::{Console, Draw};

mod exclusions;
pub use exclusions::Exclusions;
use exclusions::ParentCache;

/// Walks the files in a directory or a text file containing file paths,
/// running a given function for each file.
///
/// ```text
/// let mut walker = Walker::path(".");
///
/// walker.walk(
///     // This function is called for each file.
///     |file_path| {
///         // ... do something with the file
///         Ok(())
///     },
///     // This function is called with any error found during the walk.
///     |err| {
///         Ok(())
///     }
/// ).unwrap();
/// ```
pub struct Walker<'a> {
    /// Path to the directory that will be walked, or the text file
    /// containing a list of paths.
    path: &'a Path,
    /// If true, `path` is a file containing a list of paths, one per line.
    file_list: bool,
    /// A list of filters applied to the files being walked, those that don't
    /// match at least one of the filters are ignored.
    filters: Vec<String>,
    /// Literal paths to skip, together with their descendants.
    exclusions: Exclusions,
    /// When walking a directory, the maximum recursion depth. `None` means
    /// no limit.
    max_depth: Option<usize>,
    /// An optional function that allows filtering the walked files based on
    /// their metadata.
    metadata_filter: Option<Box<dyn Fn(Metadata) -> bool + Send + 'a>>,
}

impl<'a> Walker<'a> {
    /// Creates a [`Walker`] that walks a directory.
    ///
    /// `path` can also point to an individual file instead of a directory.
    pub fn path(path: &'a Path) -> Self {
        Self {
            path,
            filters: Vec::new(),
            exclusions: Exclusions::default(),
            file_list: false,
            max_depth: None,
            metadata_filter: None,
        }
    }

    /// Creates a [`Walker`] that walks the files listed in a text file
    /// containing one path per line.
    ///
    /// `path` points to the text file that contains the paths to be walked.
    pub fn file_list(path: &'a Path) -> Self {
        Self {
            path,
            filters: Vec::new(),
            exclusions: Exclusions::default(),
            file_list: true,
            max_depth: None,
            metadata_filter: None,
        }
    }

    /// Adds a glob pattern that controls which files will be processed.
    ///
    /// When one or more filters are added, only those files with a path that
    /// matches at least one of the filters will be processed. By default, all
    /// files are processed.
    ///
    /// Patterns can contain the following wildcards:
    ///
    /// - `?` matches any single character.
    ///
    /// - `*` matches any sequence of characters, except the path separator.
    ///
    /// - `**` matches any sequence of characters, including the path separator.
    ///
    /// - `[...]` matches any character inside the brackets. Can also specify ranges of
    ///   characters (e.g. `[0-9]`, `[a-z]`)
    ///
    /// - `[!...]` is the negation of `[...]`
    ///
    /// # Examples
    ///
    /// - `**/*.yara`: Files with `.yara` extension, on any directory.
    ///
    /// - `**/my_dir/*.yara`: Files directly contained in a dir named `my_dir`.
    ///
    pub fn filter(&mut self, filter: &str) -> &mut Self {
        self.filters.push(filter.to_string());
        self
    }

    /// Sets the literal paths excluded from the walk, together with their
    /// descendants.
    pub fn exclusions(&mut self, exclusions: Exclusions) -> &mut Self {
        self.exclusions = exclusions;
        self
    }

    /// Sets a filter based in file metadata.
    ///
    /// The specified function receives the file metadata associated with a
    /// file and must return `false` if the file should be ignored or `true``
    /// if otherwise.
    pub fn metadata_filter(
        &mut self,
        filter: impl Fn(Metadata) -> bool + Send + 'a,
    ) -> &mut Self {
        self.metadata_filter = Some(Box::new(filter));
        self
    }

    /// Sets a maximum depth while traversing the directory tree.
    ///
    /// When the maximum depth is 0 only the files that reside in the given
    /// directory are processed, subdirectories are not processed. By default,
    /// subdirectories are traversed without depth limits.
    pub fn max_depth(&mut self, n: usize) -> &mut Self {
        self.max_depth = Some(n);
        self
    }

    /// Walks the directory or list of files, calling `f` for every file.
    ///
    /// The `e` function is called with any error that occurs during the walk,
    /// including errors returned by `f` itself. `e` must return `Ok(())` for
    /// continuing the walk or `Err` for aborting.
    pub fn walk<F, E>(self, mut f: F, mut e: E) -> anyhow::Result<()>
    where
        F: FnMut(&Path) -> anyhow::Result<()>,
        E: FnMut(anyhow::Error) -> anyhow::Result<()>,
    {
        if self.file_list && self.path == Path::new("-") {
            return self.walk_file_list(f, e);
        }

        if !self.file_list && self.exclusions.contains(self.path) {
            return Ok(());
        }

        let metadata =
            match self.path.metadata().with_context(|| {
                format!("can't open `{}`", self.path.display())
            }) {
                Ok(metadata) => metadata,
                Err(err) => {
                    return e(err);
                }
            };

        if self.file_list {
            if !metadata.is_file() {
                bail!("`{}` is not a file", self.path.display())
            }
            self.walk_file_list(f, e)
        } else {
            if metadata.is_file() {
                if self.pass_metadata_filter(metadata)
                    && let Err(err) = f(self.path)
                {
                    return e(err);
                };
                return Ok(());
            }
            self.walk_dir(f, e)
        }
    }

    fn walk_file_list<F, E>(self, f: F, e: E) -> anyhow::Result<()>
    where
        F: FnMut(&Path) -> anyhow::Result<()>,
        E: FnMut(anyhow::Error) -> anyhow::Result<()>,
    {
        if self.path == Path::new("-") {
            let stdin = io::stdin();
            self.walk_file_list_lines(stdin.lock().lines(), f, e)
        } else {
            let file = File::open(self.path)?;
            self.walk_file_list_lines(io::BufReader::new(file).lines(), f, e)
        }
    }

    fn walk_file_list_lines<F, E, I>(
        self,
        lines: I,
        mut f: F,
        mut e: E,
    ) -> anyhow::Result<()>
    where
        F: FnMut(&Path) -> anyhow::Result<()>,
        E: FnMut(anyhow::Error) -> anyhow::Result<()>,
        I: Iterator<Item = io::Result<String>>,
    {
        let mut parents = ParentCache::default();
        for line in lines {
            let path = PathBuf::from(line?);
            if self.exclusions.contains_cached(&path, &mut parents) {
                continue;
            }
            let metadata = match path
                .metadata()
                .with_context(|| format!("can't open `{}`", path.display()))
            {
                Ok(metadata) => metadata,
                Err(err) => match e(err) {
                    Ok(_) => continue,
                    Err(err) => return Err(err),
                },
            };
            if self.pass_metadata_filter(metadata)
                && let Err(err) = f(&path)
            {
                e(err)?
            }
        }

        Ok(())
    }

    fn walk_dir<F, E>(&self, mut f: F, mut e: E) -> anyhow::Result<()>
    where
        F: FnMut(&Path) -> anyhow::Result<()>,
        E: FnMut(anyhow::Error) -> anyhow::Result<()>,
    {
        // Precompute exclusions relative to the walk root once so each entry
        // can be checked without allocating. If the root itself (or any of its
        // ancestors, including via symlinks) is excluded, skip the walk
        // altogether.
        let scope = self.exclusions.scope(self.path);
        if scope.root_excluded() {
            return Ok(());
        }

        // Compile glob filters (if any) using `ignore`'s override matcher.
        // Patterns are matched against root-relative paths (already stripped
        // of `self.path`), so the override root is empty. When no filters are
        // configured (e.g., `yr scan`), skip glob matching entirely.
        let patterns = if self.filters.is_empty() {
            None
        } else {
            let mut builder = OverrideBuilder::new("");
            for filter in &self.filters {
                // In `ignore`, a bare `*` matches inside subdirectories too;
                // anchor it as `/*` so it only matches top-level entries,
                // preserving `globwalk`'s behavior.
                builder.add(if filter == "*" { "/*" } else { filter })?;
            }
            Some(builder.build()?)
        };

        // Configure `WalkDir`. `self.max_depth` counts subdirectory levels
        // below the root (`0` means direct files only), whereas `WalkDir`
        // counts the root itself as depth `0`, hence `max_depth + 1`.
        let mut walker = WalkDir::new(self.path);
        if let Some(max_depth) = self.max_depth {
            walker = walker.max_depth(max_depth + 1);
        }

        // Filter entries before `WalkDir` descends into directories so
        // excluded or ignored subtrees are pruned without being opened.
        let entries = walker.into_iter().filter_entry(|entry| {
            let relative = entry.path().strip_prefix(self.path).unwrap();

            // Skip any explicitly excluded file or directory subtree.
            if scope.excludes(relative) {
                return false;
            }

            // Always enter the root directory (empty relative path) and pass
            // non-directory entries through to the loop below.
            if relative.as_os_str().is_empty() || !entry.file_type().is_dir() {
                return true;
            }

            // Prune directories explicitly ignored by a negated `!` glob
            // filter.
            patterns
                .as_ref()
                .is_none_or(|p| !p.matched(relative, true).is_ignore())
        });

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    if let Err(err) = e(err.into()) {
                        return Err(err);
                    } else {
                        continue;
                    }
                }
            };

            let file_type = entry.file_type();
            let is_symlink = file_type.is_symlink();

            // Only process regular files and symlinks (symlink targets are
            // checked below so only links to regular files are followed).
            if !file_type.is_file() && !is_symlink {
                continue;
            }

            // When glob filters are active, only keep entries matching at least
            // one positive (whitelist) pattern. Checking this before resolving
            // symlinks avoids extra `stat` calls on non-matching links.
            if let Some(patterns) = &patterns
                && !patterns
                    .matched(
                        entry.path().strip_prefix(self.path).unwrap(),
                        false,
                    )
                    .is_whitelist()
            {
                continue;
            }

            let metadata = if is_symlink {
                match entry.path().metadata() {
                    Ok(metadata) if metadata.is_file() => metadata,
                    // Skip symlinks pointing to directories or special files
                    // (FIFOs, sockets, devices).
                    Ok(_) => continue,
                    // Report permission errors, but skip dangling, cyclic, or
                    // otherwise unresolvable symlinks silently.
                    Err(err)
                        if err.kind() == io::ErrorKind::PermissionDenied =>
                    {
                        e(anyhow::Error::new(err).context(format!(
                            "can't open `{}`",
                            entry.path().display()
                        )))?;
                        continue;
                    }
                    Err(_) => continue,
                }
            } else {
                match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(err) => {
                        e(err.into())?;
                        continue;
                    }
                }
            };

            if self.pass_metadata_filter(metadata)
                && let Err(err) = f(entry.path())
            {
                e(err)?;
            }
        }

        Ok(())
    }

    fn pass_metadata_filter(&self, metadata: Metadata) -> bool {
        self.metadata_filter.as_ref().map(|f| f(metadata)).unwrap_or(true)
    }
}

/// Walks a directory or a text file containing file paths, calling a given
/// function for each file.
///
/// This is similar to [`Walker`] but uses multiple threads for processing
/// multiple files simultaneously.
///
/// <br>
///
/// The function receives four arguments: the file's path, a state of some
/// type `S` that implements the [`Draw`] trait, an output channel that
/// the function can use for writing messages to the console (its type is
/// &[`Sender<Message>`]), and a mutable reference to some type `T` returned
/// by the thread initialization function.
///
/// <br>
///
/// Multiple files are processed in parallel by different threads. Glob filters
/// can be used for processing only those files whose path matches certain
/// patterns. The thread initialization function is executed when each thread
/// is started, and the value of type `T` returned by the initialization
/// function is owned by the thread and dropped when the thread finishes.
///
/// <br>
///
/// The function should not write directly to `stdout` or `stderr`, it should
/// use the output channel instead. The state object is shared by all the
/// threads and can be used for storing global stats like number of files
/// processed.
///
/// <br>
///
/// When an error occurs, both while walking the directory tree, or when the
/// user-provided function returns an error, the error is passed to an error
/// handling function that can decide whether the walk should continue or be
/// aborted. The walk continues if the error handling function returns `Ok`
/// and aborts if it returns `Err`.
///
/// # Examples
///
/// ```text
/// let mut walker = ParWalker::path(".");
///
/// walker.walk(
///     // The initial state. This must have some type `S` that implements the
///     // `Draw` trait.
///     state
///     // This is the thread initialization function. This is called once
///     // per thread, and each thread will own the value returned by this
///     // function. A mutable reference to this value is passed as the
///     // last argument to the next function.
///     |state, output| {
///         scanner.Scanner::new(rules)
///     },
///     // This function is called for each file, `state` is a reference to
///     // the initial state (it's type is `&S`), `output` is of type
///     // `Sender<Message>`.
///     |state, output, file_path, scanner| {
///         scanner.scan_file(file_path);
///     }
///     // This function is called by each thread after every file is
///     // scanned.
///     |scanner| {
///         // Do some final action with the scanner before it is released.
///     }
///     // This function is called with every error that occurs during the
///     // walk.
///     |err, output| {
///         // Do something with `err`, like sending it to `output`.
///         // The walk aborts if this returns `Err`.
///     }
/// ).unwrap();
/// ```
pub(crate) struct ParWalker<'a> {
    num_threads: Option<u8>,
    cpu_limit: Option<u8>,
    walker: Walker<'a>,
}

impl<'a> ParWalker<'a> {
    /// Creates a [`ParWalker`] that walks a directory.
    ///
    /// `path` can also point to an individual file instead of a directory.
    pub fn path(path: &'a Path) -> Self {
        Self { walker: Walker::path(path), num_threads: None, cpu_limit: None }
    }

    /// Creates a [`ParWalker`] that walks the files listed in a text file
    /// containing one path per line.
    ///
    /// `path` points to the text file that contains the paths to be walked.
    pub fn file_list(path: &'a Path) -> Self {
        Self {
            walker: Walker::file_list(path),
            num_threads: None,
            cpu_limit: None,
        }
    }

    /// Sets the number of threads used.
    ///
    /// By default, the number of threads is determined by the number of CPUs
    /// in the current host.
    pub fn num_threads(&mut self, n: u8) -> &mut Self {
        self.num_threads = Some(n);
        self
    }

    /// Sets the target CPU limit percentage.
    pub fn cpu_limit(&mut self, limit: u8) -> &mut Self {
        self.cpu_limit = Some(limit);
        self
    }

    /// Sets a maximum depth while traversing the directory tree.
    ///
    /// When the maximum depth is 0 only the files that reside in the given
    /// directory are processed, subdirectories are not processed. By default,
    /// subdirectories are traversed without depth limits.
    pub fn max_depth(&mut self, n: usize) -> &mut Self {
        self.walker.max_depth(n);
        self
    }

    /// Sets the literal paths excluded from the walk.
    ///
    /// See [`Walker::exclusions`] for details.
    pub fn exclusions(&mut self, exclusions: Exclusions) -> &mut Self {
        self.walker.exclusions(exclusions);
        self
    }

    /// Adds a glob pattern that controls which files will be processed.
    ///
    /// See [`Walker::filter`] for details.
    pub fn filter(&mut self, filter: &str) -> &mut Self {
        self.walker.filter(filter);
        self
    }

    pub fn metadata_filter(
        &mut self,
        filter: impl Fn(Metadata) -> bool + Send + 'a,
    ) -> &mut Self {
        self.walker.metadata_filter(filter);
        self
    }

    /// Runs `action` on every file.
    ///
    /// See [`ParWalker`] for details.
    pub fn walk<S, T, I, A, F, E>(
        self,
        state: S,
        init: I,
        action: A,
        finalize: F,
        error: E,
    ) -> thread::Result<S>
    where
        S: Draw + Debug + Send + Sync + 'static,
        I: Fn(&S, &Sender<Message>) -> T + Send + Copy + Sync,
        A: Fn(&S, &Sender<Message>, PathBuf, &mut T) -> anyhow::Result<()>
            + Send
            + Sync
            + Copy,
        F: Fn(&T, &Sender<Message>) + Send + Copy + Sync,
        E: Fn(anyhow::Error, &Sender<Message>) -> anyhow::Result<()>
            + Send
            + Copy,
    {
        // Use the given num_threads or compute it based on available
        // parallelism.
        let num_threads = if let Some(num_threads) = self.num_threads {
            num_threads as usize
        } else {
            thread::available_parallelism().map(usize::from).unwrap_or(32)
        };

        let cpu_limit = self.cpu_limit;

        crossbeam::scope(|s| {
            let mut threads = Vec::with_capacity(num_threads);

            // Channel that will contain the paths of the files that need to
            // be processed by `func`.
            let (paths_send, paths_recv) =
                crossbeam::channel::bounded::<PathBuf>(128);

            // Channel where `func` will put the lines that it wants to show
            // in the console.
            let (msg_send, msg_recv) =
                crossbeam::channel::unbounded::<Message>();

            // Zero-capacity cancellation channel. `output_messages` owns the
            // sole sender and drops it upon receiving `Message::Abort`,
            // broadcasting disconnect to all worker threads and the walker.
            let (cancel_send, cancel_recv) =
                crossbeam::channel::bounded::<()>(0);

            let state = Arc::new(state);

            // Spawn the threads that will do the actual job. These threads
            // will obtain file paths from the paths channel and call `func`.
            for _ in 0..num_threads {
                let paths_recv = paths_recv.clone();
                let msg_send = msg_send.clone();
                let cancel_recv = cancel_recv.clone();
                let state = state.clone();
                threads.push(s.spawn(move |_| {
                    let mut per_thread_obj = init(&state, &msg_send);
                    loop {
                        let path = crossbeam::channel::select_biased! {
                            recv(cancel_recv) -> _ => break,
                            recv(paths_recv) -> path => match path {
                                Ok(path) => path,
                                Err(_) => break,
                            }
                        };

                        let start_time = Instant::now();
                        let res = action(
                            &state,
                            &msg_send,
                            path,
                            &mut per_thread_obj,
                        );
                        let t_active = start_time.elapsed();

                        if let Err(err) = res {
                            if matches!(
                                cancel_recv.try_recv(),
                                Err(TryRecvError::Disconnected)
                            ) {
                                break;
                            }
                            if error(err, &msg_send).is_err() {
                                let _ = msg_send.send(Message::Abort);
                                break;
                            }
                        }

                        if let Some(limit) = cpu_limit
                            && limit < 100
                        {
                            // Calculate the required sleep duration to limit
                            // CPU usage to the target percentage.
                            //
                            // Let T_active be the elapsed time scanning the
                            // file. Let T_sleep be the sleep time. The target
                            // utilization percentage is P.
                            //
                            // P = 100 * T_active / (T_active + T_sleep)
                            // P * (T_active + T_sleep) = 100 * T_active
                            // P * T_sleep = (100 - P) * T_active
                            // T_sleep = T_active * (100 - P) / P
                            let t_sleep = t_active.mul_f64(
                                (100.0 - limit as f64) / limit as f64,
                            );
                            if !t_sleep.is_zero()
                                && cancel_recv.recv_timeout(t_sleep)
                                    == Err(RecvTimeoutError::Disconnected)
                            {
                                break;
                            }
                        }
                    }
                    finalize(&per_thread_obj, &msg_send);
                }));
            }

            // Each worker thread owns a clone of the receiver. Drop the
            // original so the channel disconnects once all workers exit (e.g.
            // on timeout); otherwise the walker thread blocks forever in
            // `send` once the bounded channel fills up.
            drop(paths_recv);

            // Spawn a thread that walks the directory and puts file paths in
            // the channel.
            threads.push(s.spawn(move |_| {
                let res = self.walker.walk(
                    |file_path| {
                        crossbeam::channel::select_biased! {
                            recv(cancel_recv) -> _ => Err(WalkAborted.into()),
                            send(paths_send, file_path.to_path_buf()) -> res => {
                                Ok(res?)
                            }
                        }
                    },
                    |err| {
                        // Stop walking if the walk was aborted or all workers
                        // exited and closed the paths channel.
                        if err.is::<WalkAborted>()
                            || err.is::<SendError<PathBuf>>()
                        {
                            return Err(err);
                        }

                        // Invoke the error callback and abort the walk if the
                        // callback returns error.
                        if error(err, &msg_send).is_err() {
                            let _ = msg_send.send(Message::Abort);
                            return Err(WalkAborted.into());
                        }

                        Ok(())
                    },
                );

                // Don't report errors caused by an already-aborted walk.
                if let Err(err) = res
                    && !err.is::<WalkAborted>()
                    && !err.is::<SendError<PathBuf>>()
                {
                    let _ = error(err, &msg_send);
                }
            }));

            let render_period = Duration::from_secs_f64(0.150);

            output_messages(
                render_period,
                msg_recv,
                cancel_send,
                state.clone(),
            );

            threads.into_iter().for_each(|thread| thread.join().unwrap());

            Arc::<S>::try_unwrap(state).unwrap()
        })
    }
}

/// Sentinel error used internally to unwind `Walker::walk` after cancellation
/// without invoking the user's error callback a second time.
#[derive(Debug)]
struct WalkAborted;

impl fmt::Display for WalkAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("walk aborted")
    }
}

impl std::error::Error for WalkAborted {}

/// Consumes messages emitted by the walker and worker threads from `msg_recv`
/// until all senders are dropped, printing [`Message::Info`] to stdout and
/// [`Message::Error`] to stderr.
///
/// When running in an interactive terminal, it also redraws `state` at most
/// once every `render_period` and clears the progress display once the channel
/// disconnects.
///
/// This function owns the sole sender (`cancel_send`) of the cancellation
/// channel. Upon receiving [`Message::Abort`], it drops `cancel_send` to
/// broadcast cancellation to all worker threads and the walker, then continues
/// draining `msg_recv` until every thread exits and drops its message sender
/// so in-flight output is flushed and workers never encounter a disconnected
/// output channel.
fn output_messages<S>(
    render_period: Duration,
    msg_recv: crossbeam::channel::Receiver<Message>,
    cancel_send: Sender<()>,
    state: Arc<S>,
) where
    S: Draw,
{
    let mut cancel_send = Some(cancel_send);
    let Some(mut console) = Console::new() else {
        for msg in msg_recv {
            match msg {
                Message::Info(s) => println!("{s}"),
                Message::Error(s) => eprintln!("{s}"),
                Message::Abort => {
                    cancel_send.take();
                }
            }
        }
        return;
    };

    let mut last_render = Instant::now();

    loop {
        let remaining = render_period.saturating_sub(last_render.elapsed());

        match msg_recv.recv_timeout(remaining) {
            Ok(Message::Info(s)) => console.emit_stdout(s),
            Ok(Message::Error(s)) => console.emit_stderr(s),
            Ok(Message::Abort) => {
                cancel_send.take();
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }

        if last_render.elapsed() >= render_period {
            console.draw(state.as_ref());
            last_render = Instant::now();
        }
    }

    console.finish();
}

pub enum Message {
    Info(String),
    Error(String),
    Abort,
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use assert_fs::TempDir;
    use assert_fs::prelude::*;

    use super::*;

    #[derive(Debug, Default)]
    struct TestState {
        processed: AtomicUsize,
    }

    impl Draw for TestState {
        fn draw(&self, _width: usize) -> String {
            String::new()
        }
    }

    #[test]
    fn abort_stops_other_workers_and_walker() {
        let temp_dir = TempDir::new().unwrap();
        for i in 0..300 {
            temp_dir.child(format!("{i}.file")).write_str("x").unwrap();
        }

        let mut walker = ParWalker::path(temp_dir.path());
        walker.num_threads(4);

        let state = walker
            .walk(
                TestState::default(),
                |_, _| (),
                |state, _output, _path, _| {
                    let n = state.processed.fetch_add(1, Ordering::Relaxed);
                    if n == 0 {
                        bail!("fatal error");
                    }
                    // Keep other workers busy briefly so they observe the abort
                    // before draining all remaining files.
                    thread::sleep(Duration::from_millis(5));
                    Ok(())
                },
                |_, _| {},
                |err, _output| Err(err),
            )
            .unwrap();

        assert!(state.processed.load(Ordering::Relaxed) < 300);
    }
}
