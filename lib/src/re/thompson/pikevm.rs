use std::mem;
use std::ops::ControlFlow;

use rustc_hash::FxHashSet;

use super::instr::{Instr, InstrParser, Offset};
use crate::re::thompson::instr::SplitId;
use crate::re::{CodeLoc, DEFAULT_SCAN_LIMIT, InputByte, WideIter};

type Thread = (u32, u32);

/// Represents a [Pike's VM](https://swtch.com/~rsc/regexp/regexp2.html) that
/// executes VM code produced by the [compiler][`crate::re::compiler::Compiler`].
pub(crate) struct PikeVM<'r> {
    /// The code for the VM. Produced by [`crate::re::compiler::Compiler`].
    code: &'r [u8],
    /// The set of currently active threads. Each item in this set is a
    /// position within the VM code, pointing to some VM instruction. Each item
    /// in the set is unique, the VM guarantees that there aren't two active
    /// threads at the same VM instruction with the same repetition count.
    threads: Vec<Thread>,
    /// The set of threads that will become the active threads when the next
    /// byte is read from the input.
    next_threads: Vec<Thread>,
    /// Maximum number of bytes to scan. The VM will abort after ingesting
    /// this number of bytes from the input.
    scan_limit: u32,
    /// State for the [`epsilon_closure`] function.
    cache: EpsilonClosureState,
}

impl<'r> PikeVM<'r> {
    /// Creates a new [`PikeVM`].
    pub fn new(code: &'r [u8]) -> Self {
        Self {
            code,
            threads: Vec::new(),
            next_threads: Vec::new(),
            cache: EpsilonClosureState::new(),
            scan_limit: DEFAULT_SCAN_LIMIT,
        }
    }

    /// Specifies the maximum number of bytes that will be scanned by the
    /// VM before aborting.
    ///
    /// This sets a limit on the number of bytes that the VM will read from the
    /// input while trying to find a match. Without a limit, the VM can incur
    /// in excessive execution time for regular expressions that are unbounded,
    /// like `foo.*bar`. For inputs that starts with `foo`, this regexp will
    /// try to scan the whole input, and that would take a long time if the
    /// input is excessively large.
    ///
    /// The default limit is 4096 bytes.
    #[allow(dead_code)]
    pub fn scan_limit(mut self, limit: u32) -> Self {
        self.scan_limit = limit;
        self
    }

    /// Returns the maximum number of steps scanned by the VM before aborting.
    #[inline]
    pub fn get_scan_limit(&self) -> u32 {
        self.scan_limit
    }

    /// Executes VM code starting at the `start` location and calls `f` for
    /// each match found. The `right` slice contains the bytes at the right
    /// of the starting point (i.e: from the starting point until the end of
    /// the input), while the `right` slice contains the bytes at the left of
    /// the starting point (i.e: from the start of the input until the starting
    /// point.
    ///
    /// ```text
    ///     <-- left --> | <-- right -->
    ///      a b c d e f | g h i j k l k
    ///                  |
    ///                   starting point
    /// ```
    ///
    /// The `f` function must return either [`ControlFlow::Continue`] or
    /// [`ControlFlow::Break`], the former will cause the VM to keep trying to find
    /// longer matches, while the latter will stop the scanning.
    #[inline]
    pub(crate) fn try_match<C>(
        &mut self,
        start: C,
        right: &[u8],
        left: &[u8],
        wide: bool,
        mut f: impl FnMut(usize) -> ControlFlow<()>,
    ) where
        C: CodeLoc,
    {
        match (start.backwards(), wide) {
            // Going forward, not wide.
            (false, false) => self.try_match_impl(
                start,
                right.iter().map(|b| InputByte::Valid(*b)),
                left.iter().rev().map(|b| InputByte::Valid(*b)),
                f,
            ),
            // Going forward, wide.
            (false, true) => self.try_match_impl(
                start,
                WideIter::non_zero_first(right.iter()),
                WideIter::zero_first(left.iter().rev()),
                |match_len| f(match_len * 2),
            ),
            // Going backward, not wide.
            (true, false) => self.try_match_impl(
                start,
                left.iter().rev().map(|b| InputByte::Valid(*b)),
                right.iter().map(|b| InputByte::Valid(*b)),
                f,
            ),
            // Going backward, wide.
            (true, true) => self.try_match_impl(
                start,
                WideIter::zero_first(left.iter().rev()),
                WideIter::non_zero_first(right.iter()),
                |match_len| f(match_len * 2),
            ),
        }
    }

    /// Executes VM code starting at the `start` location and calls `f` for
    /// each match found. Input bytes are read from the `fwd_input` iterator
    /// until no more bytes are available or the scan limit is reached. When
    /// a match is found `f` is called with the number of bytes that matched.
    /// The number of matching bytes can be zero, as some regexps can match
    /// a zero-length string.
    ///
    /// The `f` function must return either [`ControlFlow::Continue`] or
    /// [`ControlFlow::Break`], the former will cause the VM to keep trying to find
    /// longer matches, while the latter will stop the scanning.
    ///
    /// `bck_input` is an iterator that returns the bytes that are before
    /// the starting point of `fwd_input`, in reverse order. For instance,
    /// suppose we have the string `a b c e f g h i`, and `fwd_input` starts
    /// at the `f` character and returns `f`, `g`, `h` and `i` in that order.
    /// In such case `bck_input` will return `e`, `c`, `b` and `a`.
    ///
    /// ```text
    ///       a  b  c  e  f   g   h   i
    ///                   |
    ///      <- bck_input | fwd_input ->
    /// ```
    ///
    /// The purpose of `bck_input` is allowing the function to access the bytes
    /// that appear right before the start of `fwd_input` for matching some
    /// look-around assertions that need information about the surrounding
    /// bytes.
    fn try_match_impl<C, F, B>(
        &mut self,
        start: C,
        mut fwd_input: F,
        mut bck_input: B,
        mut f: impl FnMut(usize) -> ControlFlow<()>,
    ) where
        C: CodeLoc,
        F: Iterator<Item = InputByte>,
        B: Iterator<Item = InputByte>,
    {
        let mut current_pos = 0;
        let mut curr_byte = fwd_input.next();

        // Make sure that the list of threads is empty when this function is
        // called.
        debug_assert!(self.threads.is_empty());

        let code = self.code;
        let scan_limit = self.scan_limit as usize;
        let cache = &mut self.cache;
        let (mut threads, mut next_threads) =
            (&mut self.threads, &mut self.next_threads);

        epsilon_closure(
            code,
            start,
            0,
            curr_byte,
            bck_input.next(),
            cache,
            threads,
        );

        while !threads.is_empty() {
            let mut next_byte = fwd_input.next();
            // When there is only a single active thread in the VM (that is,
            // `self.threads.len() == 1`), we can optimize execution by
            // decoding a contiguous run of literal bytes (`Instr::Bytes`) and
            // matching them in a fast loop.
            //
            // This is only safe when there is one thread active. If there were
            // multiple concurrent threads, matching a byte run would consume
            // multiple bytes from the input on the fly, which would
            // desynchronize and bypass other threads matching at different
            // positions or branches. It's safe to set decode_literal_runs
            // always to false, it will simply disable the optimization.
            let decode_literal_runs = threads.len() == 1;

            for (ip, rep_count) in threads.iter() {
                let ip = *ip as usize;
                let (instr, mut instr_size) = InstrParser::decode_instr(
                    unsafe { code.get_unchecked(ip..) },
                    decode_literal_runs,
                );

                let is_match = match instr {
                    Instr::AnyByte => {
                        matches!(curr_byte, Some(InputByte::Valid(_)))
                    }
                    Instr::Byte(byte) => {
                        curr_byte == Some(InputByte::Valid(byte))
                    }
                    // `Instr::Bytes` matches a sequence of literal bytes in
                    // a single VM step. This bypasses standard VM thread
                    // scheduling and state updates, matching the sequence
                    // directly against the input stream in a fast loop. This
                    // is returned only when decode_literal_runs is true.
                    Instr::Bytes(mut lit_bytes) => {
                        let is_match = 'is_match: {
                            let first = match lit_bytes.next() {
                                Some(first) => first,
                                None => break 'is_match false,
                            };

                            if curr_byte != Some(InputByte::Valid(first)) {
                                break 'is_match false;
                            }

                            let second = match lit_bytes.next() {
                                Some(second) => second,
                                None => break 'is_match true,
                            };

                            if next_byte != Some(InputByte::Valid(second)) {
                                break 'is_match false;
                            }

                            curr_byte = next_byte;
                            current_pos += 1;

                            // Match the remaining literal bytes in the
                            // sequence by consuming bytes from the input
                            // stream.
                            for expected_byte in lit_bytes.by_ref() {
                                curr_byte = fwd_input.next();
                                match curr_byte {
                                    Some(InputByte::Valid(curr_byte)) => {
                                        current_pos += 1;
                                        if curr_byte != expected_byte {
                                            break 'is_match false;
                                        }
                                    }
                                    _ => break 'is_match false,
                                }
                            }

                            next_byte = fwd_input.next();
                            break 'is_match true;
                        };

                        // Since the instruction size is not known
                        // statically when decoding `Instr::Bytes`, we
                        // retrieve the number of consumed bytecode bytes
                        // from the iterator to advance the instruction
                        // pointer correctly.
                        instr_size = lit_bytes.consumed();
                        is_match
                    }
                    Instr::MaskedByte { byte, mask } => {
                        matches!(curr_byte, Some(InputByte::Valid(b)) if b & mask == byte)
                    }
                    Instr::CaseInsensitiveChar(byte) => {
                        matches!(curr_byte, Some(InputByte::Valid(b)) if b.to_ascii_lowercase() == byte)
                    }
                    Instr::ClassBitmap(class) => {
                        matches!(curr_byte, Some(InputByte::Valid(b)) if class.contains(b))
                    }
                    Instr::ClassRanges(class) => {
                        matches!(curr_byte, Some(InputByte::Valid(b)) if class.contains(b))
                    }
                    Instr::Match => match f(current_pos) {
                        ControlFlow::Break(_) => break,
                        ControlFlow::Continue(_) => false,
                    },
                    _ => unreachable!(),
                };

                if is_match {
                    epsilon_closure(
                        code,
                        C::from(ip + instr_size),
                        *rep_count,
                        next_byte,
                        curr_byte,
                        cache,
                        next_threads,
                    );
                }
            }

            curr_byte = next_byte;
            current_pos += 1;

            mem::swap(&mut threads, &mut next_threads);
            next_threads.clear();

            if current_pos >= scan_limit {
                threads.clear();
                break;
            }
        }
    }
}

const SPLIT_WORDS: usize = (SplitId::MAX + 1).div_ceil(u64::BITS as usize);
const _: () = assert!(SPLIT_WORDS == 128);

/// Structure used by the [`epsilon_closure`] function for maintaining
/// its state during the computation of an epsilon closure. See the
/// documentation of [`epsilon_closure`] for details.
pub struct EpsilonClosureState {
    /// Pairs (instruction pointer, repetition count) describing the existing
    /// threads.
    threads: Vec<Thread>,
    /// Bitset with one bit per possible value of `SplitId`. If the split
    /// instruction with `SplitId = N` is executed during the current
    /// `epsilon_closure` call, bit `N` is set to 1.
    executed_splits: [u64; SPLIT_WORDS],
    /// Two-level bitmask tracking which words in `executed_splits` are
    /// non-zero (bit `i` of `dirty_words[0]` covers word `i` for `0..64`, and
    /// bit `i` of `dirty_words[1]` covers word `64 + i` for `64..128`).
    /// Allows `clear_splits` to reset only touched words instead of zeroing
    /// the entire 1 KiB array.
    dirty_words: [u64; 2],
    /// Repetition count of the threads that executed the splits in
    /// `executed_splits`.
    rep_count: u32,
    /// For each repeat instruction executed while computing the current
    /// closure, the lowest repetition count among the threads that went back
    /// to the start of the repetition having already reached the minimum
    /// number of repetitions. See [`EpsilonClosureState::is_redundant`].
    repeats: Vec<Thread>,
    /// Threads in the closure. Used for finding duplicates only when the
    /// closure has [`EpsilonClosureState::MAX_LINEAR_SEARCH`] threads or more.
    seen: FxHashSet<Thread>,
}

impl EpsilonClosureState {
    pub fn new() -> Self {
        Self {
            threads: Vec::new(),
            executed_splits: [0; SPLIT_WORDS],
            dirty_words: [0; 2],
            rep_count: 0,
            repeats: Vec::new(),
            seen: FxHashSet::default(),
        }
    }

    /// With fewer threads than this, looking for duplicates one by one is
    /// faster than using a hash set.
    const MAX_LINEAR_SEARCH: usize = 32;

    /// Adds a thread to the closure if it is not already there.
    ///
    /// Two threads at the same instruction are not the same if they have
    /// different repetition counts, one of them can run out of repetitions
    /// before the other.
    #[inline(always)]
    fn add_thread(&mut self, closure: &mut Vec<Thread>, thread: Thread) {
        if closure.len() < Self::MAX_LINEAR_SEARCH && self.seen.is_empty() {
            if !closure.contains(&thread) {
                closure.push(thread);
            }
        } else {
            self.add_thread_slow(closure, thread);
        }
    }

    #[inline(never)]
    fn add_thread_slow(&mut self, closure: &mut Vec<Thread>, thread: Thread) {
        if self.seen.is_empty() {
            self.seen.extend(closure.iter().copied());
        }
        if self.seen.insert(thread) {
            closure.push(thread);
        }
    }

    /// Returns true if a thread that has already done `rep_count` iterations
    /// of the repetition controlled by the repeat instruction at `ip` doesn't
    /// need to do another one.
    ///
    /// Once the minimum number of repetitions is reached, a thread can do
    /// everything that a thread with a higher count can do. So, if some other
    /// thread with a higher priority and a lower (or equal) count is already
    /// doing another iteration, the current one is redundant. This is what
    /// keeps the number of threads low in regexps like
    /// `/a+[a-z]{0,1000}b/`, where every `a` starts the second repetition
    /// again.
    fn is_redundant(&mut self, ip: u32, rep_count: u32, min: u32) -> bool {
        if rep_count < min {
            return false;
        }
        match self.repeats.iter_mut().find(|(i, _)| *i == ip) {
            Some((_, lowest)) if *lowest <= rep_count => return true,
            Some((_, lowest)) => *lowest = rep_count,
            None => self.repeats.push((ip, rep_count)),
        }
        false
    }

    /// Returns true if the split was already executed by a thread with the
    /// same repetition count.
    ///
    /// The splits in the body of a repetition can be executed twice while
    /// computing a closure, the second time after going back to the start of
    /// the body with a higher count.
    #[inline(always)]
    pub fn executed(&mut self, split_id: SplitId, rep_count: u32) -> bool {
        if rep_count != self.rep_count {
            self.clear_splits();
            self.rep_count = rep_count;
        }
        let idx = usize::from(split_id);
        let word_idx = idx >> 6;
        let mask = 1u64 << (idx & 63);
        // SAFETY: `SplitId` is bounded by `SplitId::MAX` (8191), so
        // `word_idx < SPLIT_WORDS` (128) and `(word_idx >> 6) < 2` always hold.
        let word = unsafe { self.executed_splits.get_unchecked_mut(word_idx) };
        if *word & mask != 0 {
            return true;
        }
        *word |= mask;
        unsafe {
            *self.dirty_words.get_unchecked_mut(word_idx >> 6) |=
                1u64 << (word_idx & 63);
        }
        false
    }

    #[inline(always)]
    fn clear_splits(&mut self) {
        let mut lo = self.dirty_words[0];
        let mut hi = self.dirty_words[1];
        if (lo | hi) == 0 {
            return;
        }
        self.dirty_words = [0; 2];
        while lo != 0 {
            let word_idx = lo.trailing_zeros() as usize;
            // SAFETY: `word_idx < 64 < SPLIT_WORDS`.
            unsafe {
                *self.executed_splits.get_unchecked_mut(word_idx) = 0;
            }
            lo &= lo - 1;
        }
        while hi != 0 {
            let word_idx = hi.trailing_zeros() as usize + 64;
            // SAFETY: `64 <= word_idx < 128 == SPLIT_WORDS`.
            unsafe {
                *self.executed_splits.get_unchecked_mut(word_idx) = 0;
            }
            hi &= hi - 1;
        }
    }
}

/// Computes the epsilon closure derived from executing the code starting at
/// a given position.
///
/// In a NFA, the epsilon closure of some state `S`, is the set containing all
/// the states that can be reached from `S` by following epsilon transitions
/// (i.e: transitions that don't consume any input symbol). The Pike's VM code
/// produced for a regexp is simply another way of representing a NFA where
/// each instruction is a state. The NFA jumps from one state to the other by
/// following the instruction flow. Instructions like `jump` and `split`, which
/// jump from one state to another (or others) unconditionally, without
/// consuming a byte from the input, are epsilon transitions in this context.
///
/// This function starts at the instruction in the `start` location, and from
/// there explore all the possible transitions that don't depend on the next
/// value from the input. When some instruction that depends on the next
/// input is found (a non-epsilon transition) the location of that instruction
/// is added to the closure.
///
/// This function expects a mutable reference to a [`EpsilonClosureState`],
/// which is the structure used for keeping track of the current state while
/// computing the epsilon closure. Instead of creating a new instance of
/// [`EpsilonClosureState`] on each call to [`epsilon_closure`], the same
/// instance should be reused in order to prevent unnecessary allocations.
/// The function guarantees that the state is empty before returning, and
/// therefore it can be re-used safely.
#[inline(always)]
pub(crate) fn epsilon_closure<C: CodeLoc>(
    code: &[u8],
    start: C,
    rep_count: u32,
    curr_byte: Option<InputByte>,
    prev_byte: Option<InputByte>,
    state: &mut EpsilonClosureState,
    closure: &mut Vec<Thread>,
) {
    // The first thread in a new closure.
    if closure.is_empty() {
        state.repeats.clear();
        if !state.seen.is_empty() {
            state.seen.clear();
        }
    }

    state.threads.push((start.location().try_into().unwrap(), rep_count));

    // Normalize neighboring bytes into input text order `(left, right)` once
    // so look-around assertions don't depend on the VM's scan direction.
    let (left, right) = if start.backwards() {
        (curr_byte, prev_byte)
    } else {
        (prev_byte, curr_byte)
    };

    let is_word = |b: Option<InputByte>| {
        matches!(
            b,
            Some(InputByte::Valid(c)) if c == b'_' || c.is_ascii_alphanumeric()
        )
    };

    // True at start/end of input (`a` is `None`), or immediately after/before
    // `\n` or `\r` provided the cursor is not splitting a `\r\n` / `\n\r` pair.
    let is_line_boundary = |a: Option<InputByte>, b: Option<InputByte>| match a
    {
        None => true,
        Some(InputByte::Valid(b'\n')) => b != Some(InputByte::Valid(b'\r')),
        Some(InputByte::Valid(b'\r')) => b != Some(InputByte::Valid(b'\n')),
        _ => false,
    };

    let apply_offset = |ip: u32, offset: Offset| -> u32 {
        ip.wrapping_add_signed(offset.into())
    };

    // The body of a repetition consumes at least one byte, so a repeat
    // instruction is always reached with the same count here. If there is more
    // than one path to it, like in `/(ab?c?){11,15}/`, only the first matters.
    let mut repeat_executed = false;

    while let Some((ip, mut rep_count)) = state.threads.pop() {
        let (instr, instr_size) = InstrParser::decode_instr(
            unsafe { code.get_unchecked(ip as usize..) },
            false,
        );
        match instr {
            Instr::AnyByte
            | Instr::Byte(_)
            | Instr::Bytes(_)
            | Instr::MaskedByte { .. }
            | Instr::CaseInsensitiveChar(_)
            | Instr::ClassBitmap(_)
            | Instr::ClassRanges(_)
            | Instr::Match => {
                state.add_thread(closure, (ip, rep_count));
            }
            Instr::SplitA(id, offset) => {
                if !state.executed(id, rep_count) {
                    state.threads.push((apply_offset(ip, offset), rep_count));
                    state.threads.push((ip + instr_size as u32, rep_count));
                }
            }
            Instr::SplitB(id, offset) => {
                if !state.executed(id, rep_count) {
                    state.threads.push((ip + instr_size as u32, rep_count));
                    state.threads.push((apply_offset(ip, offset), rep_count));
                }
            }
            Instr::SplitN(split) => {
                if !state.executed(split.id(), rep_count) {
                    for offset in split.offsets().rev() {
                        state
                            .threads
                            .push((apply_offset(ip, offset), rep_count));
                    }
                }
            }
            Instr::RepeatGreedy { .. } | Instr::RepeatNonGreedy { .. }
                if mem::replace(&mut repeat_executed, true) => {}
            Instr::RepeatGreedy { offset, min, max } => {
                rep_count += 1;
                if rep_count >= min {
                    state.threads.push((ip + instr_size as u32, 0));
                }
                if rep_count < max && !state.is_redundant(ip, rep_count, min) {
                    state.threads.push((apply_offset(ip, offset), rep_count));
                }
            }
            Instr::RepeatNonGreedy { offset, min, max } => {
                rep_count += 1;
                if rep_count < max && !state.is_redundant(ip, rep_count, min) {
                    let start = apply_offset(ip, offset);
                    // The current thread can do the same as a thread with a
                    // higher count, and in the same order. If that thread is
                    // the last one it can be replaced, as there are no other
                    // threads with a priority between the two. The threads
                    // that leave the repetition here are not an exception,
                    // they were already added when the other thread left it.
                    if rep_count >= min
                        && let Some(last) = closure.last().copied()
                        && last.0 == start
                        && last.1 > rep_count
                    {
                        closure.pop();
                        state.seen.remove(&last);
                    }
                    state.threads.push((start, rep_count));
                }
                if rep_count >= min {
                    state.threads.push((ip + instr_size as u32, 0));
                }
            }
            Instr::Jump(offset) => {
                state.threads.push((apply_offset(ip, offset), rep_count));
            }
            Instr::Start
            | Instr::End
            | Instr::LineStart
            | Instr::LineEnd
            | Instr::WordStart
            | Instr::WordEnd
            | Instr::WordStartHalf
            | Instr::WordEndHalf
            | Instr::WordBoundary
            | Instr::WordBoundaryNeg => {
                let is_match = match instr {
                    Instr::Start => left.is_none(),
                    Instr::End => right.is_none(),
                    Instr::LineStart => is_line_boundary(left, right),
                    Instr::LineEnd => is_line_boundary(right, left),
                    Instr::WordStart => !is_word(left) && is_word(right),
                    Instr::WordEnd => is_word(left) && !is_word(right),
                    Instr::WordStartHalf => !is_word(left),
                    Instr::WordEndHalf => !is_word(right),
                    Instr::WordBoundary => is_word(left) != is_word(right),
                    Instr::WordBoundaryNeg => is_word(left) == is_word(right),
                    _ => unreachable!(),
                };
                if is_match {
                    state.threads.push((ip + instr_size as u32, rep_count));
                }
            }
        }
    }

    state.clear_splits();
}

#[cfg(test)]
mod tests {
    use super::EpsilonClosureState;
    use crate::re::thompson::instr::SplitId;

    #[test]
    fn epsilon_closure_state_sparse_clear() {
        let mut state = EpsilonClosureState::new();
        let ids: Vec<SplitId> =
            [0u16, 1, 63, 64, 4095, 4096, SplitId::MAX as u16]
                .into_iter()
                .map(|v| SplitId::from_le_bytes(v.to_le_bytes()))
                .collect();

        for &id in &ids {
            assert!(!state.executed(id, 0));
            assert!(state.executed(id, 0));
        }

        state.clear_splits();
        assert_eq!(state.dirty_words, [0; 2]);
        assert!(state.executed_splits.iter().all(|&w| w == 0));

        for &id in &ids {
            assert!(!state.executed(id, 0));
        }
    }
}
