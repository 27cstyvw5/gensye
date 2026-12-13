use super::{Error, Result, wire};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
};
use tempfile::TempDir;

const FAN_IN: u64 = 16;

#[derive(Clone, Copy, Debug)]
pub struct SortBudget {
    rows_per_run: usize,
}

impl SortBudget {
    pub fn new(rows_per_run: usize) -> Result<Self> {
        if !(1..=32_768).contains(&rows_per_run) {
            return Err(Error::Limit("sort rows per run"));
        }
        Ok(Self { rows_per_run })
    }
}

impl Default for SortBudget {
    fn default() -> Self {
        Self { rows_per_run: 8192 }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SortStats {
    pub rows: u64,
    pub initial_runs: u64,
    pub merge_passes: u32,
    /// Maximum logical size of concurrent run data for this sort.
    pub peak_run_bytes: u64,
}

pub(crate) trait Fixed<const N: usize>: Ord + Sized {
    fn decode(bytes: [u8; N]) -> Result<Self>;
    fn encode(&self) -> [u8; N];
    fn validate(&self) -> Result<()> {
        Ok(())
    }

    fn read(input: &mut impl std::io::Read) -> Result<Option<Self>> {
        wire::record(input)?.map(Self::decode).transpose()
    }
}

fn run(root: &Path, pass: u32, index: u64) -> PathBuf {
    root.join(format!("{pass}-{index}.run"))
}

fn save<T: Fixed<N>, const N: usize>(path: &Path, rows: &mut Vec<T>) -> Result<()> {
    rows.sort_unstable();
    let mut out = BufWriter::new(File::create_new(path)?);
    for row in rows.drain(..) {
        out.write_all(&row.encode())?;
    }
    out.flush()?;
    Ok(())
}

fn merge<T: Fixed<N>, const N: usize>(
    root: &Path,
    pass: u32,
    from: u64,
    to: u64,
    index: u64,
) -> Result<u64> {
    let mut inputs = (from..to)
        .map(|n| File::open(run(root, pass, n)).map(BufReader::new))
        .collect::<std::io::Result<Vec<_>>>()?;
    let mut heap = BinaryHeap::new();
    for (i, input) in inputs.iter_mut().enumerate() {
        if let Some(row) = T::read(input)? {
            heap.push(Reverse((row, i)));
        }
    }
    let mut bytes = 0;
    let mut out = BufWriter::new(File::create_new(run(root, pass + 1, index))?);
    while let Some(Reverse((row, i))) = heap.pop() {
        out.write_all(&row.encode())?;
        bytes = wire::add(bytes, N as u64)?;
        if let Some(next) = T::read(&mut inputs[i])? {
            if next < row {
                return Err(Error::Integrity("sort run order"));
            }
            heap.push(Reverse((next, i)));
        }
    }
    out.flush()?;
    drop(inputs);
    let mut input_bytes = 0;
    for n in from..to {
        let path = run(root, pass, n);
        input_bytes = wire::add(input_bytes, fs::metadata(&path)?.len())?;
        fs::remove_file(path)?;
    }
    if bytes != input_bytes {
        return Err(Error::Integrity("merge run length"));
    }
    Ok(bytes)
}

enum Source<T> {
    Memory(std::vec::IntoIter<T>),
    Disk {
        input: BufReader<File>,
        _directory: TempDir,
    },
}

pub(crate) struct Sorted<T, const N: usize> {
    source: Source<T>,
    remaining: u64,
    pub stats: SortStats,
}

impl<T: Fixed<N>, const N: usize> Sorted<T, N> {
    pub fn read(&mut self) -> Result<Option<T>> {
        let row = match &mut self.source {
            Source::Memory(rows) => rows.next(),
            Source::Disk { input, .. } => T::read(input)?,
        };
        match (&row, self.remaining) {
            (None, 0) => Ok(None),
            (Some(_), n) if n != 0 => {
                self.remaining -= 1;
                Ok(row)
            }
            _ => Err(Error::Integrity("sort record count")),
        }
    }
}

pub(crate) fn external<T: Fixed<N>, const N: usize>(
    rows: impl IntoIterator<Item = Result<T>>,
    scratch: &Path,
    budget: SortBudget,
) -> Result<Sorted<T, N>> {
    let mut directory = None;
    let mut batch = Vec::with_capacity(budget.rows_per_run.min(1024));
    let mut count = 0;
    let mut runs = 0;
    for row in rows {
        let row = row?;
        row.validate()?;
        if count == super::MAX_ROWS {
            return Err(Error::Limit("archive sort rows"));
        }
        if batch.len() == budget.rows_per_run {
            if directory.is_none() {
                directory = Some(tempfile::tempdir_in(scratch)?);
            }
            let root = directory.as_ref().unwrap().path();
            save(&run(root, 0, runs), &mut batch)?;
            runs = wire::add(runs, 1)?;
        }
        if batch.len() == batch.capacity() {
            batch
                .try_reserve_exact((budget.rows_per_run - batch.len()).min(1024))
                .map_err(|_| Error::Resource("archive sort batch"))?;
        }
        batch.push(row);
        count = wire::add(count, 1)?;
    }
    let Some(directory) = directory else {
        batch.sort_unstable();
        return Ok(Sorted {
            source: Source::Memory(batch.into_iter()),
            remaining: count,
            stats: SortStats {
                rows: count,
                ..SortStats::default()
            },
        });
    };
    let root = directory.path();
    if !batch.is_empty() {
        save(&run(root, 0, runs), &mut batch)?;
        runs = wire::add(runs, 1)?;
    }
    drop(batch);
    let total_bytes = wire::mul(count, N as u64)?;
    let mut stats = SortStats {
        rows: count,
        initial_runs: runs,
        merge_passes: 0,
        peak_run_bytes: total_bytes,
    };
    while runs > 1 {
        let merged = runs.div_ceil(FAN_IN);
        for i in 0..merged {
            let from = wire::mul(i, FAN_IN)?;
            let to = wire::add(from, FAN_IN.min(runs - from))?;
            let bytes = merge::<T, N>(root, stats.merge_passes, from, to, i)?;
            stats.peak_run_bytes = stats.peak_run_bytes.max(wire::add(total_bytes, bytes)?);
        }
        runs = merged;
        stats.merge_passes += 1;
    }
    Ok(Sorted {
        source: Source::Disk {
            input: BufReader::new(File::open(run(root, stats.merge_passes, 0))?),
            _directory: directory,
        },
        remaining: count,
        stats,
    })
}
