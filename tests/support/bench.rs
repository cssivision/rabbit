#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::Display;
use std::io;
use std::str::FromStr;
use std::time::Duration;

use getopts::{Matches, Options};

pub type Metrics = BTreeMap<&'static str, f64>;

pub fn arguments(mut options: Options, label: &str) -> io::Result<Option<Matches>> {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--test")
        .collect();
    // Cargo also invokes harness-free benches during `cargo test --all-targets`.
    if args.is_empty() {
        return Ok(None);
    }
    options.optflag("", "bench", "run the benchmark (passed by cargo bench)");
    options.optflag("h", "help", "show this help");
    let matches = options.parse(args).map_err(invalid)?;
    if matches.opt_present("help") {
        print!("{}", options.usage(label));
        return Ok(None);
    }
    if !matches.free.is_empty() {
        return Err(invalid(format!("unexpected arguments: {:?}", matches.free)));
    }
    Ok(Some(matches))
}

pub fn invalid(message: impl Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.to_string())
}

fn parse<T: FromStr>(s: &str, name: &str) -> io::Result<T> {
    s.parse()
        .map_err(|_| invalid(format!("invalid --{name} value: {s}")))
}

pub fn value<T: FromStr>(args: &Matches, name: &str) -> io::Result<Option<T>> {
    args.opt_str(name).map(|s| parse(&s, name)).transpose()
}

pub fn list<T: FromStr>(args: &Matches, name: &str) -> io::Result<Vec<T>> {
    args.opt_strs(name)
        .iter()
        .flat_map(|group| group.split(','))
        .map(|s| parse(s, name))
        .collect()
}

pub fn string_list(args: &Matches, name: &str) -> Vec<String> {
    args.opt_strs(name)
        .iter()
        .flat_map(|group| group.split(','))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn percentiles(samples: &mut [Duration]) -> io::Result<Metrics> {
    if samples.is_empty() {
        return Err(io::Error::other("no matched replies"));
    }
    samples.sort_unstable();
    let micros =
        |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1].as_secs_f64() * 1e6;
    Ok(Metrics::from([
        ("p50_us", micros(50)),
        ("p99_us", micros(99)),
    ]))
}

fn medians(samples: &[Metrics]) -> Metrics {
    samples[0]
        .keys()
        .filter_map(|&key| {
            let mut values: Vec<_> = samples
                .iter()
                .filter_map(|sample| sample.get(key).copied())
                .collect();
            if values.len() != samples.len() {
                return None;
            }
            values.sort_by(f64::total_cmp);
            let middle = values.len() / 2;
            Some((key, (values[middle] + values[(values.len() - 1) / 2]) / 2.0))
        })
        .collect()
}

struct Case {
    name: String,
    modes: Vec<(String, Vec<Metrics>)>,
}

/// Collects benchmark samples across runs and prints a median summary table.
pub struct Report {
    runs: usize,
    cases: Vec<Case>,
}

impl Report {
    pub fn new(runs: usize) -> Self {
        Self {
            runs,
            cases: Vec::new(),
        }
    }

    pub fn start_run(&self, run: usize) {
        eprintln!("Run {run}/{}", self.runs);
    }

    pub fn record(&mut self, mode: &str, case: String, metrics: Metrics) {
        let group = match self.cases.iter().position(|group| group.name == case) {
            Some(index) => &mut self.cases[index],
            None => {
                self.cases.push(Case {
                    name: case,
                    modes: Vec::new(),
                });
                self.cases.last_mut().unwrap()
            }
        };
        if let Some((_, samples)) = group.modes.iter_mut().find(|(label, _)| label == mode) {
            samples.push(metrics);
        } else {
            group.modes.push((mode.into(), vec![metrics]));
        }
    }

    pub fn finish(self, title: &str, show_mode: bool, columns: &[(&str, &str, usize)]) {
        let results: Vec<_> = self
            .cases
            .iter()
            .flat_map(|case| {
                case.modes
                    .iter()
                    .map(move |(mode, samples)| (&case.name, mode, medians(samples)))
            })
            .collect();
        let columns: Vec<_> = columns
            .iter()
            .filter(|(key, _, _)| {
                results
                    .iter()
                    .any(|(_, _, metrics)| metrics.contains_key(key))
            })
            .collect();
        let mut headers = vec!["Case"];
        if show_mode {
            headers.push("Mode");
        }
        let text_columns = headers.len();
        headers.extend(columns.iter().map(|(_, label, _)| *label));
        let rows: Vec<_> = results
            .into_iter()
            .map(|(case, mode, metrics)| {
                let mut row = vec![case.clone()];
                if show_mode {
                    row.push(mode.clone());
                }
                row.extend(columns.iter().map(|(key, _, precision)| {
                    metrics
                        .get(key)
                        .map_or_else(|| "-".into(), |value| format!("{value:.precision$}"))
                }));
                row
            })
            .collect();

        println!(
            "\n{title} (median of {} {})",
            self.runs,
            if self.runs == 1 { "run" } else { "runs" }
        );
        print_table(&headers, &rows, text_columns);
    }
}

fn print_table(headers: &[&str], rows: &[Vec<String>], text_columns: usize) {
    let widths: Vec<_> = headers
        .iter()
        .enumerate()
        .map(|(index, header)| {
            rows.iter()
                .map(|row| row[index].len())
                .fold(header.len(), usize::max)
        })
        .collect();
    let border = format!(
        "+{}+",
        widths
            .iter()
            .map(|width| "-".repeat(width + 2))
            .collect::<Vec<_>>()
            .join("+")
    );
    let print_row = |cells: &[&str]| {
        for (index, (&cell, &width)) in cells.iter().zip(&widths).enumerate() {
            if index < text_columns {
                print!("| {cell:<width$} ");
            } else {
                print!("| {cell:>width$} ");
            }
        }
        println!("|");
    };
    println!("{border}");
    print_row(headers);
    println!("{border}");
    for row in rows {
        print_row(&row.iter().map(String::as_str).collect::<Vec<_>>());
    }
    println!("{border}");
}

/// OS-level CPU time, resident memory, and open file descriptor snapshot for a child process.
pub struct ProcessMetrics {
    pub cpu_ms: f64,
    pub rss_mib: f64,
    pub fds: usize,
}

pub fn process_metrics(pid: u32) -> Option<ProcessMetrics> {
    let proc = format!("/proc/{pid}");
    let stat = std::fs::read_to_string(format!("{proc}/stat")).ok()?;
    let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    // SAFETY: sysconf takes a constant query selector and no pointers.
    let (ticks, page) = unsafe {
        (
            libc::sysconf(libc::_SC_CLK_TCK),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    if ticks <= 0 || page <= 0 {
        return None;
    }
    let cpu: f64 = fields.get(11)?.parse::<f64>().ok()? + fields.get(12)?.parse::<f64>().ok()?;
    let rss: f64 = fields.get(21)?.parse().ok()?;
    Some(ProcessMetrics {
        cpu_ms: cpu * 1000.0 / ticks as f64,
        rss_mib: rss * page as f64 / (1024.0 * 1024.0),
        fds: std::fs::read_dir(format!("{proc}/fd")).ok()?.count(),
    })
}
