use crate::application::pool::ConnectionPool;
use crate::error::{AppError, AppResult};
use crate::models::{CpuCore, MetricsSnapshot, ProcessInfo};
use chrono::Utc;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

const METRICS_SCRIPT_BASE: &str = r#"export LC_ALL=C 2>/dev/null
awk '
FNR == 1 {
  if (FILENAME ~ /\/hostname$/) print "__HOST__"
  else if (FILENAME ~ /\/osrelease$/) print "__KERNEL__"
  else if (FILENAME ~ /\/uptime$/) print "__UPTIME__"
  else if (FILENAME ~ /\/loadavg$/) print "__LOAD__"
  else if (FILENAME ~ /\/stat$/) print "__STAT__"
  else if (FILENAME ~ /\/meminfo$/) print "__MEM__"
  else if (FILENAME ~ /\/net\/dev$/) print "__NET__"
}
FILENAME ~ /\/stat$/ && $1 !~ /^cpu/ { next }
{ print }
' /proc/sys/kernel/hostname /proc/sys/kernel/osrelease /proc/uptime /proc/loadavg /proc/stat /proc/meminfo /proc/net/dev
"#;

const METRICS_SCRIPT_DISK: &str = r#"echo __DISK__
df -Pk / 2>/dev/null | tail -n 1
"#;

// Process collection reads /proc directly: no ps, no NSS per PID, no remote sort.
// comm lives between the first '(' and the last ')' and may contain spaces.
const METRICS_SCRIPT_PROCS: &str = r#"echo __PROCS__
awk '
{
  l = index($0, "(")
  r = 0
  for (i = length($0); i > 0; i--) if (substr($0, i, 1) == ")") { r = i; break }
  if (l == 0 || r == 0) next
  pid = substr($0, 1, l - 1) + 0
  comm = substr($0, l + 1, r - l - 1)
  n = split(substr($0, r + 2), f, " ")
  if (n < 22) next
  printf "%d\t%d\t%d\t%d\t%d\t%d\t%s\n", pid, f[20], f[2], f[12], f[13], f[22], comm
}' /proc/[0-9]*/stat 2>/dev/null
"#;

const PROCESS_SAMPLE_EVERY: u64 = 2;
const DISK_SAMPLE_EVERY: u64 = 10;
const MAX_PROCESSES: usize = 35;

fn metrics_script(include_procs: bool, include_disk: bool) -> String {
    let mut script = String::from(METRICS_SCRIPT_BASE);
    if include_disk {
        script.push_str(METRICS_SCRIPT_DISK);
    }
    if include_procs {
        script.push_str(METRICS_SCRIPT_PROCS);
    }
    script.push_str("exit 0\n");
    script
}

#[derive(Debug, Clone, Copy, Default)]
struct CpuRaw {
    total: u64,
    idle: u64,
}

#[derive(Debug, Clone, Copy)]
struct ProcSample {
    starttime: u64,
    ticks: u64,
}

#[derive(Debug, Clone)]
struct ProcTick {
    pid: u32,
    starttime: u64,
    ppid: u32,
    rss_pages: u64,
    comm: String,
    cpu: f32,
}

#[derive(Default)]
struct PreviousSample {
    total: Option<CpuRaw>,
    cores: HashMap<String, CpuRaw>,
    net_rx: Option<u64>,
    net_tx: Option<u64>,
    at: Option<Instant>,
    procs: HashMap<u32, ProcSample>,
    last_procs: Vec<ProcessInfo>,
    passwd: HashMap<u32, String>,
    pagesize: Option<u64>,
    hz: Option<u64>,
    disk_total_kb: Option<u64>,
    disk_used_kb: Option<u64>,
    tick: u64,
}

struct Watcher {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    last: Arc<Mutex<Option<MetricsSnapshot>>>,
    profiles: Arc<Mutex<HashSet<String>>>,
    interval: Duration,
}

#[derive(Default)]
pub struct MetricsService {
    watchers: RwLock<HashMap<String, Watcher>>,
    routes: RwLock<HashMap<String, String>>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct MetricsEvent {
    profile_id: String,
    snapshot: MetricsSnapshot,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct MetricsErrorEvent {
    profile_id: String,
    error: String,
}

impl MetricsService {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn start(
        self: &Arc<Self>,
        profile_id: &str,
        host_key: &str,
        pool: Arc<ConnectionPool>,
        app: AppHandle,
        interval_ms: u64,
    ) -> AppResult<()> {
        let interval = Duration::from_millis(interval_ms.clamp(1_000, 30_000));

        let previous_key = self
            .routes
            .write()
            .await
            .insert(profile_id.to_string(), host_key.to_string());

        // A profile re-pointed to another host must leave its previous watcher.
        if let Some(previous_key) = previous_key.filter(|key| key != host_key) {
            let mut watchers = self.watchers.write().await;
            let empty = watchers
                .get(&previous_key)
                .and_then(|watcher| {
                    watcher.profiles.lock().ok().map(|mut profiles| {
                        profiles.remove(profile_id);
                        profiles.is_empty()
                    })
                })
                .unwrap_or(false);
            if empty {
                if let Some(watcher) = watchers.remove(&previous_key) {
                    watcher.stop.store(true, Ordering::SeqCst);
                    watcher.handle.abort();
                }
            }
        }

        let mut watchers = self.watchers.write().await;

        if let Some(existing) = watchers.get(host_key) {
            if !existing.handle.is_finished() && existing.interval == interval {
                if let Ok(mut profiles) = existing.profiles.lock() {
                    profiles.insert(profile_id.to_string());
                }
                return Ok(());
            }
        }

        let carried = watchers
            .get(host_key)
            .and_then(|watcher| watcher.profiles.lock().ok().map(|p| p.clone()))
            .unwrap_or_default();

        if let Some(previous) = watchers.remove(host_key) {
            previous.stop.store(true, Ordering::SeqCst);
            previous.handle.abort();
        }

        let mut profiles = carried;
        profiles.insert(profile_id.to_string());
        let profiles = Arc::new(Mutex::new(profiles));
        let profiles_for_loop = profiles.clone();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let last = Arc::new(Mutex::new(None::<MetricsSnapshot>));
        let last_slot = last.clone();

        let handle = tokio::spawn(async move {
            let mut previous = PreviousSample::default();

            while !stop_flag.load(Ordering::SeqCst) {
                match collect(&pool, &mut previous).await {
                    Ok(snapshot) => {
                        if let Ok(mut slot) = last_slot.lock() {
                            *slot = Some(snapshot.clone());
                        }
                        let targets: Vec<String> = profiles_for_loop
                            .lock()
                            .map(|profiles| profiles.iter().cloned().collect())
                            .unwrap_or_default();
                        for target in targets {
                            let _ = app.emit(
                                "metrics:update",
                                MetricsEvent {
                                    profile_id: target,
                                    snapshot: snapshot.clone(),
                                },
                            );
                        }
                    }
                    Err(error) => {
                        let targets: Vec<String> = profiles_for_loop
                            .lock()
                            .map(|profiles| profiles.iter().cloned().collect())
                            .unwrap_or_default();
                        for target in targets {
                            let _ = app.emit(
                                "metrics:error",
                                MetricsErrorEvent {
                                    profile_id: target,
                                    error: error.to_string(),
                                },
                            );
                        }
                    }
                }

                let mut waited = Duration::ZERO;
                while waited < interval {
                    if stop_flag.load(Ordering::SeqCst) {
                        return;
                    }
                    let step = Duration::from_millis(200).min(interval - waited);
                    tokio::time::sleep(step).await;
                    waited += step;
                }
            }
        });

        watchers.insert(
            host_key.to_string(),
            Watcher {
                stop,
                handle,
                last,
                profiles,
                interval,
            },
        );
        Ok(())
    }

    pub async fn stop(&self, profile_id: &str) {
        let host_key = self.routes.write().await.remove(profile_id);
        let Some(host_key) = host_key else {
            return;
        };

        let mut watchers = self.watchers.write().await;
        let empty = watchers
            .get(&host_key)
            .and_then(|watcher| {
                watcher.profiles.lock().ok().map(|mut profiles| {
                    profiles.remove(profile_id);
                    profiles.is_empty()
                })
            })
            .unwrap_or(false);

        if empty {
            if let Some(watcher) = watchers.remove(&host_key) {
                watcher.stop.store(true, Ordering::SeqCst);
                watcher.handle.abort();
            }
        }
    }

    pub async fn snapshot(&self, profile_id: &str) -> Option<MetricsSnapshot> {
        let host_key = self.routes.read().await.get(profile_id).cloned()?;
        self.watchers
            .read()
            .await
            .get(&host_key)
            .and_then(|watcher| watcher.last.lock().ok().and_then(|slot| slot.clone()))
    }
}

async fn collect(
    pool: &Arc<ConnectionPool>,
    previous: &mut PreviousSample,
) -> AppResult<MetricsSnapshot> {
    let lease = pool.acquire().await?;
    let include_procs = previous.tick % PROCESS_SAMPLE_EVERY == 0;
    let include_disk = previous.tick % DISK_SAMPLE_EVERY == 0;
    let script = metrics_script(include_procs, include_disk);
    let output = lease
        .connection()
        .exec(&script, Duration::from_secs(10))
        .await?;

    if output.stdout.trim().is_empty() {
        return Err(AppError::Remote(format!(
            "metrics command returned no data (exit {}): {}",
            output.exit_status,
            output.stderr.trim()
        )));
    }

    let elapsed = previous.at.map(|at| at.elapsed()).unwrap_or(Duration::ZERO);
    let (mut snapshot, pending) = parse_metrics(&output.stdout, previous, elapsed, include_procs)?;

    if include_procs && !pending.is_empty() {
        let pids: Vec<u32> = pending.iter().map(|tick| tick.pid).collect();
        let include_static =
            previous.pagesize.is_none() || previous.passwd.is_empty() || previous.hz.is_none();
        let (users, pagesize, hz) = match lease
            .connection()
            .exec(
                &resolve_script(&pids, include_static),
                Duration::from_secs(10),
            )
            .await
        {
            Ok(resolved) => {
                let sections = collect_sections(&resolved.stdout);
                let passwd_lines = section(&sections, "PASSWD");
                if !passwd_lines.is_empty() {
                    previous.passwd = parse_passwd(passwd_lines);
                }
                let (pagesize, hz) = if include_static {
                    let pagesize = first(&sections, "PAGESIZE").parse::<u64>().unwrap_or(4096);
                    let hz = first(&sections, "HZ").parse::<u64>().unwrap_or(100);
                    previous.pagesize = Some(pagesize);
                    previous.hz = Some(hz);
                    (pagesize, hz)
                } else {
                    (
                        previous.pagesize.unwrap_or(4096),
                        previous.hz.unwrap_or(100),
                    )
                };
                let users = parse_uids(section(&sections, "UIDS"), &previous.passwd);
                (users, pagesize, hz)
            }
            // User and page size are cosmetic: keep the sample with uid fallback.
            Err(_) => (
                HashMap::new(),
                previous.pagesize.unwrap_or(4096),
                previous.hz.unwrap_or(100),
            ),
        };
        let processes = build_processes(
            &pending,
            &users,
            pagesize,
            snapshot.mem_total_kb,
            snapshot.uptime_secs,
            hz,
        );
        previous.last_procs = processes.clone();
        snapshot.processes = processes;
    }

    previous.tick = previous.tick.wrapping_add(1);
    previous.at = Some(Instant::now());
    Ok(snapshot)
}

fn collect_sections(output: &str) -> HashMap<String, Vec<String>> {
    let mut sections: HashMap<String, Vec<String>> = HashMap::new();
    let mut current = String::from("__HEAD__");
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("__") && trimmed.ends_with("__") && trimmed.len() > 4 {
            current = trimmed.trim_matches('_').to_string();
            sections.entry(current.clone()).or_default();
        } else {
            sections
                .entry(current.clone())
                .or_default()
                .push(line.to_string());
        }
    }
    sections
}

fn section<'a>(sections: &'a HashMap<String, Vec<String>>, key: &str) -> &'a [String] {
    sections.get(key).map(Vec::as_slice).unwrap_or(&[])
}

fn first(sections: &HashMap<String, Vec<String>>, key: &str) -> String {
    section(sections, key)
        .iter()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string())
        .unwrap_or_default()
}

fn parse_cpu_line(line: &str) -> Option<(String, CpuRaw)> {
    let mut parts = line.split_whitespace();
    let name = parts.next()?.to_string();
    if !name.starts_with("cpu") {
        return None;
    }
    let values: Vec<u64> = parts.filter_map(|v| v.parse().ok()).collect();
    if values.len() < 4 {
        return None;
    }
    let total: u64 = values.iter().sum();
    let idle = values.get(3).copied().unwrap_or(0) + values.get(4).copied().unwrap_or(0);
    Some((name, CpuRaw { total, idle }))
}

fn usage_percent(previous: Option<CpuRaw>, current: CpuRaw) -> f32 {
    let Some(previous) = previous else {
        return 0.0;
    };
    let total_delta = current.total.saturating_sub(previous.total);
    let idle_delta = current.idle.saturating_sub(previous.idle);
    if total_delta == 0 {
        return 0.0;
    }
    let busy = total_delta.saturating_sub(idle_delta) as f64;
    ((busy / total_delta as f64) * 100.0).clamp(0.0, 100.0) as f32
}

fn parse_meminfo(lines: &[String]) -> HashMap<String, u64> {
    let mut values = HashMap::new();
    for line in lines {
        if let Some((key, rest)) = line.split_once(':') {
            if let Some(value) = rest.split_whitespace().next().and_then(|v| v.parse().ok()) {
                values.insert(key.trim().to_string(), value);
            }
        }
    }
    values
}

fn parse_net(lines: &[String]) -> (u64, u64) {
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in lines {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() >= 9 {
            rx = rx.saturating_add(fields[0].parse().unwrap_or(0));
            tx = tx.saturating_add(fields[8].parse().unwrap_or(0));
        }
    }
    (rx, tx)
}

fn parse_passwd(lines: &[String]) -> HashMap<u32, String> {
    let mut users = HashMap::new();
    for line in lines {
        let mut parts = line.split(':');
        let Some(name) = parts.next() else { continue };
        if name.is_empty() {
            continue;
        }
        let _password = parts.next();
        let Some(uid) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        users.entry(uid).or_insert_with(|| name.to_string());
    }
    users
}

fn stat_processes(
    lines: &[String],
    previous: &mut PreviousSample,
    total_delta: u64,
    cores: usize,
) -> Vec<ProcTick> {
    let mut next: HashMap<u32, ProcSample> = HashMap::with_capacity(previous.procs.len());
    let mut ticks_out = Vec::new();

    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 7 {
            continue;
        }
        let (Ok(pid), Ok(starttime), Ok(ppid), Ok(utime), Ok(stime)) = (
            fields[0].parse::<u32>(),
            fields[1].parse::<u64>(),
            fields[2].parse::<u32>(),
            fields[3].parse::<u64>(),
            fields[4].parse::<u64>(),
        ) else {
            continue;
        };
        let rss_pages = fields[5].parse::<u64>().unwrap_or(0);
        let comm = fields[6..].join("\t");

        let ticks = utime.saturating_add(stime);
        let delta = previous
            .procs
            .get(&pid)
            .filter(|sample| sample.starttime == starttime)
            .map(|sample| ticks.saturating_sub(sample.ticks))
            .unwrap_or(0);

        let cpu = if total_delta > 0 && cores > 0 {
            (delta as f64 * cores as f64 / total_delta as f64 * 100.0) as f32
        } else {
            0.0
        };

        next.insert(pid, ProcSample { starttime, ticks });
        ticks_out.push(ProcTick {
            pid,
            starttime,
            ppid,
            rss_pages,
            comm,
            cpu,
        });
    }

    previous.procs = next;
    ticks_out.sort_by(|a, b| {
        b.cpu
            .partial_cmp(&a.cpu)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    ticks_out.truncate(MAX_PROCESSES);
    ticks_out
}

fn parse_uids(lines: &[String], passwd: &HashMap<u32, String>) -> HashMap<u32, String> {
    let mut users = HashMap::new();
    for line in lines {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(uid)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(pid), Ok(uid)) = (pid.parse::<u32>(), uid.parse::<u32>()) else {
            continue;
        };
        let user = passwd.get(&uid).cloned().unwrap_or_else(|| uid.to_string());
        users.insert(pid, user);
    }
    users
}

fn build_processes(
    ticks: &[ProcTick],
    users: &HashMap<u32, String>,
    pagesize: u64,
    mem_total_kb: u64,
    uptime_secs: u64,
    hz: u64,
) -> Vec<ProcessInfo> {
    ticks
        .iter()
        .map(|tick| {
            let rss_kb = tick.rss_pages.saturating_mul(pagesize) / 1024;
            let mem = (rss_kb as f64 * 100.0 / mem_total_kb.max(1) as f64) as f32;
            let etimes = uptime_secs.saturating_sub(tick.starttime / hz.max(1));
            ProcessInfo {
                pid: tick.pid,
                ppid: tick.ppid,
                etimes,
                user: users
                    .get(&tick.pid)
                    .cloned()
                    .unwrap_or_else(|| "-".to_string()),
                cpu: tick.cpu,
                mem,
                rss_kb,
                command: tick.comm.clone(),
            }
        })
        .collect()
}

fn resolve_script(pids: &[u32], include_static: bool) -> String {
    let mut script = String::from("export LC_ALL=C 2>/dev/null\n");
    if include_static {
        script.push_str(
            "echo __PAGESIZE__\n\
             getconf PAGESIZE 2>/dev/null || echo 4096\n\
             echo __HZ__\n\
             getconf CLK_TCK 2>/dev/null || echo 100\n\
             echo __PASSWD__\n\
             cat /etc/passwd 2>/dev/null\n",
        );
    }
    script.push_str(
        "echo __UIDS__\n\
         awk 'FNR == 1 { split(FILENAME, a, \"/\"); pid = a[3] } /^Uid:/ { print pid, $2 }'",
    );
    for pid in pids {
        script.push_str(&format!(" /proc/{pid}/status"));
    }
    script.push_str("\nexit 0\n");
    script
}

fn parse_metrics(
    output: &str,
    previous: &mut PreviousSample,
    elapsed: Duration,
    include_procs: bool,
) -> AppResult<(MetricsSnapshot, Vec<ProcTick>)> {
    let sections = collect_sections(output);
    let stat_lines = section(&sections, "STAT");
    let mut cores = Vec::new();
    let mut total_now: Option<CpuRaw> = None;
    let mut next_cores: HashMap<String, CpuRaw> = HashMap::new();

    for line in stat_lines {
        let Some((name, raw)) = parse_cpu_line(line) else {
            continue;
        };
        if name == "cpu" {
            total_now = Some(raw);
            continue;
        }
        let usage = usage_percent(previous.cores.get(&name).copied(), raw);
        next_cores.insert(name.clone(), raw);
        cores.push(CpuCore {
            name: name.trim_start_matches("cpu").to_string(),
            usage: round1(usage),
        });
    }

    let cpu_total = total_now
        .map(|raw| usage_percent(previous.total, raw))
        .unwrap_or(0.0);
    let total_delta = match (previous.total, total_now) {
        (Some(prev), Some(now)) => now.total.saturating_sub(prev.total),
        _ => 0,
    };
    if let Some(raw) = total_now {
        previous.total = Some(raw);
    }
    previous.cores = next_cores;

    let load: Vec<f64> = first(&sections, "LOAD")
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect();
    let uptime_secs = first(&sections, "UPTIME")
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;

    let mem = parse_meminfo(section(&sections, "MEM"));
    let mem_total_kb = mem.get("MemTotal").copied().unwrap_or(0);
    let mem_available_kb = mem.get("MemAvailable").copied().unwrap_or(0);
    let swap_total_kb = mem.get("SwapTotal").copied().unwrap_or(0);
    let swap_free_kb = mem.get("SwapFree").copied().unwrap_or(0);

    let (net_rx_total, net_tx_total) = parse_net(section(&sections, "NET"));
    let seconds = elapsed.as_secs_f64().max(0.001);
    let (net_rx_bps, net_tx_bps) = match (previous.net_rx, previous.net_tx) {
        (Some(prev_rx), Some(prev_tx)) => (
            net_rx_total.saturating_sub(prev_rx) as f64 / seconds,
            net_tx_total.saturating_sub(prev_tx) as f64 / seconds,
        ),
        _ => (0.0, 0.0),
    };
    previous.net_rx = Some(net_rx_total);
    previous.net_tx = Some(net_tx_total);

    let disk_line = first(&sections, "DISK");
    let (disk_total_kb, disk_used_kb) = if disk_line.trim().is_empty() {
        (
            previous.disk_total_kb.unwrap_or(0),
            previous.disk_used_kb.unwrap_or(0),
        )
    } else {
        let disk_fields: Vec<&str> = disk_line.split_whitespace().collect();
        let total = disk_fields
            .get(1)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let used = disk_fields
            .get(2)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        previous.disk_total_kb = Some(total);
        previous.disk_used_kb = Some(used);
        (total, used)
    };

    let (processes, pending) = if include_procs {
        (
            Vec::new(),
            stat_processes(
                section(&sections, "PROCS"),
                previous,
                total_delta,
                cores.len(),
            ),
        )
    } else {
        (previous.last_procs.clone(), Vec::new())
    };

    let snapshot = MetricsSnapshot {
        timestamp: Utc::now().timestamp(),
        hostname: first(&sections, "HOST"),
        kernel: first(&sections, "KERNEL"),
        uptime_secs,
        load1: load.first().copied().unwrap_or(0.0),
        load5: load.get(1).copied().unwrap_or(0.0),
        load15: load.get(2).copied().unwrap_or(0.0),
        cpu_total: round1(cpu_total),
        cores,
        mem_total_kb,
        mem_used_kb: mem_total_kb.saturating_sub(mem_available_kb),
        mem_available_kb,
        swap_total_kb,
        swap_used_kb: swap_total_kb.saturating_sub(swap_free_kb),
        net_rx_bps,
        net_tx_bps,
        disk_total_kb,
        disk_used_kb,
        processes,
    };

    Ok((snapshot, pending))
}

fn round1(value: f32) -> f32 {
    (value * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = r#"__HOST__
web-01
__KERNEL__
6.8.0
__UPTIME__
3600.42 100.0
__LOAD__
0.50 0.40 0.30 1/200 4242
__STAT__
cpu  100 0 100 800 0 0 0 0 0 0
cpu0 50 0 50 400 0 0 0 0 0 0
cpu1 50 0 50 400 0 0 0 0 0 0
__MEM__
MemTotal:       16000000 kB
MemAvailable:    8000000 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
__NET__
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 0 0 0 0 0 0 0 1000 0 0 0 0 0 0 0
  eth0: 2000 0 0 0 0 0 0 0 4000 0 0 0 0 0 0 0
__DISK__
/dev/sda1 100000 40000 60000 40% /
__PROCS__
101	1000	1	50	10	2048	nginx -g (daemon)
202	900	1	10	5	512	sshd: deploy
__HEAD__"#;

    const SECOND: &str = r#"__HOST__
web-01
__KERNEL__
6.8.0
__UPTIME__
3602.42 100.0
__LOAD__
0.60 0.45 0.35 1/200 4242
__STAT__
cpu  200 0 200 1200 0 0 0 0 0 0
cpu0 100 0 100 600 0 0 0 0 0 0
cpu1 100 0 100 600 0 0 0 0 0 0
__MEM__
MemTotal:       16000000 kB
MemAvailable:    7000000 kB
SwapTotal:       2000000 kB
SwapFree:        1400000 kB
__NET__
    lo: 3000 0 0 0 0 0 0 0 3000 0 0 0 0 0 0 0
  eth0: 4000 0 0 0 0 0 0 0 6000 0 0 0 0 0 0 0
__DISK__
/dev/sda1 100000 41000 59000 41% /
__PROCS__
101	1000	1	60	30	2048	nginx -g (daemon)
__HEAD__"#;

    fn users() -> HashMap<u32, String> {
        HashMap::from([(101, "root".to_string()), (202, "deploy".to_string())])
    }

    #[test]
    fn first_sample_has_no_rate() {
        let mut prev = PreviousSample::default();
        let (snap, pending) = parse_metrics(FIRST, &mut prev, Duration::ZERO, true).unwrap();
        assert_eq!(snap.hostname, "web-01");
        assert_eq!(snap.cpu_total, 0.0);
        assert_eq!(snap.cores.len(), 2);
        assert_eq!(snap.mem_used_kb, 8_000_000);
        assert_eq!(snap.swap_used_kb, 500_000);
        assert_eq!(snap.net_rx_bps, 0.0);
        assert_eq!(snap.disk_total_kb, 100_000);
        assert!(snap.processes.is_empty());
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].comm, "nginx -g (daemon)");
        assert_eq!(pending[0].cpu, 0.0);
    }

    #[test]
    fn second_sample_computes_cpu_and_network_rates() {
        let mut prev = PreviousSample::default();
        parse_metrics(FIRST, &mut prev, Duration::ZERO, true).unwrap();
        let (snap, pending) =
            parse_metrics(SECOND, &mut prev, Duration::from_secs(2), true).unwrap();

        assert_eq!(snap.cpu_total, 33.3);
        assert_eq!(snap.net_rx_bps, 1000.0);
        assert_eq!(snap.net_tx_bps, 1000.0);
        assert_eq!(snap.mem_used_kb, 9_000_000);
        assert_eq!(snap.swap_used_kb, 600_000);
        assert_eq!(snap.disk_used_kb, 41_000);
        assert_eq!(pending[0].cpu, 10.0);

        let procs = build_processes(
            &pending,
            &users(),
            4096,
            snap.mem_total_kb,
            snap.uptime_secs,
            100,
        );
        assert_eq!(procs[0].user, "root");
        assert_eq!(procs[0].ppid, 1);
        assert_eq!(procs[0].etimes, 3592);
        assert_eq!(procs[0].rss_kb, 8192);
        assert!((procs[0].mem - 0.0512).abs() < 0.001);
    }

    #[test]
    fn pid_reuse_resets_the_delta() {
        let mut prev = PreviousSample::default();
        parse_metrics(FIRST, &mut prev, Duration::ZERO, true).unwrap();
        let reused = r#"__STAT__
cpu  200 0 200 1200 0 0 0 0 0 0
cpu0 100 0 100 600 0 0 0 0 0 0
cpu1 100 0 100 600 0 0 0 0 0 0
__PROCS__
101	2000	1	90	30	2048	nginx -g (daemon)
__HEAD__"#;
        let (_, pending) = parse_metrics(reused, &mut prev, Duration::from_secs(2), true).unwrap();
        assert_eq!(pending[0].cpu, 0.0);
    }

    #[test]
    fn skipped_process_tick_reuses_the_cache() {
        let mut prev = PreviousSample::default();
        let (_, pending) = parse_metrics(FIRST, &mut prev, Duration::ZERO, true).unwrap();
        prev.last_procs = build_processes(&pending, &users(), 4096, 16_000_000, 3600, 100);
        let without_procs = r#"__STAT__
cpu  200 0 200 1200 0 0 0 0 0 0
cpu0 100 0 100 600 0 0 0 0 0 0
cpu1 100 0 100 600 0 0 0 0 0 0
__HEAD__"#;
        let (snap, fresh) =
            parse_metrics(without_procs, &mut prev, Duration::from_secs(2), false).unwrap();
        assert!(fresh.is_empty());
        assert_eq!(snap.processes.len(), 2);
        assert_eq!(snap.processes[0].command, "nginx -g (daemon)");
        assert_eq!(snap.cpu_total, 33.3);
        assert_eq!(snap.disk_total_kb, 100_000);
        assert_eq!(snap.disk_used_kb, 40_000);
    }

    #[test]
    fn busy_cpu_is_computed_from_deltas() {
        let mut prev = PreviousSample::default();
        parse_metrics(FIRST, &mut prev, Duration::ZERO, true).unwrap();
        let busy = r#"__STAT__
cpu  300 0 300 800 0 0 0 0 0 0
cpu0 150 0 150 400 0 0 0 0 0 0
cpu1 150 0 150 400 0 0 0 0 0 0
__HEAD__"#;
        let (snap, _) = parse_metrics(busy, &mut prev, Duration::from_secs(1), false).unwrap();
        assert_eq!(snap.cpu_total, 100.0);
    }

    #[test]
    fn parses_meminfo_units() {
        let values = parse_meminfo(&["MemTotal: 123 kB".to_string()]);
        assert_eq!(values.get("MemTotal"), Some(&123));
    }
}
