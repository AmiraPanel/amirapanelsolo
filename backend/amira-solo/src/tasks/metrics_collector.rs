//! System metrics collector -- reads /proc for CPU, RAM, disk, network stats.
//!
//! Runs as an infinite loop, collecting metrics every N seconds (default 5s)
//! and batch-inserting them into the `server_metrics` table.

use std::ffi::CString;
use std::time::Duration;

use sqlx::PgPool;

/// Previous readings for delta calculations (CPU and network are cumulative).
struct PreviousReading {
    cpu_total: u64,
    cpu_idle: u64,
    net_rx_bytes: u64,
    net_tx_bytes: u64,
    disk_read_sectors: u64,
    disk_write_sectors: u64,
    timestamp: std::time::Instant,
}

/// Main collector loop -- runs forever, collecting metrics at the given interval.
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Metrics collector started");

    let mut prev: Option<PreviousReading> = None;

    loop {
        match collect_and_store(&db, &mut prev).await {
            Ok(count) => tracing::debug!(count, "Metrics recorded"),
            Err(e) => tracing::error!(error = %e, "Metrics collection failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

async fn collect_and_store(
    db: &PgPool,
    prev: &mut Option<PreviousReading>,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let now = std::time::Instant::now();

    // Read all /proc data
    let cpu = read_cpu_stats().await?;
    let mem = read_mem_info().await?;
    let disk_usage = read_disk_usage()?;
    let load = read_load_avg().await?;
    let net = read_net_stats().await?;
    let disk_io = read_disk_io().await?;

    let mut metrics: Vec<(&str, f64)> = Vec::new();

    // RAM usage percentage
    let ram_pct = if mem.total > 0 {
        ((mem.total - mem.available) as f64 / mem.total as f64) * 100.0
    } else {
        0.0
    };
    metrics.push(("ram_usage_pct", ram_pct));

    // Disk usage percentage
    metrics.push(("disk_usage_pct", disk_usage));

    // Load average (1-minute)
    metrics.push(("load_avg", load));

    // Delta-based metrics (CPU, network, disk I/O) -- require a previous reading
    if let Some(p) = prev.as_ref() {
        let elapsed = now.duration_since(p.timestamp).as_secs_f64();
        if elapsed > 0.0 {
            // CPU usage
            let total_diff = cpu.total.saturating_sub(p.cpu_total);
            let idle_diff = cpu.idle.saturating_sub(p.cpu_idle);
            let cpu_pct = if total_diff > 0 {
                ((total_diff - idle_diff) as f64 / total_diff as f64) * 100.0
            } else {
                0.0
            };
            metrics.push(("cpu_usage_pct", cpu_pct));

            // Network KB/s
            let rx_kbs = (net.rx_bytes.saturating_sub(p.net_rx_bytes)) as f64 / 1024.0 / elapsed;
            let tx_kbs = (net.tx_bytes.saturating_sub(p.net_tx_bytes)) as f64 / 1024.0 / elapsed;
            metrics.push(("net_rx_kbs", rx_kbs));
            metrics.push(("net_tx_kbs", tx_kbs));

            // Disk I/O KB/s (sectors are 512 bytes)
            let read_kbs = (disk_io.read_sectors.saturating_sub(p.disk_read_sectors)) as f64
                * 512.0
                / 1024.0
                / elapsed;
            let write_kbs = (disk_io.write_sectors.saturating_sub(p.disk_write_sectors)) as f64
                * 512.0
                / 1024.0
                / elapsed;
            metrics.push(("disk_io_read_kbs", read_kbs));
            metrics.push(("disk_io_write_kbs", write_kbs));
        }
    }

    // Update previous reading for next iteration
    *prev = Some(PreviousReading {
        cpu_total: cpu.total,
        cpu_idle: cpu.idle,
        net_rx_bytes: net.rx_bytes,
        net_tx_bytes: net.tx_bytes,
        disk_read_sectors: disk_io.read_sectors,
        disk_write_sectors: disk_io.write_sectors,
        timestamp: now,
    });

    if metrics.is_empty() {
        return Ok(0);
    }

    // Batch insert all metrics in a single statement
    let count = metrics.len();
    let mut query =
        String::from("INSERT INTO server_metrics (metric_type, value, recorded_at) VALUES ");
    let mut params_idx = 1u32;
    for (i, _) in metrics.iter().enumerate() {
        if i > 0 {
            query.push_str(", ");
        }
        query.push_str(&format!("(${}, ${}, NOW())", params_idx, params_idx + 1));
        params_idx += 2;
    }

    let mut q = sqlx::query(&query);
    for (metric_type, value) in &metrics {
        q = q.bind(*metric_type).bind(*value);
    }
    q.execute(db).await?;

    Ok(count)
}

// -- /proc readers -----------------------------------------------------------

struct CpuStats {
    total: u64,
    idle: u64,
}

async fn read_cpu_stats() -> Result<CpuStats, Box<dyn std::error::Error + Send + Sync>> {
    let content = tokio::fs::read_to_string("/proc/stat").await?;
    let line = content.lines().next().ok_or("empty /proc/stat")?;
    let parts: Vec<u64> = line
        .split_whitespace()
        .skip(1) // skip "cpu"
        .filter_map(|s| s.parse().ok())
        .collect();
    if parts.len() < 4 {
        return Err("unexpected /proc/stat format".into());
    }
    let total: u64 = parts.iter().sum();
    let idle = parts[3]; // idle is the 4th field
    Ok(CpuStats { total, idle })
}

struct MemInfo {
    total: u64,
    available: u64,
}

async fn read_mem_info() -> Result<MemInfo, Box<dyn std::error::Error + Send + Sync>> {
    let content = tokio::fs::read_to_string("/proc/meminfo").await?;
    let mut total = 0u64;
    let mut available = 0u64;
    for line in content.lines() {
        if line.starts_with("MemTotal:") {
            total = parse_meminfo_kb(line);
        } else if line.starts_with("MemAvailable:") {
            available = parse_meminfo_kb(line);
        }
    }
    Ok(MemInfo { total, available })
}

fn parse_meminfo_kb(line: &str) -> u64 {
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// Read disk usage percentage for the root filesystem via `statvfs(2)`.
fn read_disk_usage() -> Result<f64, Box<dyn std::error::Error + Send + Sync>> {
    let stat = statvfs_root("/")?;
    let used = stat.total_blocks - stat.free_blocks;
    let pct = if stat.total_blocks > 0 {
        (used as f64 / stat.total_blocks as f64) * 100.0
    } else {
        0.0
    };
    Ok(pct)
}

struct StatVfsResult {
    total_blocks: u64,
    free_blocks: u64,
}

fn statvfs_root(path: &str) -> Result<StatVfsResult, Box<dyn std::error::Error + Send + Sync>> {
    let c_path = CString::new(path)?;
    // SAFETY: `libc::statvfs` is a standard POSIX syscall. We pass a valid
    // null-terminated path and a zeroed struct. The kernel writes into `stat`
    // and the return value is checked before use.
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return Err(format!("statvfs failed for {path}").into());
        }
        Ok(StatVfsResult {
            total_blocks: stat.f_blocks,
            free_blocks: stat.f_bfree,
        })
    }
}

async fn read_load_avg() -> Result<f64, Box<dyn std::error::Error + Send + Sync>> {
    let content = tokio::fs::read_to_string("/proc/loadavg").await?;
    let load1 = content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    Ok(load1)
}

struct NetStats {
    rx_bytes: u64,
    tx_bytes: u64,
}

async fn read_net_stats() -> Result<NetStats, Box<dyn std::error::Error + Send + Sync>> {
    let content = tokio::fs::read_to_string("/proc/net/dev").await?;
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for line in content.lines().skip(2) {
        let line = line.trim();
        if line.starts_with("lo:") {
            continue; // skip loopback
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 10 {
            if let Ok(rx) = parts[1].parse::<u64>() {
                rx_total += rx;
            }
            if let Ok(tx) = parts[9].parse::<u64>() {
                tx_total += tx;
            }
        }
    }
    Ok(NetStats {
        rx_bytes: rx_total,
        tx_bytes: tx_total,
    })
}

struct DiskIo {
    read_sectors: u64,
    write_sectors: u64,
}

async fn read_disk_io() -> Result<DiskIo, Box<dyn std::error::Error + Send + Sync>> {
    let content = tokio::fs::read_to_string("/proc/diskstats").await?;
    let mut read_total = 0u64;
    let mut write_total = 0u64;
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 14 {
            continue;
        }
        let name = parts[2];
        // Only count base disk devices, not partitions.
        // sd[a-z] (3 chars), vd[a-z] (3 chars), nvme*n* (no 'p' suffix)
        let is_base = (name.starts_with("sd") && name.len() == 3)
            || (name.starts_with("vd") && name.len() == 3)
            || (name.starts_with("nvme") && !name.contains('p'));
        if is_base {
            if let Ok(r) = parts[5].parse::<u64>() {
                read_total += r;
            }
            if let Ok(w) = parts[9].parse::<u64>() {
                write_total += w;
            }
        }
    }
    Ok(DiskIo {
        read_sectors: read_total,
        write_sectors: write_total,
    })
}
