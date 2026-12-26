//! Disk and inode usage (#249).
//!
//! Every poll, `statfs` each configured path and raise one `host_check` event
//! when bytes or inodes cross the threshold, one recovery event once usage
//! drops 5 points below it. Paths on the same device are checked once.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

use nix::sys::statfs::{FsType, CRAMFS_MAGIC, ISOFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC};
use ravn_core::{Event, HostCheckPayload, Message, Severity};
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

use super::{host_check_event, Latch};

/// Points below the threshold a high filesystem must drop to recover.
const HYSTERESIS: f64 = 5.0;

pub struct DiskTap {
    pub agent_id: Uuid,
    pub host: String,
    pub paths: Vec<PathBuf>,
    pub threshold_percent: u8,
    pub poll_interval: Duration,
}

impl DiskTap {
    pub async fn run(&self, tx: Sender<Message>) {
        let mut latch = Latch::new(1, false);
        let mut ticker = tokio::time::interval(self.poll_interval);
        loop {
            ticker.tick().await;
            for event in self.poll(&mut latch) {
                if tx.send(Message::new(event)).await.is_err() {
                    return;
                }
            }
        }
    }

    /// One pass over the configured paths; the events that are due.
    fn poll(&self, latch: &mut Latch<bool>) -> Vec<Event> {
        let mut events = Vec::new();
        let mut devices = HashSet::new();
        for path in &self.paths {
            let dev = match std::fs::metadata(path) {
                Ok(meta) => meta.dev(),
                Err(error) => {
                    tracing::debug!(path = %path.display(), %error, "disk tap: path skipped");
                    continue;
                }
            };
            if !devices.insert(dev) {
                continue;
            }
            let st = match nix::sys::statfs::statfs(path.as_path()) {
                Ok(st) => st,
                Err(error) => {
                    tracing::debug!(path = %path.display(), %error, "disk tap: statfs failed");
                    continue;
                }
            };
            if read_only_image(
                st.filesystem_type(),
                st.blocks_free(),
                st.blocks_available(),
            ) {
                tracing::debug!(path = %path.display(), "disk tap: read-only image filesystem skipped");
                continue;
            }
            let (bytes, inodes) = usage(
                st.blocks(),
                st.blocks_free(),
                st.blocks_available(),
                st.files(),
                st.files_free(),
            );
            let target = path.display().to_string();
            for (check, pct) in [("disk", Some(bytes)), ("inodes", inodes)] {
                let Some(pct) = pct else { continue };
                let key = format!("{check}:{target}");
                let is_high = high(pct, self.threshold_percent, latch.reported(&key));
                if let Some(is_high) = latch.observe(&key, is_high) {
                    events.push(self.event(check, &target, pct, is_high));
                }
            }
        }
        events
    }

    fn event(&self, check: &str, target: &str, pct: f64, is_high: bool) -> Event {
        let what = if check == "disk" { "disk" } else { "inode" };
        let t = self.threshold_percent;
        let (severity, title) = if is_high {
            (
                Severity::Error,
                format!("{what} usage high: {target} {pct:.1}% (threshold {t}%)"),
            )
        } else {
            (
                Severity::Info,
                format!("{what} usage back to normal: {target} {pct:.1}%"),
            )
        };
        host_check_event(
            self.agent_id,
            &self.host,
            severity,
            title,
            HostCheckPayload {
                check: check.to_string(),
                target: target.to_string(),
                recovered: !is_high,
                detail: format!("{pct:.1}% used (threshold {t}%)"),
                value: Some(pct),
                extra: Default::default(),
            },
        )
    }
}

/// (bytes percent, inode percent) as `df` computes them; inodes are `None`
/// when the filesystem reports no inode count (`files == 0`, e.g. btrfs).
pub(super) fn usage(
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
) -> (f64, Option<f64>) {
    let used = blocks.saturating_sub(bfree);
    let denom = used.saturating_add(bavail);
    // An empty or pseudo filesystem must not give NaN, which never compares `>=`.
    let bytes = if denom == 0 {
        0.0
    } else {
        used as f64 * 100.0 / denom as f64
    };
    let inodes = (files > 0).then(|| files.saturating_sub(ffree) as f64 * 100.0 / files as f64);
    (bytes, inodes)
}

/// A read-only image filesystem (squashfs, erofs, iso9660, cramfs, or an overlay
/// with no writable upper such as composefs) reports no free blocks at all; it
/// cannot fill, so it must not read as 100% used. The sandbox mounts every path
/// read-only, so `ST_RDONLY` cannot tell these apart.
fn read_only_image(fs_type: FsType, bfree: u64, bavail: u64) -> bool {
    const SQUASHFS_MAGIC: FsType = FsType(0x7371_7368 as _);
    const EROFS_SUPER_MAGIC_V1: FsType = FsType(0xE0F5_E1E2_u32 as _);
    bfree == 0
        && bavail == 0
        && [
            SQUASHFS_MAGIC,
            EROFS_SUPER_MAGIC_V1,
            ISOFS_SUPER_MAGIC,
            CRAMFS_MAGIC,
            OVERLAYFS_SUPER_MAGIC,
        ]
        .contains(&fs_type)
}

/// High at or above the threshold; once high, stays high until `threshold - 5`.
fn high(pct: f64, threshold: u8, was_high: bool) -> bool {
    let t = f64::from(threshold);
    pct >= t || (was_high && pct >= t - HYSTERESIS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_uses_bavail_like_df() {
        // 100 blocks, 20 free, 10 available to unprivileged writers.
        let (bytes, inodes) = usage(100, 20, 10, 1000, 250);
        assert!((bytes - 80.0 / 90.0 * 100.0).abs() < 1e-9);
        assert_eq!(inodes, Some(75.0));
    }

    #[test]
    fn usage_skips_inodes_and_never_nans() {
        assert_eq!(usage(0, 0, 0, 0, 0), (0.0, None));
        // bfree above blocks (a racing or odd fs) saturates instead of wrapping.
        assert_eq!(usage(10, 20, 0, 0, 0).0, 0.0);
    }

    #[test]
    fn read_only_images_are_skipped_but_full_writable_filesystems_are_not() {
        const EXT4: FsType = FsType(0xEF53 as _);
        const XFS: FsType = FsType(0x5846_5342 as _);
        assert!(read_only_image(FsType(0x7371_7368 as _), 0, 0)); // squashfs
        assert!(read_only_image(FsType(0xE0F5_E1E2_u32 as _), 0, 0)); // erofs
        assert!(read_only_image(OVERLAYFS_SUPER_MAGIC, 0, 0)); // composefs
                                                               // An overlay with a writable upper reports the upper's free space.
        assert!(!read_only_image(OVERLAYFS_SUPER_MAGIC, 10, 5));
        // A genuinely full writable filesystem still alerts.
        assert!(!read_only_image(EXT4, 0, 0));
        assert!(!read_only_image(XFS, 0, 0));
    }

    #[test]
    fn high_has_hysteresis() {
        assert!(!high(89.9, 90, false));
        assert!(high(90.0, 90, false));
        assert!(high(85.0, 90, true));
        assert!(!high(84.9, 90, true));
        assert!(!high(85.0, 90, false));
    }

    #[test]
    fn raise_once_hold_and_recover_below_threshold_minus_five() {
        let mut latch = Latch::new(1, false);
        let mut out = Vec::new();
        for pct in [50.0, 91.0, 95.0, 88.0, 86.0, 84.0, 84.0] {
            let h = high(pct, 90, latch.reported("disk:/"));
            out.push(latch.observe("disk:/", h));
        }
        assert_eq!(out, [None, Some(true), None, None, None, Some(false), None]);
    }

    #[test]
    fn same_device_is_checked_once_and_missing_paths_are_skipped() {
        let dir = std::env::temp_dir().join(format!("ravn-disk-{}", Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        // Threshold 0%: every filesystem, even an empty tmpfs, is "high", so each checked device raises.
        let tap = DiskTap {
            agent_id: Uuid::nil(),
            host: "h".into(),
            paths: vec![dir.clone(), dir.join("sub"), dir.join("missing")],
            threshold_percent: 0,
            poll_interval: Duration::from_secs(60),
        };
        let mut latch = Latch::new(1, false);
        let titles: Vec<String> = tap.poll(&mut latch).into_iter().map(|e| e.title).collect();
        // Still high on the next poll: nothing new.
        let again = tap.poll(&mut latch);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(again.is_empty(), "{again:?}");
        let disk: Vec<_> = titles.iter().filter(|t| t.starts_with("disk ")).collect();
        assert_eq!(disk.len(), 1, "{titles:?}");
        assert!(
            disk[0].contains(&format!("{} ", dir.display())),
            "{titles:?}"
        );
        assert!(!titles.iter().any(|t| t.contains("missing")), "{titles:?}");
    }

    #[test]
    fn disk_usage_matches_df() {
        let st = nix::sys::statfs::statfs("/").unwrap();
        let (bytes, _) = usage(
            st.blocks(),
            st.blocks_free(),
            st.blocks_available(),
            st.files(),
            st.files_free(),
        );
        let out = std::process::Command::new("df")
            .args(["--output=pcent", "/"])
            .output()
            .expect("df");
        let text = String::from_utf8_lossy(&out.stdout);
        let df: f64 = text
            .lines()
            .nth(1)
            .and_then(|l| l.trim().trim_end_matches('%').parse().ok())
            .expect("df percent");
        assert!((bytes - df).abs() <= 1.0, "ours {bytes:.2}, df {df}");
    }
}
