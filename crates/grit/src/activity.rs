use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use tokio::sync::Semaphore;

use crate::model::RepoRecord;
use crate::server::AppState;
use crate::store::{Store, StoreError};

const MAX_CONCURRENT_ACTIVITY_SYNCS: usize = 2;
const COMMIT_PAGE_SIZE: u32 = 100;

pub const HOUR_SECONDS: i64 = 3_600;
const DAY_SECONDS: i64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActivitySyncMode {
    Incremental,
    Recompute,
}

#[derive(Clone)]
struct ActivityEntry {
    pending: Option<ActivitySyncMode>,
}

#[derive(Clone)]
pub struct ActivityQueue {
    entries: Arc<Mutex<HashMap<i64, ActivityEntry>>>,
    slots: Arc<Semaphore>,
}

impl Default for ActivityQueue {
    fn default() -> Self {
        Self::new(MAX_CONCURRENT_ACTIVITY_SYNCS)
    }
}

impl ActivityQueue {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            slots: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn enqueue(&self, state: &AppState, repo: RepoRecord, mode: ActivitySyncMode) {
        let spawn = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            match entries.get_mut(&repo.id) {
                Some(entry) => {
                    entry.pending = Some(match entry.pending {
                        Some(existing) => existing.max(mode),
                        None => mode,
                    });
                    false
                }
                None => {
                    entries.insert(repo.id, ActivityEntry { pending: None });
                    true
                }
            }
        };
        if !spawn {
            return;
        }
        let state = state.clone();
        let queue = self.clone();
        tokio::spawn(async move {
            let mut current = mode;
            loop {
                let Some(_slot) = queue.slots.clone().acquire_owned().await.ok() else {
                    queue.finish(repo.id);
                    return;
                };
                sync_repository(&state, &repo, current).await;
                drop(_slot);
                let next = {
                    let mut entries = queue
                        .entries
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    match entries.get_mut(&repo.id) {
                        Some(entry) => entry.pending.take(),
                        None => None,
                    }
                };
                match next {
                    Some(next) => current = next,
                    None => {
                        queue.finish(repo.id);
                        return;
                    }
                }
            }
        });
    }

    fn finish(&self, repo_id: i64) {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .remove(&repo_id);
    }
}

/// Enqueue a repository activity refresh when the repository has never been
/// backfilled or when a push explicitly asked for a reconciliation.
pub fn ensure_activity_backfilled(state: &AppState, repo: &RepoRecord) {
    let synced = state
        .store
        .repo_activity_synced_at(repo.id)
        .ok()
        .flatten()
        .is_some();
    let contributors_synced = state
        .store
        .repo_activity_contributors_synced_at(repo.id)
        .ok()
        .flatten()
        .is_some();
    if synced && contributors_synced {
        return;
    }
    state
        .activity
        .enqueue(state, repo.clone(), ActivitySyncMode::Recompute);
}

pub fn enqueue_push_activity(state: &AppState, repo: &RepoRecord, force_or_delete: bool) {
    let retain = state.gitops.retain_force_pushed_activity().unwrap_or(false);
    let mode = if force_or_delete && !retain {
        ActivitySyncMode::Recompute
    } else {
        ActivitySyncMode::Incremental
    };
    state.activity.enqueue(state, repo.clone(), mode);
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

async fn sync_repository(state: &AppState, repo: &RepoRecord, mode: ActivitySyncMode) {
    let synced_at = match state.store.repo_activity_synced_at(repo.id) {
        Ok(synced_at) => synced_at,
        Err(error) => {
            tracing::warn!(%error, repo = %repo.path(), "failed to read activity sync state");
            None
        }
    };
    let contributors_synced_at = match state.store.repo_activity_contributors_synced_at(repo.id) {
        Ok(synced_at) => synced_at,
        Err(error) => {
            tracing::warn!(%error, repo = %repo.path(), "failed to read contributor sync state");
            None
        }
    };
    let full = mode == ActivitySyncMode::Recompute
        || synced_at.is_none()
        || contributors_synced_at.is_none();
    let refs = match state.backend.list_refs(&repo.storage_key).await {
        Ok(refs) => refs,
        Err(error) => {
            tracing::warn!(%error, repo = %repo.path(), "failed to list refs for activity sync");
            return;
        }
    };
    let last_pushed = refs
        .refs
        .iter()
        .filter_map(|reference| reference.updated_at)
        .max();
    let known = if full {
        HashSet::new()
    } else {
        state.store.repo_commit_ids(repo.id).unwrap_or_default()
    };
    let now = unix_now();
    let mut commits = HashMap::<String, (i64, String)>::new();
    let heads = refs
        .refs
        .iter()
        .filter(|reference| reference.name.starts_with("refs/heads/"))
        .collect::<Vec<_>>();
    for reference in heads {
        let mut page_token: Option<String> = None;
        loop {
            let page = match state
                .backend
                .list_commits(
                    &repo.storage_key,
                    &reference.name,
                    COMMIT_PAGE_SIZE,
                    None,
                    page_token.as_deref(),
                )
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    tracing::warn!(%error, repo = %repo.path(), refname = %reference.name, "failed to list commits for activity sync");
                    break;
                }
            };
            let mut reached_known = false;
            for commit in page.commits {
                if !full && known.contains(&commit.id) {
                    reached_known = true;
                    break;
                }
                let timestamp = commit
                    .committer
                    .timestamp
                    .or(commit.author.timestamp)
                    .unwrap_or(now);
                let author_name = commit.author.name.trim().to_string();
                commits.entry(commit.id).or_insert((timestamp, author_name));
            }
            if reached_known || page.next_page_token.is_empty() {
                break;
            }
            page_token = Some(page.next_page_token);
        }
    }
    let rows = commits
        .into_iter()
        .map(|(commit_id, (committed_at, author_name))| (commit_id, committed_at, author_name))
        .collect::<Vec<_>>();
    let last_pushed = last_pushed.or_else(|| rows.iter().map(|(_, timestamp, _)| *timestamp).max());
    let result = if full {
        state
            .store
            .replace_repo_activity(repo.id, &rows, last_pushed, now)
    } else {
        state
            .store
            .insert_repo_activity(repo.id, &rows, last_pushed, now)
    };
    if let Err(error) = result {
        tracing::warn!(%error, repo = %repo.path(), "failed to store repository activity");
    }
}

const SPAN_BOUNDARIES: [i64; 7] = [
    DAY_SECONDS,
    3 * DAY_SECONDS,
    7 * DAY_SECONDS,
    30 * DAY_SECONDS,
    90 * DAY_SECONDS,
    180 * DAY_SECONDS,
    365 * DAY_SECONDS,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityWindow {
    pub start: i64,
    pub end: i64,
    pub now: i64,
    pub span_seconds: i64,
    pub rolling: bool,
}

impl ActivityWindow {
    pub fn for_oldest(oldest: Option<i64>, now: i64) -> Self {
        let oldest = oldest.unwrap_or(now - DAY_SECONDS).min(now);
        let age = (now - oldest).max(0);
        let Some(span) = SPAN_BOUNDARIES.iter().copied().find(|span| age <= *span) else {
            return Self {
                start: now - 365 * DAY_SECONDS,
                end: now,
                now,
                span_seconds: 365 * DAY_SECONDS,
                rolling: true,
            };
        };
        Self {
            start: oldest,
            end: oldest + span,
            now,
            span_seconds: span,
            rolling: false,
        }
    }

    pub fn label(&self) -> &'static str {
        match self.span_seconds {
            s if s <= DAY_SECONDS => "24 hours",
            s if s <= 3 * DAY_SECONDS => "3 days",
            s if s <= 7 * DAY_SECONDS => "7 days",
            s if s <= 30 * DAY_SECONDS => "30 days",
            s if s <= 90 * DAY_SECONDS => "90 days",
            s if s <= 180 * DAY_SECONDS => "180 days",
            _ => "1 year",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self.span_seconds {
            s if s <= DAY_SECONDS => "1d",
            s if s <= 3 * DAY_SECONDS => "3d",
            s if s <= 7 * DAY_SECONDS => "7d",
            s if s <= 30 * DAY_SECONDS => "30d",
            s if s <= 90 * DAY_SECONDS => "90d",
            s if s <= 180 * DAY_SECONDS => "180d",
            _ => "1y",
        }
    }

    pub fn bucket_seconds(&self) -> i64 {
        match self.span_seconds {
            s if s <= DAY_SECONDS => HOUR_SECONDS,
            s if s <= 3 * DAY_SECONDS => 3 * HOUR_SECONDS,
            s if s <= 7 * DAY_SECONDS => 6 * HOUR_SECONDS,
            s if s <= 30 * DAY_SECONDS => DAY_SECONDS,
            s if s <= 90 * DAY_SECONDS => 3 * DAY_SECONDS,
            s if s <= 180 * DAY_SECONDS => 6 * DAY_SECONDS,
            _ => 7 * DAY_SECONDS,
        }
    }

    pub fn bucket_count(&self) -> usize {
        let bucket = self.bucket_seconds();
        ((self.span_seconds + bucket - 1) / bucket).max(1) as usize
    }

    pub fn visible_bucket_count(&self) -> usize {
        if self.rolling {
            return self.bucket_count();
        }
        let elapsed = (self.now - self.start).max(0);
        let bucket = self.bucket_seconds();
        let visible = ((elapsed + bucket - 1) / bucket).max(1) as usize;
        visible.min(self.bucket_count())
    }

    pub fn uses_daily_aggregate(&self) -> bool {
        self.span_seconds > 7 * DAY_SECONDS
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActivityGraph {
    pub window: ActivityWindow,
    pub buckets: Vec<u64>,
    pub total: u64,
    pub oldest_commit_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityCalendarDay {
    pub day: i64,
    pub count: u64,
    pub repos: Vec<(i64, u64)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActivityCalendar {
    pub start_day: i64,
    pub end_day: i64,
    pub leading_cells: usize,
    pub weeks: usize,
    pub days: Vec<ActivityCalendarDay>,
    pub total: u64,
    pub max: u64,
}

pub fn org_activity_calendar(
    store: &Store,
    repo_ids: &[i64],
    now: i64,
) -> Result<ActivityCalendar, StoreError> {
    let end_day = now.div_euclid(DAY_SECONDS);
    let start_day = end_day - 364;
    // Epoch day 0 was a Thursday, so Sunday is offset 4.
    let leading_cells = (start_day + 4).rem_euclid(7) as usize;
    let weeks = (leading_cells + 365).div_ceil(7);
    let mut counts = HashMap::<i64, u64>::new();
    let mut repo_counts = HashMap::<i64, BTreeMap<i64, u64>>::new();
    for repo_id in repo_ids {
        for (day, commits) in store.activity_daily_between(&[*repo_id], start_day, end_day)? {
            if commits > 0 {
                let count = commits as u64;
                *counts.entry(day).or_default() += count;
                *repo_counts
                    .entry(day)
                    .or_default()
                    .entry(*repo_id)
                    .or_default() += count;
            }
        }
    }
    let mut days = Vec::new();
    let mut total = 0u64;
    let mut max = 0u64;
    for day in start_day..=end_day {
        let count = counts.get(&day).copied().unwrap_or(0);
        total = total.saturating_add(count);
        max = max.max(count);
        let repos = repo_counts
            .get(&day)
            .map(|by_repo| {
                by_repo
                    .iter()
                    .map(|(repo_id, count)| (*repo_id, *count))
                    .collect()
            })
            .unwrap_or_default();
        days.push(ActivityCalendarDay { day, count, repos });
    }
    Ok(ActivityCalendar {
        start_day,
        end_day,
        leading_cells,
        weeks,
        days,
        total,
        max,
    })
}

pub fn repo_activity_graph(
    store: &Store,
    repo_id: i64,
    now: i64,
) -> Result<ActivityGraph, StoreError> {
    aggregate_activity_graph(store, &[repo_id], now)
}

pub fn org_activity_graph(
    store: &Store,
    repo_ids: &[i64],
    now: i64,
) -> Result<ActivityGraph, StoreError> {
    aggregate_activity_graph(store, repo_ids, now)
}

fn aggregate_activity_graph(
    store: &Store,
    repo_ids: &[i64],
    now: i64,
) -> Result<ActivityGraph, StoreError> {
    let oldest_commit_at = if repo_ids.is_empty() {
        None
    } else {
        store.activity_oldest_commit(repo_ids)?
    };
    let window = ActivityWindow::for_oldest(oldest_commit_at, now);
    let mut buckets = vec![0u64; window.bucket_count()];
    if repo_ids.is_empty() {
        return Ok(ActivityGraph {
            window,
            buckets,
            total: 0,
            oldest_commit_at,
        });
    }
    let bucket_seconds = window.bucket_seconds();
    if window.uses_daily_aggregate() {
        let start_day = window.start.div_euclid(DAY_SECONDS);
        let end_day = window.now.div_euclid(DAY_SECONDS);
        for (day, count) in store.activity_daily_between(repo_ids, start_day, end_day)? {
            let midpoint = day * DAY_SECONDS + DAY_SECONDS / 2;
            let index = ((midpoint - window.start).div_euclid(bucket_seconds))
                .clamp(0, buckets.len() as i64 - 1) as usize;
            buckets[index] = buckets[index].saturating_add(count.max(0) as u64);
        }
    } else {
        for timestamp in store.activity_timestamps_between(repo_ids, window.start, window.now)? {
            let index = ((timestamp - window.start).div_euclid(bucket_seconds))
                .clamp(0, buckets.len() as i64 - 1) as usize;
            buckets[index] = buckets[index].saturating_add(1);
        }
    }
    let total = buckets.iter().sum();
    Ok(ActivityGraph {
        window,
        buckets,
        total,
        oldest_commit_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_window_rounds_up_to_boundaries() {
        let now = 1_800_000_000;
        let window = ActivityWindow::for_oldest(Some(now - 12 * HOUR_SECONDS), now);
        assert_eq!(window.span_seconds, DAY_SECONDS);
        assert!(!window.rolling);
        assert_eq!(window.end - window.start, DAY_SECONDS);

        let window = ActivityWindow::for_oldest(Some(now - 2 * DAY_SECONDS), now);
        assert_eq!(window.span_seconds, 3 * DAY_SECONDS);
        assert!(window.visible_bucket_count() < window.bucket_count());

        let window = ActivityWindow::for_oldest(Some(now - 400 * DAY_SECONDS), now);
        assert_eq!(window.span_seconds, 365 * DAY_SECONDS);
        assert!(window.rolling);
        assert_eq!(window.end, now);
    }

    #[test]
    fn activity_window_bucket_shapes() {
        let now = 1_800_000_000;
        assert_eq!(
            ActivityWindow::for_oldest(Some(now - HOUR_SECONDS), now).bucket_count(),
            24
        );
        let week = ActivityWindow::for_oldest(Some(now - 5 * DAY_SECONDS), now);
        assert_eq!(week.span_seconds, 7 * DAY_SECONDS);
        assert_eq!(week.visible_bucket_count(), 20);
        assert!(!week.uses_daily_aggregate());
        assert!(
            ActivityWindow::for_oldest(Some(now - 20 * DAY_SECONDS), now).uses_daily_aggregate()
        );
        assert_eq!(week.short_label(), "7d");
    }

    #[test]
    fn activity_calendar_covers_rolling_year_with_week_alignment() {
        let now = 1_800_000_000;
        let store = Store::open_in_memory().expect("open in-memory store");
        let calendar = org_activity_calendar(&store, &[], now).expect("build calendar");
        assert_eq!(calendar.days.len(), 365);
        assert!(calendar.leading_cells <= 6);
        assert_eq!(calendar.weeks, 53);
        assert_eq!(
            calendar.days.first().map(|day| day.day),
            Some(calendar.start_day)
        );
        assert_eq!(
            calendar.days.last().map(|day| day.day),
            Some(calendar.end_day)
        );
        assert_eq!(calendar.total, 0);
        assert_eq!(calendar.max, 0);
    }

    #[test]
    fn activity_calendar_includes_per_repo_daily_counts() {
        use crate::model::VisibilityPreset;

        let now: i64 = 1_800_000_000;
        let day_start = now.div_euclid(DAY_SECONDS) * DAY_SECONDS;
        let store = Store::open_in_memory().expect("open in-memory store");
        let org = store.ensure_org("acme").expect("create org");
        let alpha = store
            .create_repo(
                &org,
                "alpha",
                "repo-alpha",
                "refs/heads/main",
                &VisibilityPreset::Public,
            )
            .expect("create alpha");
        let beta = store
            .create_repo(
                &org,
                "beta",
                "repo-beta",
                "refs/heads/main",
                &VisibilityPreset::Public,
            )
            .expect("create beta");
        store
            .replace_repo_activity(
                alpha.id,
                &[
                    ("a1".to_string(), day_start + 100, "Alice".to_string()),
                    ("a2".to_string(), day_start + 200, "Alice".to_string()),
                ],
                None,
                now,
            )
            .expect("store alpha activity");
        store
            .replace_repo_activity(
                beta.id,
                &[("b1".to_string(), day_start + 300, "Bob".to_string())],
                None,
                now,
            )
            .expect("store beta activity");
        let calendar =
            org_activity_calendar(&store, &[alpha.id, beta.id], now).expect("build calendar");
        let today = calendar.days.last().expect("today cell");
        assert_eq!(today.count, 3);
        assert_eq!(today.repos, vec![(alpha.id, 2), (beta.id, 1)]);
        assert_eq!(
            store
                .activity_contributors(&[alpha.id, beta.id])
                .expect("count contributors"),
            2
        );
    }
}
