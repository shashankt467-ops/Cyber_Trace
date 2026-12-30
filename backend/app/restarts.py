"""One sequence definition shared by gap detection and benign suppression."""

SERVICE_RESTART_WINDOW_MS = 15 * 60 * 1000

# Only consecutive, unambiguous markers may form a restart. A second stop
# supersedes the first. Time ties and intervening clock changes block pairing.
RESTARTS = """
WITH markers AS (
    SELECT event_id, host, time,
           CASE
             WHEN (metadata->>'clock_change') IS NOT NULL THEN 'clock'
             WHEN lower(coalesce(metadata->>'channel','')) NOT IN ('', 'security') THEN NULL
             WHEN metadata->>'EventID'='1100' AND lower(coalesce(metadata->>'provider',''))
                  IN ('', 'eventlog', 'microsoft-windows-eventlog') THEN 'stop'
             WHEN metadata->>'EventID'='4608' AND lower(coalesce(metadata->>'provider',''))
                  IN ('', 'security-auditing', 'microsoft-windows-security-auditing') THEN 'start'
           END AS kind,
           coalesce(metadata->>'time_conflict','false')='true' AS conflict
    FROM detection_events
    WHERE metadata->>'EventID' IN ('1100','4608') OR (metadata->>'clock_change') IS NOT NULL
), boundaries AS (
    SELECT *, count(*) OVER (PARTITION BY host,time) = 1 AND NOT conflict
              AND host IS NOT NULL AND time IS NOT NULL AS reliable
    FROM markers WHERE kind IS NOT NULL
), neighbors AS (
    SELECT event_id, kind, CASE WHEN reliable AND lead(reliable) OVER w
           AND lead(kind) OVER w='start' AND lead(time) OVER w <= time + ?
           THEN lead(event_id) OVER w END AS start_id
    FROM boundaries WINDOW w AS (PARTITION BY host ORDER BY time, event_id)
), pairs AS (
    SELECT event_id, start_id FROM neighbors WHERE kind='stop'
)
"""
