use crate::application::filesystem::human_size;
use crate::application::pool::PoolManager;
use crate::application::services::shell_quote;
use crate::error::{AppError, AppResult};
use crate::infrastructure::storage::{sign_hash, Storage};
use crate::models::{
    ArtifactEntry, AuthAttempt, ConnectionProfile, SearchHit, SecretHit, SessionEntry,
    SignedForensicManifest,
};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(60);
const SESSION_LIMIT: usize = 200;
const ARTIFACT_LIMIT: usize = 400;
const SEARCH_LIMIT: usize = 300;
const SECRET_LIMIT: usize = 200;

pub struct ForensicsManager;

impl ForensicsManager {
    pub async fn sessions(
        pools: &PoolManager,
        profile: &ConnectionProfile,
    ) -> AppResult<Vec<SessionEntry>> {
        let script = format!(
            r####"export LC_ALL=C 2>/dev/null
cur_ip=$(echo "$SSH_CLIENT" | awk '{{print $1}}')
[ -z "$cur_ip" ] && cur_ip=$(echo "$SSH_CONNECTION" | awk '{{print $1}}')
cur_tty=$(tty 2>/dev/null | sed 's|^/dev/||')
[ "$cur_tty" = "not a tty" ] && cur_tty=""
echo "___CURRENT___ $cur_ip $cur_tty"

echo "___LAST___"
if command -v last >/dev/null 2>&1; then
  out=$(last -aF -n {limit} 2>/dev/null)
  if [ -z "$out" ] || echo "$out" | grep -qi "unrecognized"; then
    out=$(last -a -n {limit} 2>/dev/null)
  fi
  if [ -z "$out" ] || echo "$out" | grep -qi "unrecognized"; then
    out=$(last -n {limit} 2>/dev/null)
  fi
  echo "$out"
elif command -v wtmpdb >/dev/null 2>&1; then
  wtmpdb last -n {limit} 2>/dev/null
fi

echo "___WHO___"
who -u 2>/dev/null || who 2>/dev/null
echo "___W___"
w -h 2>/dev/null
echo "___SSHD___"
ps -eo pid,user,tty,args 2>/dev/null | grep -E 'sshd: [a-zA-Z0-9_.-]+@' | grep -v grep 2>/dev/null
exit 0
"####,
            limit = SESSION_LIMIT
        );
        let output = pools
            .execute_with_category(&profile.id, &as_root(profile, &script), TIMEOUT, "security")
            .await?;

        let mut cur_ip = String::new();
        let mut cur_tty = String::new();
        let mut section = "";
        let mut sessions = Vec::new();
        let mut active_sessions: Vec<SessionEntry> = Vec::new();

        for line in output.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("___CURRENT___") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() > 1 && parts[1] != "-" {
                    cur_ip = parts[1].to_string();
                }
                if parts.len() > 2 && parts[2] != "not" && parts[2] != "-" {
                    cur_tty = parts[2].to_string();
                }
                continue;
            } else if trimmed == "___LAST___" {
                section = "last";
                continue;
            } else if trimmed == "___WHO___" {
                section = "who";
                continue;
            } else if trimmed == "___W___" {
                section = "w";
                continue;
            } else if trimmed == "___SSHD___" {
                section = "sshd";
                continue;
            }

            if trimmed.is_empty() || trimmed.starts_with("wtmp") || trimmed.starts_with("btmp") {
                continue;
            }

            match section {
                "last" => {
                    if let Some(entry) = parse_session(trimmed) {
                        sessions.push(entry);
                    }
                }
                "who" => {
                    if let Some(entry) = parse_who_line(trimmed) {
                        active_sessions.push(entry);
                    }
                }
                "w" => {
                    if let Some(entry) = parse_w_line(trimmed) {
                        active_sessions.push(entry);
                    }
                }
                "sshd" => {
                    if let Some(entry) = parse_sshd_proc(trimmed) {
                        active_sessions.push(entry);
                    }
                }
                _ => {}
            }
        }

        // Merge active sessions into sessions:
        for active in active_sessions {
            let already_in_sessions = sessions.iter().any(|s| {
                (!active.tty.is_empty() && s.tty == active.tty && s.current)
                    || (s.user == active.user && s.from == active.from && s.current)
            });
            if !already_in_sessions {
                sessions.insert(0, active);
            }
        }

        // Identify current session:
        let mut matched = false;
        if !cur_tty.is_empty() {
            for s in sessions.iter_mut() {
                if s.current && (s.tty == cur_tty || s.tty.ends_with(&cur_tty)) {
                    s.is_current = true;
                    matched = true;
                    break;
                }
            }
        }

        if !matched && !cur_ip.is_empty() {
            for s in sessions.iter_mut() {
                if s.current
                    && (s.from == cur_ip || s.from.contains(&cur_ip))
                    && s.user == profile.username
                {
                    s.is_current = true;
                    matched = true;
                    break;
                }
            }
        }

        if !matched && !cur_ip.is_empty() {
            for s in sessions.iter_mut() {
                if s.current && (s.from == cur_ip || s.from.contains(&cur_ip)) {
                    s.is_current = true;
                    matched = true;
                    break;
                }
            }
        }

        if !matched {
            for s in sessions.iter_mut() {
                if s.current && s.user == profile.username {
                    s.is_current = true;
                    matched = true;
                    break;
                }
            }
        }

        if !matched {
            let active_count = sessions.iter().filter(|s| s.current).count();
            if active_count == 1 {
                if let Some(s) = sessions.iter_mut().find(|s| s.current) {
                    s.is_current = true;
                }
            }
        }

        // If sessions is still empty, guarantee at least the active connection is displayed
        if sessions.is_empty() {
            sessions.push(SessionEntry {
                user: profile.username.clone(),
                tty: if !cur_tty.is_empty() {
                    cur_tty
                } else {
                    "pts/0".to_string()
                },
                from: if !cur_ip.is_empty() {
                    cur_ip
                } else {
                    profile.host.clone()
                },
                start: "en curso".to_string(),
                end: "still logged in".to_string(),
                duration: String::new(),
                current: true,
                is_current: true,
            });
        }

        Ok(sessions)
    }

    pub async fn auth_attempts(
        pools: &PoolManager,
        profile: &ConnectionProfile,
        limit: Option<u32>,
    ) -> AppResult<Vec<AuthAttempt>> {
        let max = limit.unwrap_or(300).clamp(20, 1000);
        let script = format!(
            r####"export LC_ALL=C 2>/dev/null
found=0
for f in /var/log/auth.log /var/log/auth.log.1 /var/log/secure /var/log/secure-*; do
  [ -f "$f" ] || continue
  found=1
  grep -hE 'sshd.*(Accepted|Failed|Invalid user|maximum authentication attempts)' "$f" 2>/dev/null
done | tail -n {max}
if [ "$found" = 0 ]; then
  journalctl -u ssh -u sshd --no-pager -n {max} 2>/dev/null \
    | grep -E 'sshd.*(Accepted|Failed|Invalid user|maximum authentication attempts)'
fi
exit 0
"####,
            max = max
        );
        let output = pools
            .execute_with_category(&profile.id, &as_root(profile, &script), TIMEOUT, "security")
            .await?;
        let mut attempts: Vec<AuthAttempt> =
            output.stdout.lines().filter_map(parse_auth_line).collect();
        attempts.reverse();
        Ok(attempts)
    }

    pub async fn artifacts(
        pools: &PoolManager,
        profile: &ConnectionProfile,
        path: &str,
    ) -> AppResult<Vec<ArtifactEntry>> {
        validate_path(path)?;
        let script = format!(
            r####"export LC_ALL=C 2>/dev/null
dir={dir}
[ -d "$dir" ] || {{ echo "not a directory: $dir" >&2; exit 3; }}
for f in "$dir"/* "$dir"/.[!.]*; do
  [ -e "$f" ] || [ -L "$f" ] || continue
  stat -c '%n\t%F\t%w\t%z\t%s' -- "$f" 2>/dev/null
done | head -n {limit}
exit 0
"####,
            dir = shell_quote(path),
            limit = ARTIFACT_LIMIT
        );
        let output = pools
            .execute_with_category(&profile.id, &as_root(profile, &script), TIMEOUT, "security")
            .await?;
        if !output.success() && output.stdout.trim().is_empty() {
            return Err(AppError::Remote(format!(
                "cannot inspect {path}: {}",
                output.stderr.trim()
            )));
        }

        let mut artifacts: Vec<ArtifactEntry> = output
            .stdout
            .lines()
            .filter_map(|line| {
                let mut parts = line.splitn(5, '\t');
                let full = parts.next()?.trim();
                let kind = parts.next()?.trim().to_string();
                let birth = parts.next().unwrap_or("-").trim().to_string();
                let change = parts.next().unwrap_or("-").trim().to_string();
                let size: u64 = parts
                    .next()
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                let name = full.rsplit('/').next().unwrap_or(full).to_string();
                Some(ArtifactEntry {
                    name: name.clone(),
                    path: full.to_string(),
                    tag: classify(&name),
                    kind,
                    birth,
                    change,
                    size_bytes: size,
                    size_human: human_size(size),
                })
            })
            .collect();

        artifacts.sort_by(|a, b| a.tag.cmp(&b.tag).then(a.name.cmp(&b.name)));
        Ok(artifacts)
    }

    pub async fn search(
        pools: &PoolManager,
        profile: &ConnectionProfile,
        path: &str,
        query: &str,
        regex: bool,
    ) -> AppResult<Vec<SearchHit>> {
        validate_path(path)?;
        if query.trim().is_empty() || query.chars().any(char::is_control) {
            return Err(AppError::Validation("invalid search query".into()));
        }
        let mode = if regex { "-E" } else { "-F" };
        let script = format!(
            r####"export LC_ALL=C 2>/dev/null
dir={dir}
[ -d "$dir" ] || {{ echo "not a directory: $dir" >&2; exit 3; }}
grep -RInI {mode} --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=.next \
  --exclude-dir=dist --exclude-dir=build --exclude-dir=.cache --exclude-dir=target \
  -- {query} "$dir" 2>/dev/null | head -n {limit}
exit 0
"####,
            dir = shell_quote(path),
            query = shell_quote(query),
            mode = mode,
            limit = SEARCH_LIMIT
        );
        let output = pools
            .execute_with_category(&profile.id, &as_root(profile, &script), TIMEOUT, "security")
            .await?;
        Ok(parse_hits(&output.stdout))
    }

    pub async fn secrets(
        pools: &PoolManager,
        profile: &ConnectionProfile,
        path: &str,
    ) -> AppResult<Vec<SecretHit>> {
        validate_path(path)?;
        let script = format!(
            r####"export LC_ALL=C 2>/dev/null
dir={dir}
[ -d "$dir" ] || {{ echo "not a directory: $dir" >&2; exit 3; }}
grep -RInIE --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=.next \
  --exclude-dir=dist --exclude-dir=build --exclude-dir=.cache --exclude-dir=target \
  'sk-[A-Za-z0-9_-]{{20,}}|ghp_[A-Za-z0-9]{{36}}|AIza[0-9A-Za-z_-]{{35}}|AKIA[0-9A-Z]{{16}}|xox[bpas]-[0-9A-Za-z-]{{10,}}|dop_v1_[a-f0-9]{{64}}|sk_live_[0-9a-zA-Z]{{24,}}|-----BEGIN [A-Z ]*PRIVATE KEY-----' \
  "$dir" 2>/dev/null | head -n {limit}
exit 0
"####,
            dir = shell_quote(path),
            limit = SECRET_LIMIT
        );
        let output = pools
            .execute_with_category(&profile.id, &as_root(profile, &script), TIMEOUT, "security")
            .await?;

        let mut hits = Vec::new();
        for line in output.stdout.lines() {
            let mut parts = line.splitn(3, ':');
            let Some(path) = parts.next() else { continue };
            let Some(number) = parts.next().and_then(|v| v.parse::<u32>().ok()) else {
                continue;
            };
            let Some(text) = parts.next() else { continue };
            let kind = detect_kind(text);
            hits.push(SecretHit {
                path: path.to_string(),
                line: number,
                kind,
                preview: mask(text),
            });
            if hits.len() >= SECRET_LIMIT {
                break;
            }
        }
        Ok(hits)
    }

    pub async fn export_signed_manifest(
        pools: &PoolManager,
        profile: &ConnectionProfile,
        storage: &Storage,
    ) -> AppResult<SignedForensicManifest> {
        let sessions = Self::sessions(pools, profile).await?;
        let attempts = Self::auth_attempts(pools, profile, Some(200)).await?;
        let artifacts = Self::artifacts(pools, profile, "/tmp")
            .await
            .unwrap_or_default();
        let chain_report = storage.verify_log_chain()?;

        let sessions_json = serde_json::to_string(&sessions)?;
        let attempts_json = serde_json::to_string(&attempts)?;
        let artifacts_json = serde_json::to_string(&artifacts)?;

        let hash_content = |data: &str| -> String {
            let mut hasher = Sha256::new();
            hasher.update(data.as_bytes());
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect()
        };

        let mut evidence_hashes = std::collections::HashMap::new();
        evidence_hashes.insert("sessions_sha256".to_string(), hash_content(&sessions_json));
        evidence_hashes.insert(
            "auth_attempts_sha256".to_string(),
            hash_content(&attempts_json),
        );
        evidence_hashes.insert(
            "artifacts_sha256".to_string(),
            hash_content(&artifacts_json),
        );
        evidence_hashes.insert(
            "chain_head_hash".to_string(),
            chain_report.latest_hash.clone(),
        );

        let manifest_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().timestamp();
        let investigator_session = format!("{}@{}", profile.username, profile.host);

        let canonical_manifest = format!(
            "{}:{}:{}:{}:{}:{}",
            manifest_id,
            now,
            profile.id,
            evidence_hashes["sessions_sha256"],
            evidence_hashes["auth_attempts_sha256"],
            chain_report.latest_hash
        );

        let signature = sign_hash(storage.signing_key(), &canonical_manifest);

        Ok(SignedForensicManifest {
            manifest_id,
            generated_at: now,
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            investigator_session,
            sessions_count: sessions.len(),
            auth_attempts_count: attempts.len(),
            artifacts_count: artifacts.len(),
            evidence_hashes,
            chain_head_hash: chain_report.latest_hash,
            chain_valid: chain_report.valid,
            signature,
        })
    }
}

fn parse_session(line: &str) -> Option<SessionEntry> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 8 {
        return None;
    }
    let user = fields[0].to_string();

    if user == "reboot" {
        return Some(SessionEntry {
            user,
            tty: fields[1].to_string(),
            from: String::new(),
            start: fields.get(3..8).map(|s| s.join(" ")).unwrap_or_default(),
            end: "still running".to_string(),
            duration: String::new(),
            current: true,
            is_current: false,
        });
    }

    let tty = fields[1].to_string();
    let start = fields[2..7].join(" ");
    let mut tail: Vec<&str> = fields[7..].to_vec();
    let host = tail
        .last()
        .copied()
        .filter(|value| {
            !value.starts_with('(')
                && value.parse::<i32>().is_err()
                && !matches!(*value, "in" | "running" | "logged" | "-")
        })
        .unwrap_or("");
    let from = host.to_string();
    if !from.is_empty() {
        tail.pop();
    }
    let joined = tail.join(" ");
    let current = joined.contains("still logged in") || joined.contains("still running");
    let (end, duration) = if current {
        ("still logged in".to_string(), String::new())
    } else if let Some(rest) = joined.strip_prefix("- ") {
        let duration = rest
            .rsplit_once('(')
            .map(|(_, value)| value.trim_end_matches(')').to_string())
            .unwrap_or_default();
        let end = rest.split(" (").next().unwrap_or(rest).trim().to_string();
        (end, duration)
    } else {
        (String::new(), String::new())
    };

    Some(SessionEntry {
        user,
        tty,
        from,
        start,
        end,
        duration,
        current,
        is_current: false,
    })
}

fn parse_who_line(line: &str) -> Option<SessionEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("NAME") || trimmed.starts_with("USER") {
        return None;
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() < 3 {
        return None;
    }
    let user = fields[0].to_string();
    if user == "system" || user == "run-level" || user == "LOGIN" {
        return None;
    }
    let tty = fields[1]
        .trim_start_matches('+')
        .trim_start_matches('-')
        .to_string();
    let from = if let (Some(open), Some(close)) = (trimmed.rfind('('), trimmed.rfind(')')) {
        if close > open {
            trimmed[open + 1..close].trim().to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let start = fields[2..fields
        .len()
        .saturating_sub(if !from.is_empty() { 1 } else { 0 })]
        .iter()
        .filter(|token| !matches!(**token, "." | "+" | "-") && token.parse::<u32>().is_err())
        .copied()
        .collect::<Vec<&str>>()
        .join(" ");

    Some(SessionEntry {
        user,
        tty,
        from,
        start: if start.is_empty() {
            "en curso".to_string()
        } else {
            start
        },
        end: "still logged in".to_string(),
        duration: String::new(),
        current: true,
        is_current: false,
    })
}

fn parse_w_line(line: &str) -> Option<SessionEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("USER") || trimmed.starts_with("TTY") {
        return None;
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() < 4 {
        return None;
    }
    let user = fields[0].to_string();
    let tty = fields[1].to_string();
    let from_raw = fields[2];
    let from = if from_raw == "-" || from_raw == ":0" {
        String::new()
    } else {
        from_raw.to_string()
    };
    let start = fields[3].to_string();

    Some(SessionEntry {
        user,
        tty,
        from,
        start,
        end: "still logged in".to_string(),
        duration: String::new(),
        current: true,
        is_current: false,
    })
}

fn parse_sshd_proc(line: &str) -> Option<SessionEntry> {
    let trimmed = line.trim();
    if !trimmed.contains("sshd:") {
        return None;
    }
    let part = trimmed.split("sshd:").nth(1)?.trim();
    let mut user_tty = part.split('@');
    let user = user_tty.next()?.trim().to_string();
    let tty_candidate = user_tty.next()?.trim();
    let tty = if tty_candidate == "notty" {
        "ssh".to_string()
    } else {
        tty_candidate.to_string()
    };
    if user.is_empty() {
        return None;
    }

    Some(SessionEntry {
        user,
        tty,
        from: String::new(),
        start: "en curso".to_string(),
        end: "still logged in".to_string(),
        duration: String::new(),
        current: true,
        is_current: false,
    })
}

fn parse_auth_line(line: &str) -> Option<AuthAttempt> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let timestamp = trimmed
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    let message = trimmed
        .split("sshd")
        .nth(1)
        .and_then(|rest| rest.split_once(": ").map(|(_, value)| value))
        .unwrap_or(trimmed)
        .trim();

    let tokens: Vec<&str> = message.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    if tokens[0] == "Accepted" {
        let method = tokens.get(1).copied().unwrap_or("unknown").to_string();
        let from_index = tokens.iter().position(|token| *token == "from")?;
        let user = tokens.get(from_index.checked_sub(1)?)?.to_string();
        let from = tokens
            .get(from_index + 1)
            .copied()
            .unwrap_or("")
            .to_string();
        return Some(AuthAttempt {
            timestamp,
            user,
            from,
            method,
            status: "success".to_string(),
            kind: "accepted".to_string(),
            detail: truncate(message, 240),
        });
    }

    if tokens[0] == "Failed" {
        let method = tokens.get(1).copied().unwrap_or("unknown").to_string();
        let from_index = tokens.iter().position(|token| *token == "from")?;
        let user = tokens
            .get(from_index.checked_sub(1)?)
            .copied()
            .unwrap_or("")
            .to_string();
        let invalid = message.contains("invalid user");
        let from = tokens
            .get(from_index + 1)
            .copied()
            .unwrap_or("")
            .to_string();
        return Some(AuthAttempt {
            timestamp,
            user,
            from,
            method,
            status: "failed".to_string(),
            kind: if invalid {
                "invalid-user".to_string()
            } else {
                "bad-password".to_string()
            },
            detail: truncate(message, 240),
        });
    }

    if tokens[0] == "Invalid" && tokens.get(1) == Some(&"user") {
        let user = tokens.get(2).copied().unwrap_or("").to_string();
        let from = tokens
            .iter()
            .position(|token| *token == "from")
            .and_then(|index| tokens.get(index + 1))
            .copied()
            .unwrap_or("")
            .to_string();
        return Some(AuthAttempt {
            timestamp,
            user,
            from,
            method: String::new(),
            status: "failed".to_string(),
            kind: "invalid-user".to_string(),
            detail: truncate(message, 240),
        });
    }

    if message.contains("maximum authentication attempts exceeded") {
        let from = tokens
            .iter()
            .position(|token| *token == "from")
            .and_then(|index| tokens.get(index + 1))
            .copied()
            .unwrap_or("")
            .to_string();
        let user = tokens
            .iter()
            .position(|token| *token == "for")
            .and_then(|index| tokens.get(index + 1))
            .copied()
            .unwrap_or("")
            .to_string();
        return Some(AuthAttempt {
            timestamp,
            user,
            from,
            method: String::new(),
            status: "failed".to_string(),
            kind: "max-attempts".to_string(),
            detail: truncate(message, 240),
        });
    }

    None
}

fn parse_hits(output: &str) -> Vec<SearchHit> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ':');
            let path = parts.next()?.to_string();
            let number = parts.next()?.parse().ok()?;
            let text = parts.next().unwrap_or("").to_string();
            Some(SearchHit {
                path,
                line: number,
                text: truncate(&text, 400),
            })
        })
        .collect()
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

fn mask(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.len() <= 80 {
        return format!("{}…", &trimmed[..trimmed.len().min(12)]);
    }
    format!("{}…", &trimmed[..40])
}

fn detect_kind(line: &str) -> String {
    if line.contains("BEGIN") && line.contains("PRIVATE KEY") {
        "private key".to_string()
    } else if line.contains("ghp_") {
        "github token".to_string()
    } else if line.contains("AIza") {
        "google api key".to_string()
    } else if line.contains("AKIA") {
        "aws access key".to_string()
    } else if line.contains("xox") {
        "slack token".to_string()
    } else if line.contains("dop_v1_") {
        "digitalocean token".to_string()
    } else if line.contains("sk_live_") {
        "stripe key".to_string()
    } else {
        "api key".to_string()
    }
}

fn classify(name: &str) -> String {
    let lower = name.to_lowercase();
    let ai = [
        ".cursor",
        ".cursor-server",
        ".windsurf-server",
        ".vscode-server",
        ".copilot",
        ".gemini",
        ".codeium",
        ".claude",
        ".ollama",
        ".aider",
        "antigravity",
    ];
    if ai
        .iter()
        .any(|prefix| lower == *prefix || lower.starts_with(prefix))
    {
        return "ai-tool".to_string();
    }
    let dev = [
        ".npm", ".nvm", ".pm2", ".local", ".config", ".cache", ".dotnet", ".mongodb", ".yarn",
        ".bun", ".cargo", ".rustup", ".gradle", ".m2", ".vscode",
    ];
    if dev.contains(&lower.as_str()) {
        return "dev-tool".to_string();
    }
    if lower == ".ssh" || lower == ".gnupg" {
        return "credentials".to_string();
    }
    "other".to_string()
}

fn validate_path(path: &str) -> AppResult<()> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(AppError::Validation("an absolute path is required".into()));
    }
    if path.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return Err(AppError::Validation(
            "path contains control characters".into(),
        ));
    }
    if path.split('/').any(|segment| segment == "..") {
        return Err(AppError::Validation("path traversal is not allowed".into()));
    }
    Ok(())
}

fn as_root(profile: &ConnectionProfile, script: &str) -> String {
    if profile.username == "root" {
        script.to_string()
    } else if profile.elevated {
        format!("sudo -n sh -c {}", shell_quote(script))
    } else {
        script.to_string()
    }
}

#[allow(dead_code)]
fn now() -> i64 {
    Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_login_history() {
        let line = "root     pts/2        Thu Oct 29 16:31:08 2026 - Thu Oct 29 16:31:13 2026  (00:00)     190.103.29.167";
        let session = parse_session(line).unwrap();
        assert_eq!(session.user, "root");
        assert_eq!(session.tty, "pts/2");
        assert_eq!(session.from, "190.103.29.167");
        assert!(!session.current);
        assert_eq!(session.duration, "00:00");

        let current = "root     pts/1        Thu Oct 29 16:30:25 2026   still logged in                       190.103.29.167";
        let session = parse_session(current).unwrap();
        assert!(session.current);

        let who_line = "root     pts/0        2026-11-10 23:25 .        864856 (190.103.29.167)";
        let who_session = parse_who_line(who_line).unwrap();
        assert_eq!(who_session.user, "root");
        assert_eq!(who_session.tty, "pts/0");
        assert_eq!(who_session.from, "190.103.29.167");
        assert!(who_session.current);

        let w_line = "root     pts/3    190.103.29.167   23:25    0.00s  0.01s  0.00s bash";
        let w_session = parse_w_line(w_line).unwrap();
        assert_eq!(w_session.user, "root");
        assert_eq!(w_session.tty, "pts/3");
        assert_eq!(w_session.from, "190.103.29.167");
        assert!(w_session.current);

        let sshd_line = "864856 root pts/4 sshd: root@pts/4";
        let sshd_session = parse_sshd_proc(sshd_line).unwrap();
        assert_eq!(sshd_session.user, "root");
        assert_eq!(sshd_session.tty, "pts/4");
        assert!(sshd_session.current);
    }

    #[test]
    fn classifies_artifacts() {
        assert_eq!(classify(".cursor-server"), "ai-tool");
        assert_eq!(classify(".gemini"), "ai-tool");
        assert_eq!(classify(".pm2"), "dev-tool");
        assert_eq!(classify(".ssh"), "credentials");
        assert_eq!(classify("dump"), "other");
    }

    #[test]
    fn parses_search_output() {
        let hits = parse_hits("/root/a.txt:12:useradd pakchoi\n/root/b.txt:3:curl http://x\n");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "/root/a.txt");
        assert_eq!(hits[0].line, 12);
        assert_eq!(hits[1].text, "curl http://x");
    }

    #[test]
    fn parses_ssh_auth_attempts() {
        let ok = parse_auth_line(
            "Oct 30 17:25:01 host sshd[123]: Accepted publickey for root from 1.2.3.4 port 5555 ssh2: RSA SHA256:x",
        )
        .unwrap();
        assert_eq!(ok.status, "success");
        assert_eq!(ok.user, "root");
        assert_eq!(ok.from, "1.2.3.4");
        assert_eq!(ok.method, "publickey");

        let bad = parse_auth_line(
            "Oct 30 17:25:01 host sshd[124]: Failed password for invalid user elk from 5.6.7.8 port 4444 ssh2",
        )
        .unwrap();
        assert_eq!(bad.status, "failed");
        assert_eq!(bad.user, "elk");
        assert_eq!(bad.from, "5.6.7.8");
        assert_eq!(bad.kind, "invalid-user");

        let invalid = parse_auth_line(
            "Oct 30 17:25:01 host sshd[125]: Invalid user oracle from 9.9.9.9 port 2222",
        )
        .unwrap();
        assert_eq!(invalid.status, "failed");
        assert_eq!(invalid.user, "oracle");
        assert_eq!(invalid.from, "9.9.9.9");
    }

    #[test]
    fn detects_secret_kinds_without_leaking_values() {
        assert_eq!(detect_kind("x ghp_abcdef"), "github token");
        assert_eq!(detect_kind("AKIAIOSFODNN7EXAMPLE"), "aws access key");
        assert_eq!(
            detect_kind("-----BEGIN RSA PRIVATE KEY-----"),
            "private key"
        );
        assert!(!mask("sk-1234567890abcdefghijklmnop").contains("abcdefghij"));
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert!(validate_path("/root").is_ok());
        assert!(validate_path("root").is_err());
        assert!(validate_path("/root/../etc").is_err());
    }
}
