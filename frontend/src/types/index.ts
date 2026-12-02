export type AuthMethod = 'password' | 'key'
export type Environment = 'development' | 'staging' | 'production'

export interface RetryPolicy {
  maxRetries: number
  baseDelayMs: number
  maxDelayMs: number
  jitter: boolean
}

export interface PoolSettings {
  maxConnections: number
  acquireTimeoutMs: number
  idleTimeoutSecs: number
}

export interface DbTarget {
  engine: string
  host: string
  port: number
  user: string
  socket?: string | null
}

export interface Profile {
  id: string
  name: string
  host: string
  port: number
  username: string
  authMethod: AuthMethod
  keyPath?: string | null
  color: string
  environment: string
  tags: string[]
  retry: RetryPolicy
  pool: PoolSettings
  keepaliveSecs: number
  connectTimeoutSecs: number
  elevated: boolean
  sourceShareId?: string | null
  dbTarget?: DbTarget | null
  createdAt: number
  updatedAt: number
  hasPassword: boolean
  hasPrivateKey: boolean
  hasPassphrase: boolean
}

export type ConnectionProfile = Profile

export interface ProfileInput {
  id: string
  name: string
  host: string
  port: number
  username: string
  authMethod: AuthMethod
  password?: string | null
  privateKey?: string | null
  passphrase?: string | null
  keyPath?: string | null
  clearPrivateKey?: boolean
  clearKeyPath?: boolean
  color: string
  environment: string
  tags: string[]
  retry: RetryPolicy
  pool: PoolSettings
  keepaliveSecs: number
  connectTimeoutSecs: number
  elevated: boolean
  sourceShareId?: string | null
  dbTarget?: DbTarget | null
}

export interface DetectedWebServer {
  name: string
  binary: string
  version: string
  active: boolean
}

export interface ServerInfo {
  hostname: string
  osName: string
  osVersion: string
  distroId: string
  distroFamily: string
  kernel: string
  arch: string
  initSystem: string
  packageManager: string
  shell: string
  username: string
  isContainer: boolean
  cpuModel: string
  cpuCount: number
  memTotalKb: number
  webServers: DetectedWebServer[]
  fingerprint: string
  latencyMs: number
  detectedAt: number
}

export interface KeyProbe {
  path: string
  exists: boolean
  encrypted: boolean
  valid: boolean
  error: string | null
}

export interface TestResult {
  ok: boolean
  latencyMs: number
  server: ServerInfo | null
  error: string | null
}

export interface PoolStats {
  profileId: string
  maxConnections: number
  total: number
  idle: number
  inUse: number
  acquireTimeoutMs: number
}

export interface TerminalInfo {
  sessionId: string
  profileId: string
  title: string
  cols: number
  rows: number
}

export interface CpuCore {
  name: string
  usage: number
}

export interface ProcessInfo {
  pid: number
  ppid: number
  etimes: number
  user: string
  cpu: number
  mem: number
  rssKb: number
  command: string
}

export interface ProcessAuditEntry extends ProcessInfo {
  id: string
  timestamp: number
  sampleTime: string
  isSpike: boolean
}

export interface ProcessLocation {
  pid: number
  cwd: string | null
  exe: string | null
  command: string
  directory: string
  accessible: boolean
}

export interface DbAuth {
  user: string
  password: string
  host: string
  port: number
  engine?: 'mysql' | 'mariadb' | 'mongodb'
  authDb?: string
}

export interface DbInfo {
  installed: boolean
  client: string
  version: string
  hostname: string
  port: number
  socket: string
  serviceState: string
  canQuery: boolean
  error: string | null
}

export interface DbUser {
  user: string
  host: string
  plugin: string
  system: boolean
}

export interface DbLoginTest {
  ok: boolean
  output: string
  error: string | null
}

export interface DbPasswordResult {
  ok: boolean
  output: string
  exitCode: number
  test: DbLoginTest | null
}

export interface CronEntry {
  source: string
  schedule: string
  user: string | null
  command: string
  raw: string
  suspicious: boolean
}

export interface NodeProcess {
  pid: number
  user: string
  cpu: number
  mem: number
  rssKb: number
  elapsedSecs: number
  command: string
}

export interface ListeningPort {
  protocol: string
  local: string
  ip: string
  port: number
  process: string
  pid: number | null
  public: boolean
}

export interface NetworkConnection {
  protocol: string
  state: string
  local: string
  remote: string
  process: string
  pid: number | null
  bytesSent: number
  bytesReceived: number
  rtt: string
}

export interface NetworkReport {
  hostname: string
  generatedAt: number
  listening: ListeningPort[]
  connections: NetworkConnection[]
  listeningSummary: string[]
  stats: string[]
}

export interface Fail2banJail {
  name: string
  enabled: boolean
  currentlyFailed: number
  totalFailed: number
  currentlyBanned: number
  totalBanned: number
  banned: string[]
  maxretry: number
  findtime: string
  bantime: string
  ignoreip: string[]
}

export interface Fail2banReport {
  hostname: string
  installed: boolean
  active: boolean
  version: string
  canManage: boolean
  jails: string[]
  sshd: Fail2banJail | null
  warnings: string[]
  raw: string[]
  generatedAt: number
}

export interface Fail2banActionResult {
  ok: boolean
  action: string
  output: string
}

export interface FirewallRule {
  id: string
  action: string
  port: string
  protocol: string
  from: string
  comment: string
}

export interface FirewallReport {
  hostname: string
  os: string
  packageManager: string
  backend: string
  installed: boolean
  active: boolean
  canManage: boolean
  defaultIncoming: string
  defaultOutgoing: string
  sshPorts: number[]
  sshAllowed: number[]
  rules: FirewallRule[]
  warnings: string[]
  raw: string[]
  generatedAt: number
}

export interface FirewallActionResult {
  ok: boolean
  action: string
  output: string
}

export interface InspectionSection {
  title: string
  lines: string[]
}

export interface ConnectionInspection {
  pid: number
  remote: string
  generatedAt: number
  sections: InspectionSection[]
}

export interface IpOwner {
  ip: string
  type: string
  asn: string
  organization: string
  isp: string
  domain: string
  country: string
  countryCode: string
  region: string
  city: string
  timezone: string
  hostname: string
  network: string
  range: string
  abuse: string
  source: string
  fetchedAt: number
}

export interface SudoGroup {
  name: string
  gid: string
  members: string[]
}

export interface SudoRule {
  principal: string
  host: string
  runas: string
  nopasswd: boolean
  commands: string
  source: string
  raw: string
}

export interface SudoAccount {
  user: string
  exists: boolean
  uid: string
  gid: string
  home: string
  shell: string
  passwordStatus: string
  lastLogin: string
  authorizedKeys: number
  groups: string
}

export interface AccountEvidence {
  kind: string
  timestamp: string
  actor: string
  sourceIp: string
  detail: string
}

export interface AccountOrigin {
  user: string
  account: string
  group: string
  passwdMtime: string
  groupMtime: string
  shadowMtime: string
  homeBirth: string
  homeChange: string
  createdAt: string
  createdBy: string
  sourceIp: string
  evidence: AccountEvidence[]
  logins: string[]
  history: string[]
  sshLog: string[]
  notes: string[]
  auditAvailable: boolean
}

export interface SudoersReport {
  hostname: string
  generatedAt: number
  groups: SudoGroup[]
  rules: SudoRule[]
  accounts: SudoAccount[]
  rootAccounts: string[]
  configOk: boolean
  configOutput: string
}

export interface SessionEntry {
  user: string
  tty: string
  from: string
  start: string
  end: string
  duration: string
  current: boolean
  isCurrent?: boolean
}

export interface AuthAttempt {
  timestamp: string
  user: string
  from: string
  method: string
  status: 'success' | 'failed'
  kind: string
  detail: string
}

export interface ArtifactEntry {
  name: string
  path: string
  kind: string
  tag: string
  birth: string
  change: string
  sizeBytes: number
  sizeHuman: string
}

export interface SearchHit {
  path: string
  line: number
  text: string
}

export interface SecretHit {
  path: string
  line: number
  kind: string
  preview: string
}

export interface LogChainVerification {
  valid: boolean
  totalRecords: number
  verifiedRecords: number
  brokenAtId?: number | null
  firstHash: string
  latestHash: string
  failureReason?: string | null
}

export interface SignedForensicManifest {
  manifestId: string
  generatedAt: number
  profileId: string
  profileName: string
  investigatorSession: string
  sessionsCount: number
  authAttemptsCount: number
  artifactsCount: number
  evidenceHashes: Record<string, string>
  chainHeadHash: string
  chainValid: boolean
  signature: string
}

export interface FsEntry {
  name: string
  path: string
  kind: 'dir' | 'file' | 'link'
  sizeBytes: number
  sizeHuman: string
  mode: string
  modified: string
  empty: boolean
  hidden: boolean
  symlink: boolean
}

export interface DirListing {
  path: string
  parent: string
  entries: FsEntry[]
}

export interface ProcessDetails {
  pid: number
  user: string
  state: string
  cpu: number
  mem: number
  rssKb: number
  threads: number
  started: string
  exe: string
  cwd: string
  command: string
  openFiles: number
}

export interface Pm2Process {
  id: number
  name: string
  namespace: string
  status: string
  pid: number | null
  uptimeMs: number | null
  restarts: number
  cpu: number
  memory: number
  mode: string
  script: string
  cwd: string
  version: string
  outLog: string
  errLog: string
}

export interface Pm2Report {
  available: boolean
  binary: string
  processes: Pm2Process[]
}

export interface Pm2Logs {
  id: number
  name: string
  outPath: string
  errPath: string
  stdout: string
  stderr: string
}

export type Pm2ActionKind = 'start' | 'stop' | 'restart' | 'reload' | 'delete'

export interface CronDeleteResult {
  source: string
  backup: string
  output: string
}

export interface CronBackupSummary {
  id: number
  timestamp: number
  profileId: string
  profileName: string
  source: string
  backupPath: string
  removed: number
  entries: string[]
}

export interface SuspectProcess {
  pid: number
  user: string
  exe: string
  started: string
  command: string
}

export interface SuspectFile {
  path: string
  mode: string
  owner: string
  size: number
  modified: string
}

export interface SuspectConnection {
  local: string
  remote: string
  ip: string
  port: number
  process: string
  pid: number | null
}

export interface IncidentScan {
  hostname: string
  generatedAt: number
  processes: SuspectProcess[]
  files: SuspectFile[]
  envHits: string[]
  connections: SuspectConnection[]
  authorizedKeys: string[]
  units: string[]
  shellHistory: string[]
  containers: string[]
}

export interface IncidentActionResult {
  ok: boolean
  output: string
}

export interface CronReport {
  hostname: string
  generatedAt: number
  serviceState: string
  entries: CronEntry[]
  timers: string[]
  atJobs: string[]
  errors: string[]
  recent: string[]
}

export interface SecurityFinding {
  id: string
  title: string
  severity: string
  category: string
  status: string
  detail: string
  evidence: string
  remediation: string
  fixable?: boolean
}

export interface SecurityFixResult {
  findingId: string
  ok: boolean
  output: string
}

export interface SecuritySummary {
  critical: number
  high: number
  medium: number
  low: number
  info: number
  passed: number
}

export interface SecurityReport {
  id: number | null
  timestamp: number
  profileId: string
  profileName: string
  hostname: string
  score: number
  summary: SecuritySummary
  findings: SecurityFinding[]
  cron: CronReport | null
  durationMs: number
}

export interface SecurityAuditSummary {
  id: number
  timestamp: number
  profileId: string
  profileName: string
  score: number
  critical: number
  high: number
  medium: number
  low: number
  findings: number
}

export interface SshKey {
  user: string
  path: string
  keyType: string
  comment: string
  fingerprint: string
  raw: string
}

export interface SshConfig {
  pubkeyAuthentication: string
  passwordAuthentication: string
  kbdInteractiveAuthentication: string
  permitRootLogin: string
  configTestOk: boolean
  dropinPresent: boolean
  dropinPath: string
  output: string
}

export interface SshActionResult {
  ok: boolean
  output: string
  config: SshConfig | null
}

export interface GenerateKeyRequest {
  algorithm: string
  bits?: number
  comment?: string
  passphrase?: string
  destinationPath?: string
}

export interface GeneratedKeyPair {
  algorithm: string
  bits?: number
  comment: string
  publicKey: string
  privateKey: string
  fingerprint: string
  savedPrivatePath?: string
  savedPublicPath?: string
}

export interface SaveKeyPairRequest {
  privateKey: string
  publicKey: string
  destinationPath: string
}

export interface SaveKeyPairResult {
  privatePath: string
  publicPath: string
}

export interface ExecutionLog {
  id: number
  timestamp: number
  profileId: string | null
  profileName: string | null
  category: string
  action: string
  target: string | null
  command: string | null
  status: string
  exitCode: number | null
  durationMs: number | null
  output: string | null
  error: string | null
  metadata: unknown
}

export interface LogQuery {
  profileId?: string
  category?: string
  status?: string
  search?: string
  limit?: number
  offset?: number
}

export interface LargeFile {
  path: string
  sizeHuman: string
  sizeBytes: number
}

export interface FileProperties {
  path: string
  fileType: string
  sizeBytes: number
  sizeHuman: string
  diskUsageHuman: string
  owner: string
  group: string
  mode: string
  modified: string
  accessed: string
  inode: number
  links: number
  target: string | null
}

export interface FileDeleteResult {
  path: string
  ok: boolean
  output: string
  exitCode: number
}

export interface ProcessKillResult {
  pid: number
  signal: string
  ok: boolean
  output: string
  exitCode: number
}

export interface MetricsSnapshot {
  timestamp: number
  hostname: string
  kernel: string
  uptimeSecs: number
  load1: number
  load5: number
  load15: number
  cpuTotal: number
  cores: CpuCore[]
  memTotalKb: number
  memUsedKb: number
  memAvailableKb: number
  swapTotalKb: number
  swapUsedKb: number
  netRxBps: number
  netTxBps: number
  diskTotalKb: number
  diskUsedKb: number
  processes: ProcessInfo[]
}

export interface WebServiceInfo {
  name: string
  installed: boolean
  binary: string
  version: string
  active: boolean
  serviceUnit: string
  configRoot: string
  configFile: string
  logFile: string
}

export interface ServiceStatus {
  service: string
  installed: boolean
  active: boolean
  state: string
  pid: number | null
  detail: string
}

export interface ConfigEntry {
  path: string
  size: number
  modified: string
  isSymlink?: boolean
}

export interface ConfigContent {
  path: string
  content: string
  truncated: boolean
}

export interface ServiceActionResult {
  ok: boolean
  action: string
  output: string
  exitCode: number
  backupPath: string | null
}

export interface ExecOutput {
  stdout: string
  stderr: string
  exitStatus: number
}

export type TabKind =
  | 'terminal'
  | 'monitor'
  | 'services'
  | 'audit'
  | 'database'
  | 'security'
  | 'network'
  | 'firewall'
export type TabStatus = 'connecting' | 'connected' | 'closed' | 'error'

export interface WorkspaceTab {
  id: string
  kind: TabKind
  title: string
  profileId: string
  sessionId?: string
  processPid?: number
  directory?: string
  status: TabStatus
  error?: string
}

export interface MetricsHistory {
  cpu: number[]
  mem: number[]
  rx: number[]
  tx: number[]
}

export type ShareMode = 'metadata' | 'secrets'

export interface ShareOptions {
  mode: ShareMode
  includeSshPassword: boolean
  includePrivateKey: boolean
  includePrivateKeyFile: boolean
  includePassphrase: boolean
  includeDatabase: boolean
  includeDatabasePassword: boolean
  includeHostKey: boolean
  expiresInSecs: number
  databaseOverride?: DbTarget | null
}

export interface SharePrepareResult {
  shareId: string
  passphrase: string
  mode: ShareMode
  expiresAt: number
  warnings: string[]
}

export interface ShareExportResult {
  path: string
  bytes: number
  sha256: string
  expiresAt: number
}

export interface ShareHeaderView {
  format: string
  version: number
  shareId: string
  createdAt: number
  expiresAt: number
  mode: ShareMode
  bytes: number
  expired: boolean
  needsPassphrase: boolean
}

export interface ShareConflictCandidate {
  profileId: string
  profileName: string
  host: string
  port: number
  username: string
  matchedBy: string
}

export interface ShareProfileSummary {
  name: string
  host: string
  port: number
  username: string
  authMethod: AuthMethod
  environment: string
  color: string
  tags: string[]
  keepaliveSecs: number
  connectTimeoutSecs: number
  retry: RetryPolicy
  pool: PoolSettings
  elevated: boolean
}

export interface ShareConnectionPreview {
  shareEntryId: string
  profile: ShareProfileSummary
  hasSshPassword: boolean
  hasPrivateKey: boolean
  hasPassphrase: boolean
  hasDatabasePassword: boolean
  needsCredentials: boolean
  keyPathHint: string | null
  hostKey: { fingerprint: string; algorithm?: string | null } | null
  database: DbTarget | null
  conflicts: ShareConflictCandidate[]
}

export interface SharePreview {
  shareId: string
  createdAt: number
  expiresAt: number
  mode: ShareMode
  origin?: { app: string; version: string; platform: string } | null
  connections: ShareConnectionPreview[]
}

export type ConflictPolicy = 'skip' | 'overwrite' | 'duplicate'

export interface ShareImportOptions {
  trustHostKey: boolean
  openDatabase: boolean
}

export interface ImportedEntryReport {
  shareEntryId: string
  profileId: string
  action: string
}

export interface SkippedEntryReport {
  shareEntryId: string
  existingProfileId: string | null
  reason: string
}

export interface HostKeyImportReport {
  host: string
  port: number
  fingerprint: string
  pinned: boolean
}

export interface EphemeralDatabase {
  profileId: string
  engine: string
  host: string
  port: number
  user: string
  password: string
  expiresAt: number
}

export interface ImportReport {
  shareId: string
  mode: ShareMode
  imported: ImportedEntryReport[]
  skipped: SkippedEntryReport[]
  needsCredentials: string[]
  hostKeys: HostKeyImportReport[]
  ephemeralDatabase: EphemeralDatabase | null
}

export interface ShareTarget {
  profile: Profile
  database?: DbTarget | null
  dbPassword?: string
}

export type CloudMode = 'local' | 'cloud'

export interface CloudConfigView {
  mode: CloudMode
  baseUrl: string
  dbName: string
  autoSync: boolean
  caPemPath: string
  lastVersion: number
  lastSha256: string
  lastSyncedAt: string
  hasToken: boolean
}

export interface CloudConfigInput {
  mode: CloudMode
  baseUrl: string
  dbName: string
  autoSync: boolean
  caPemPath: string
  token?: string
  clearToken: boolean
}

export interface CloudRemoteDatabase {
  name: string
  bytes: number
  sha256: string
  version: number
  updatedAt: string
  updatedBy: string
}

export interface CloudTestResult {
  baseUrl: string
  service: string
  serverVersion: number
  databaseCount: number
  remote: CloudRemoteDatabase | null
}

export interface CloudStatus {
  mode: CloudMode
  baseUrl: string
  dbName: string
  autoSync: boolean
  hasToken: boolean
  lastVersion: number
  lastSha256: string
  lastSyncedAt: string
  localSha256: string
  localBytes: number
  localChanges: boolean
  remote: CloudRemoteDatabase | null
  reachable: boolean
  error: string | null
}

export type CloudPushOutcome =
  | { kind: 'pushed'; version: number; sha256: string; syncedAt: string }
  | { kind: 'unchanged'; version: number; sha256: string }
  | { kind: 'conflict'; remoteVersion: number; remoteSha256: string; remoteUpdatedAt: string }

export type CloudPullOutcome =
  | { kind: 'pulled'; version: number; sha256: string; backupPath: string | null }
  | { kind: 'upToDate'; version: number; sha256: string }
