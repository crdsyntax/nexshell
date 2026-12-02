import { useEffect, useState } from 'react'
import { useAppStore } from '@/store/useAppStore'
import { cloudService } from '@/services/cloud.service'
import type {
  CloudConfigInput,
  CloudConfigView,
  CloudMode,
  CloudPushOutcome,
  CloudStatus,
} from '@/types'
import {
  ACCENT_PALETTE_NAMES,
  getAccentColors,
  UI_FONT_OPTIONS,
} from '@/lib/themes'
import {
  CheckIcon,
  DatabaseIcon,
  DownloadIcon,
  MinusIcon,
  MonitorIcon,
  MoonIcon,
  NewspaperIcon,
  NotebookIcon,
  PaletteIcon,
  PlugIcon,
  PlusIcon,
  RefreshIcon,
  RulerIcon,
  SunIcon,
  TerminalIcon,
  UploadIcon,
  XIcon,
} from '@/components/Icons'

interface SettingsModalProps {
  open: boolean
  onClose: () => void
}

export function SettingsModal({ open, onClose }: SettingsModalProps) {
  const theme = useAppStore((state) => state.theme)
  const setTheme = useAppStore((state) => state.setTheme)
  const accentPalette = useAppStore((state) => state.accentPalette)
  const setAccentPalette = useAppStore((state) => state.setAccentPalette)
  const uiFontFamily = useAppStore((state) => state.uiFontFamily)
  const setUiFontFamily = useAppStore((state) => state.setUiFontFamily)
  const uiFontSize = useAppStore((state) => state.uiFontSize)
  const setUiFontSize = useAppStore((state) => state.setUiFontSize)
  const borderRadius = useAppStore((state) => state.borderRadius)
  const setBorderRadius = useAppStore((state) => state.setBorderRadius)

  if (!open) return null

  const isDark = theme === 'dark' || theme === 'editorial' || theme === 'terminal'

  return (
    <div
      className="settings-modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div className="settings-modal-card" role="dialog" aria-modal="true">
        <header className="settings-modal-header">
          <h2 className="settings-modal-title">
            <PaletteIcon size={18} />
            Appearance & Themes
          </h2>
          <button
            className="icon-button"
            onClick={onClose}
            aria-label="Close"
            title="Close"
          >
            <XIcon size={16} />
          </button>
        </header>

        <div className="settings-modal-body">
          {/* Theme Selector */}
          <section>
            <h3 className="settings-section-title">Theme</h3>
            <div className="settings-theme-row">
              <button
                type="button"
                className={`settings-theme-btn ${theme === 'dark' ? 'is-active' : ''}`}
                onClick={() => setTheme('dark')}
              >
                <MoonIcon size={14} />
                Dark
              </button>
              <button
                type="button"
                className={`settings-theme-btn ${theme === 'light' ? 'is-active' : ''}`}
                onClick={() => setTheme('light')}
              >
                <SunIcon size={14} />
                Light
              </button>
              <button
                type="button"
                className={`settings-theme-btn ${theme === 'paper' ? 'is-active' : ''}`}
                onClick={() => setTheme('paper')}
              >
                <NotebookIcon size={14} />
                Paper
              </button>
              <button
                type="button"
                className={`settings-theme-btn ${theme === 'editorial' ? 'is-active' : ''}`}
                onClick={() => setTheme('editorial')}
              >
                <NewspaperIcon size={14} />
                Editorial
              </button>
              <button
                type="button"
                className={`settings-theme-btn ${theme === 'terminal' ? 'is-active' : ''}`}
                onClick={() => setTheme('terminal')}
              >
                <TerminalIcon size={14} />
                Terminal
              </button>
            </div>

            {(theme === 'paper' || theme === 'editorial' || theme === 'terminal') && (
              <p className="settings-theme-desc">
                {theme === 'paper'
                  ? 'Brutalist paper look from the landing page: warm background, black hairlines, ink accents.'
                  : theme === 'editorial'
                    ? 'Editorial noir: serif type on warm charcoal, high contrast, no pastels.'
                    : 'Terminal dev-tool look from the landing: dark, monospace, green accent.'}{' '}
                The accent palette below works in every theme.
              </p>
            )}
          </section>

          {/* Accent Color */}
          <section>
            <h3 className="settings-section-title">
              <PaletteIcon size={15} />
              Accent Color
            </h3>
            <div className="settings-accent-row">
              {ACCENT_PALETTE_NAMES.map((name) => {
                const colors = getAccentColors(name, isDark)
                const isActive = accentPalette === name
                return (
                  <button
                    key={name}
                    type="button"
                    className={`settings-accent-btn ${isActive ? 'is-active' : ''}`}
                    onClick={() => setAccentPalette(name)}
                  >
                    <div
                      className="settings-accent-swatch"
                      style={{ backgroundColor: colors.accent }}
                    >
                      {isActive && <CheckIcon size={14} />}
                    </div>
                    <span className="settings-accent-label">{name}</span>
                  </button>
                )
              })}
            </div>
          </section>

          {/* UI Font */}
          <section>
            <h3 className="settings-section-title">
              <MonitorIcon size={15} />
              UI Font
            </h3>
            <div className="settings-font-chips">
              {UI_FONT_OPTIONS.map((opt) => {
                const active = uiFontFamily === opt.value
                return (
                  <button
                    key={opt.value}
                    type="button"
                    className={`settings-font-chip ${active ? 'is-active' : ''}`}
                    onClick={() => setUiFontFamily(opt.value)}
                    style={{ fontFamily: opt.value }}
                  >
                    {opt.label}
                  </button>
                )
              })}
              <button
                type="button"
                className={`settings-font-chip ${uiFontFamily.includes('Inter Tight') ? 'is-active' : ''}`}
                onClick={() =>
                  setUiFontFamily(
                    "'Inter Tight', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
                  )
                }
              >
                Default
              </button>
            </div>

            <div style={{ marginTop: 8 }}>
              <label style={{ fontSize: '11px', color: 'var(--muted-2)', display: 'block', marginBottom: 4 }}>
                Custom font family
              </label>
              <input
                type="text"
                value={uiFontFamily}
                onChange={(e) => setUiFontFamily(e.target.value)}
                placeholder="e.g. 'Poppins', sans-serif"
                spellCheck={false}
                style={{ width: '100%' }}
              />
            </div>

            <div style={{ marginTop: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11.5px', color: 'var(--muted)' }}>
                <span>Font Size</span>
                <strong>{uiFontSize}px</strong>
              </div>
              <div className="settings-slider-row">
                <button
                  type="button"
                  className="settings-slider-btn"
                  onClick={() => setUiFontSize(Math.max(10, uiFontSize - 1))}
                  disabled={uiFontSize <= 10}
                >
                  <MinusIcon size={13} />
                </button>
                <input
                  type="range"
                  min={10}
                  max={24}
                  step={1}
                  value={uiFontSize}
                  onChange={(e) => setUiFontSize(Number(e.target.value))}
                  className="settings-range-input"
                />
                <button
                  type="button"
                  className="settings-slider-btn"
                  onClick={() => setUiFontSize(Math.min(24, uiFontSize + 1))}
                  disabled={uiFontSize >= 24}
                >
                  <PlusIcon size={13} />
                </button>
              </div>
            </div>
          </section>

          {/* Border Radius */}
          <section>
            <h3 className="settings-section-title">
              <RulerIcon size={15} />
              Border Radius
            </h3>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11.5px', color: 'var(--muted)' }}>
              <span>Corner Radius</span>
              <strong>{borderRadius}px</strong>
            </div>
            <div className="settings-slider-row">
              <button
                type="button"
                className="settings-slider-btn"
                onClick={() => setBorderRadius(Math.max(0, borderRadius - 1))}
                disabled={borderRadius <= 0}
              >
                <MinusIcon size={13} />
              </button>
              <input
                type="range"
                min={0}
                max={16}
                step={1}
                value={borderRadius}
                onChange={(e) => setBorderRadius(Number(e.target.value))}
                className="settings-range-input"
              />
              <button
                type="button"
                className="settings-slider-btn"
                onClick={() => setBorderRadius(Math.min(16, borderRadius + 1))}
                disabled={borderRadius >= 16}
              >
                <PlusIcon size={13} />
              </button>
            </div>
          </section>

          <CloudDatabaseSection />
        </div>
      </div>
    </div>
  )
}

type CloudBusy =
  | 'idle'
  | 'saving'
  | 'testing'
  | 'uploading'
  | 'downloading'

interface CloudMessage {
  kind: 'ok' | 'error' | 'info'
  text: string
}

type CloudConflict = Extract<CloudPushOutcome, { kind: 'conflict' }>

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function formatTimestamp(value: string): string {
  if (!value) return 'never'
  return value.replace('T', ' ').replace('Z', ' UTC')
}

function shortSha(value: string | undefined): string {
  if (!value) return '—'
  return value.length > 16 ? `${value.slice(0, 12)}…` : value
}

function CloudDatabaseSection() {
  const config = useAppStore((state) => state.cloudConfig)
  const status = useAppStore((state) => state.cloudStatus)
  const setCloudConfig = useAppStore((state) => state.setCloudConfig)
  const setCloudStatus = useAppStore((state) => state.setCloudStatus)

  const [mode, setMode] = useState<CloudMode>('local')
  const [baseUrl, setBaseUrl] = useState('https://201.32.132.155:8443')
  const [dbName, setDbName] = useState('nexshell.db')
  const [autoSync, setAutoSync] = useState(false)
  const [token, setToken] = useState('')
  const [hasToken, setHasToken] = useState(false)
  const [busy, setBusy] = useState<CloudBusy>('idle')
  const [message, setMessage] = useState<CloudMessage | null>(null)
  const [conflict, setConflict] = useState<CloudConflict | null>(null)

  const apply = (view: CloudConfigView) => {
    setCloudConfig(view)
    setMode(view.mode)
    setBaseUrl(view.baseUrl)
    setDbName(view.dbName)
    setAutoSync(view.autoSync)
    setHasToken(view.hasToken)
  }

  useEffect(() => {
    let alive = true
    cloudService
      .getConfig()
      .then((view) => {
        if (!alive) return
        apply(view)
        void cloudService
          .status()
          .then((next: CloudStatus) => {
            if (alive) setCloudStatus(next)
          })
          .catch(() => {
            if (alive) setCloudStatus(null)
          })
      })
      .catch((error: unknown) => {
        if (alive) setMessage({ kind: 'error', text: errorText(error) })
      })
    return () => {
      alive = false
    }
  }, [setCloudConfig, setCloudStatus])

  const refreshStatus = async () => {
    try {
      const next = await cloudService.status()
      setCloudStatus(next)
    } catch (error) {
      setCloudStatus(null)
      setMessage({ kind: 'error', text: errorText(error) })
    }
  }

  const persist = async (overrides: Partial<CloudConfigInput> = {}) => {
    const input: CloudConfigInput = {
      mode,
      baseUrl: baseUrl.trim(),
      dbName: dbName.trim(),
      autoSync,
      caPemPath: config?.caPemPath ?? '',
      clearToken: false,
      ...overrides,
    }
    const typedToken = token.trim()
    if (typedToken && !input.clearToken) input.token = typedToken
    const view = await cloudService.setConfig(input)
    apply(view)
    if (!input.clearToken) setToken('')
    return view
  }

  const save = async (clearToken = false) => {
    setBusy('saving')
    setMessage(null)
    setConflict(null)
    try {
      await persist({ clearToken })
      setMessage({
        kind: 'ok',
        text: clearToken ? 'Cloud token removed.' : 'Cloud configuration saved.',
      })
      await refreshStatus()
    } catch (error) {
      setMessage({ kind: 'error', text: errorText(error) })
    } finally {
      setBusy('idle')
    }
  }

  const testConnection = async () => {
    setBusy('testing')
    setMessage(null)
    try {
      const result = await cloudService.test(baseUrl.trim(), token.trim() || undefined)
      const remote = result.remote
        ? `${result.remote.name} v${result.remote.version}`
        : 'nexshell.db not created yet'
      setMessage({
        kind: 'ok',
        text: `Connected to ${result.service} (API v${result.serverVersion}); ${result.databaseCount} database(s) visible; ${remote}.`,
      })
      await refreshStatus()
    } catch (error) {
      setMessage({ kind: 'error', text: errorText(error) })
    } finally {
      setBusy('idle')
    }
  }

  const upload = async (force = false) => {
    setBusy('uploading')
    setMessage(null)
    setConflict(null)
    try {
      await persist()
      const outcome = await cloudService.push(force)
      if (outcome.kind === 'pushed') {
        setMessage({
          kind: 'ok',
          text: `Uploaded version ${outcome.version} (${shortSha(outcome.sha256)}).`,
        })
      } else if (outcome.kind === 'unchanged') {
        setMessage({
          kind: 'info',
          text: `Already in sync at version ${outcome.version}.`,
        })
      } else {
        setConflict(outcome)
        setMessage({
          kind: 'error',
          text: `Upload conflict: the server is at version ${outcome.remoteVersion}. Download it or force the upload.`,
        })
      }
      await refreshStatus()
    } catch (error) {
      setMessage({ kind: 'error', text: errorText(error) })
    } finally {
      setBusy('idle')
    }
  }

  const download = async () => {
    setBusy('downloading')
    setMessage(null)
    setConflict(null)
    try {
      await persist()
      const outcome = await cloudService.pull()
      if (outcome.kind === 'pulled') {
        setMessage({
          kind: 'ok',
          text: `Downloaded version ${outcome.version} (${shortSha(outcome.sha256)}). Backup: ${outcome.backupPath ?? 'none'}.`,
        })
      } else {
        setMessage({
          kind: 'info',
          text: `Local database already matches version ${outcome.version}.`,
        })
      }
      await refreshStatus()
    } catch (error) {
      setMessage({ kind: 'error', text: errorText(error) })
    } finally {
      setBusy('idle')
    }
  }

  const idle = busy === 'idle'
  const canSync = mode === 'cloud' && idle
  const canTest = idle && (hasToken || token.trim().length > 0)

  return (
    <section className="cloud-section">
      <h3 className="settings-section-title">
        <DatabaseIcon size={15} />
        Cloud database
      </h3>
      <p className="cloud-note">
        The database always lives locally. Cloud mode mirrors <code>nexshell.db</code> to the
        dbhub server over HTTPS, pinned to the configured CA.
      </p>

      <div className="cloud-mode-row">
        <button
          type="button"
          className={`settings-theme-btn ${mode === 'local' ? 'is-active' : ''}`}
          onClick={() => setMode('local')}
          disabled={!idle}
        >
          Local
        </button>
        <button
          type="button"
          className={`settings-theme-btn ${mode === 'cloud' ? 'is-active' : ''}`}
          onClick={() => setMode('cloud')}
          disabled={!idle}
        >
          Cloud
        </button>
      </div>

      <div className="cloud-grid">
        <label className="field field--wide">
          <span>Server URL</span>
          <input
            type="url"
            value={baseUrl}
            onChange={(event) => setBaseUrl(event.target.value)}
            placeholder="https://host:8443"
            spellCheck={false}
            disabled={!idle}
          />
        </label>

        <label className="field field--wide">
          <span>
            App token <em>{hasToken ? 'stored and encrypted' : 'required for cloud mode'}</em>
          </span>
          <input
            type="password"
            value={token}
            onChange={(event) => setToken(event.target.value)}
            placeholder={hasToken ? '••••••••' : 'Paste the app token'}
            autoComplete="new-password"
            spellCheck={false}
            disabled={!idle}
          />
        </label>

        <label className="field">
          <span>Database</span>
          <input value={dbName} readOnly spellCheck={false} />
        </label>

        <label className="field cloud-toggle-field">
          <span>Automatic sync</span>
          <span className="cloud-toggle">
            <input
              type="checkbox"
              checked={autoSync}
              onChange={(event) => setAutoSync(event.target.checked)}
              disabled={!idle}
            />
            <span>Pull at startup, upload 5 s after changes</span>
          </span>
        </label>
      </div>

      <div className="cloud-actions">
        <button
          type="button"
          className="ghost-button"
          onClick={() => void testConnection()}
          disabled={!canTest}
        >
          <PlugIcon size={13} />
          Test connection
        </button>
        <button
          type="button"
          className="primary-button"
          onClick={() => void save(false)}
          disabled={!idle}
        >
          Save
        </button>
        {hasToken && (
          <button
            type="button"
            className="ghost-button"
            onClick={() => void save(true)}
            disabled={!idle}
            title="Delete the stored token"
          >
            Clear token
          </button>
        )}
      </div>

      <div className="cloud-actions">
        <button
          type="button"
          className="primary-button"
          onClick={() => void upload(false)}
          disabled={!canSync}
        >
          <UploadIcon size={13} />
          Upload
        </button>
        <button
          type="button"
          className="ghost-button"
          onClick={() => void download()}
          disabled={!canSync}
        >
          <DownloadIcon size={13} />
          Download
        </button>
        <button
          type="button"
          className="ghost-button"
          onClick={() => void refreshStatus()}
          disabled={!idle}
        >
          <RefreshIcon size={13} />
          Refresh status
        </button>
        {conflict && (
          <button
            type="button"
            className="ghost-button cloud-force"
            onClick={() => void upload(true)}
            disabled={!idle}
          >
            Force upload over v{conflict.remoteVersion}
          </button>
        )}
      </div>

      {message && <p className={`cloud-message is-${message.kind}`}>{message.text}</p>}

      <div className="cloud-status">
        <div className="cloud-status-head">
          <span className={`cloud-dot ${status?.reachable ? 'is-ok' : 'is-idle'}`} />
          <strong>{status?.reachable ? 'Connected' : 'Local'}</strong>
          <span className="cloud-status-mode">
            {status ? (status.mode === 'cloud' ? 'Cloud mirror' : 'Local only') : 'Status unavailable'}
          </span>
        </div>
        {status ? (
          <dl className="cloud-status-grid">
            <div>
              <dt>Last sync</dt>
              <dd>{formatTimestamp(status.lastSyncedAt)}</dd>
            </div>
            <div>
              <dt>Local version</dt>
              <dd>{status.lastVersion}</dd>
            </div>
            <div>
              <dt>Remote version</dt>
              <dd>{status.remote ? status.remote.version : '—'}</dd>
            </div>
            <div>
              <dt>Local SHA-256</dt>
              <dd>
                <code>{shortSha(status.localSha256)}</code>
              </dd>
            </div>
            <div>
              <dt>Remote SHA-256</dt>
              <dd>
                <code>{shortSha(status.remote?.sha256)}</code>
              </dd>
            </div>
            <div>
              <dt>Local size</dt>
              <dd>{status.localBytes} bytes</dd>
            </div>
          </dl>
        ) : (
          <p className="cloud-status-empty">No status yet.</p>
        )}
        {status?.localChanges && (
          <p className="cloud-message is-info">
            Local changes are not uploaded yet; a download would be rejected until they are.
          </p>
        )}
        {status?.error && <p className="cloud-message is-error">{status.error}</p>}
      </div>
    </section>
  )
}
