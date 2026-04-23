import React, { useState } from 'react'
import { registerAccount, requestPasswordReset, verifyOtpAndResetPassword } from '../api'

type ViewMode = 'login' | 'create' | 'forgot'
type ResetStep = 'request' | 'verify'

const EyeIcon = ({ open }: { open: boolean }) =>
  open ? (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
      <circle cx="12" cy="12" r="3"/>
    </svg>
  ) : (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
      <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
      <line x1="1" y1="1" x2="23" y2="23"/>
    </svg>
  )

const UserIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/>
    <circle cx="12" cy="7" r="4"/>
  </svg>
)

const LockIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
    <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
  </svg>
)

const MailIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/>
    <polyline points="22,6 12,13 2,6"/>
  </svg>
)

const KeyIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>
  </svg>
)

const ShieldIcon = () => (
  <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
    <polyline points="9,12 11,14 15,10"/>
  </svg>
)

function InputRow({ icon, children }: { icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="lp-input-row">
      <span className="lp-input-icon">{icon}</span>
      {children}
    </div>
  )
}

export default function Login(props: { onLogin: (username: string, password: string) => Promise<void>; error: string | null }) {
  const [viewMode, setViewMode] = useState<ViewMode>('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [localMessage, setLocalMessage] = useState<string | null>(null)
  const [localError, setLocalError] = useState<string | null>(null)

  const [newUsername, setNewUsername] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [createLoading, setCreateLoading] = useState(false)

  const [resetStep, setResetStep] = useState<ResetStep>('request')
  const [forgotIdentity, setForgotIdentity] = useState('')
  const [otpEmail, setOtpEmail] = useState('')
  const [otpCode, setOtpCode] = useState('')
  const [otpNewPassword, setOtpNewPassword] = useState('')
  const [forgotLoading, setForgotLoading] = useState(false)
  const [resetLoading, setResetLoading] = useState(false)

  function clearInfo() {
    setLocalError(null)
    setLocalMessage(null)
  }

  async function submitLogin(e: React.FormEvent) {
    e.preventDefault()
    clearInfo()
    setLoading(true)
    try {
      await props.onLogin(username, password)
    } finally {
      setLoading(false)
    }
  }

  async function submitCreateAccount(e: React.FormEvent) {
    e.preventDefault()
    clearInfo()
    const email = newEmail.trim().toLowerCase()
    if (!email) {
      setLocalError('Email is required for account creation')
      return
    }
    setCreateLoading(true)
    try {
      await registerAccount({ username: newUsername.trim(), password: newPassword, email })
      setLocalMessage('Account created. You can now sign in.')
      setViewMode('login')
      setUsername(newUsername.trim())
      setPassword('')
      setNewUsername(''); setNewEmail(''); setNewPassword('')
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err))
    } finally {
      setCreateLoading(false)
    }
  }

  async function submitForgotRequest(e: React.FormEvent) {
    e.preventDefault()
    clearInfo()
    setForgotLoading(true)
    try {
      const res = await requestPasswordReset(forgotIdentity.trim())
      setLocalMessage(res.message)
      if (res.email_hint) {
        setOtpEmail(res.email_hint)
      }
      setResetStep('verify')
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err))
    } finally {
      setForgotLoading(false)
    }
  }

  async function submitOtpVerify(e: React.FormEvent) {
    e.preventDefault()
    clearInfo()
    if (otpCode.trim().length !== 6) {
      setLocalError('Enter the 6-digit code sent to your email')
      return
    }
    if (otpNewPassword.length < 8) {
      setLocalError('New password must be at least 8 characters')
      return
    }
    setResetLoading(true)
    try {
      const emailForVerify = otpEmail.includes('*')
        ? forgotIdentity.trim()
        : otpEmail.trim()
      await verifyOtpAndResetPassword(emailForVerify, otpCode.trim(), otpNewPassword)
      setLocalMessage('Password reset successful. You can now sign in.')
      setViewMode('login')
      setResetStep('request')
      setPassword(''); setForgotIdentity(''); setOtpCode(''); setOtpNewPassword(''); setOtpEmail('')
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err))
    } finally {
      setResetLoading(false)
    }
  }

  return (
    <div className="lp-shell">
      {/* Animated background particles */}
      <div className="lp-bg-grid" aria-hidden="true" />
      <div className="lp-orb lp-orb-1" aria-hidden="true" />
      <div className="lp-orb lp-orb-2" aria-hidden="true" />
      <div className="lp-orb lp-orb-3" aria-hidden="true" />

      <div className="lp-card">
        {/* ── LEFT PANEL ────────────────────────────── */}
        <div className="lp-hero">
          <div className="lp-hero-inner">
            <div className="lp-logo">
              <ShieldIcon />
            </div>
            <div className="lp-brand">MMU NIDS</div>
            <h1 className="lp-tagline">Security Operations<br />Command Center</h1>
            <p className="lp-desc">
              AI-powered network intrusion detection. Monitor threats in real time, triage alerts, and protect your infrastructure.
            </p>
            <div className="lp-features">
              <div className="lp-feature-item">
                <span className="lp-feature-dot lp-dot-blue" />
                Real-time packet analysis
              </div>
              <div className="lp-feature-item">
                <span className="lp-feature-dot lp-dot-green" />
                ML-powered threat classification
              </div>
              <div className="lp-feature-item">
                <span className="lp-feature-dot lp-dot-purple" />
                Role-based analyst access
              </div>
              <div className="lp-feature-item">
                <span className="lp-feature-dot lp-dot-orange" />
                Live audit trail
              </div>
            </div>
          </div>
          <div className="lp-hero-footer">
            MMU Faculty of Science, Technology and Innovation
          </div>
        </div>

        {/* ── RIGHT PANEL ───────────────────────────── */}
        <div className="lp-form-panel">
          {/* Tab bar */}
          <div className="lp-tabs">
            {(['login', 'create', 'forgot'] as ViewMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                className={`lp-tab ${viewMode === mode ? 'lp-tab-active' : ''}`}
                onClick={() => { clearInfo(); setViewMode(mode) }}
              >
                {mode === 'login' ? 'Sign in' : mode === 'create' ? 'Register' : 'Reset'}
              </button>
            ))}
          </div>

          {/* Alerts */}
          {(props.error || localError) && (
            <div className="lp-alert lp-alert-error">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>
              {localError || props.error}
            </div>
          )}
          {localMessage && (
            <div className="lp-alert lp-alert-success">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><polyline points="20 6 9 17 4 12"/></svg>
              {localMessage}
            </div>
          )}

          {/* ── SIGN IN ── */}
          {viewMode === 'login' && (
            <form onSubmit={submitLogin} className="lp-form">
              <div className="lp-form-heading">Welcome back</div>
              <div className="lp-form-sub">Sign in to your SOC dashboard</div>
              <div className="lp-field">
                <label className="lp-label">Username</label>
                <InputRow icon={<UserIcon />}>
                  <input
                    className="lp-input"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="username"
                    placeholder="Enter your username"
                    required
                  />
                </InputRow>
              </div>
              <div className="lp-field">
                <label className="lp-label">Password</label>
                <InputRow icon={<LockIcon />}>
                  <input
                    className="lp-input"
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="current-password"
                    placeholder="Enter your password"
                    required
                  />
                  <button type="button" className="lp-eye-btn" onClick={() => setShowPassword((v) => !v)} aria-label="Toggle password">
                    <EyeIcon open={showPassword} />
                  </button>
                </InputRow>
              </div>
              <button className="lp-btn-primary" type="submit" disabled={loading}>
                {loading ? <span className="lp-spinner" /> : null}
                {loading ? 'Signing in…' : 'Sign in'}
              </button>
              <div className="lp-hint">
                No account?{' '}
                <button type="button" className="lp-link" onClick={() => { clearInfo(); setViewMode('create') }}>
                  Register here
                </button>
              </div>
            </form>
          )}

          {/* ── REGISTER ── */}
          {viewMode === 'create' && (
            <form onSubmit={submitCreateAccount} className="lp-form">
              <div className="lp-form-heading">Create account</div>
              <div className="lp-form-sub">Request viewer access for incident visibility</div>
              <div className="lp-field">
                <label className="lp-label">Username</label>
                <InputRow icon={<UserIcon />}>
                  <input className="lp-input" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required placeholder="Choose a username" />
                </InputRow>
              </div>
              <div className="lp-field">
                <label className="lp-label">Email</label>
                <InputRow icon={<MailIcon />}>
                  <input className="lp-input" type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} required placeholder="you@example.com" autoComplete="email" />
                </InputRow>
              </div>
              <div className="lp-field">
                <label className="lp-label">Password</label>
                <InputRow icon={<LockIcon />}>
                  <input className="lp-input" type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required placeholder="Min. 8 characters" autoComplete="new-password" />
                </InputRow>
              </div>
              <button className="lp-btn-primary" type="submit" disabled={createLoading}>
                {createLoading ? <span className="lp-spinner" /> : null}
                {createLoading ? 'Creating…' : 'Create account'}
              </button>
              <div className="lp-hint">
                Already have an account?{' '}
                <button type="button" className="lp-link" onClick={() => { clearInfo(); setViewMode('login') }}>
                  Sign in
                </button>
              </div>
            </form>
          )}

          {/* ── FORGOT PASSWORD — OTP FLOW ── */}
          {viewMode === 'forgot' && resetStep === 'request' && (
            <form onSubmit={submitForgotRequest} className="lp-form">
              <div className="lp-form-heading">Reset access</div>
              <div className="lp-form-sub">Enter your username or email — we'll send a 6-digit code to your registered email</div>
              <div className="lp-field">
                <label className="lp-label">Username or email</label>
                <InputRow icon={<MailIcon />}>
                  <input className="lp-input" value={forgotIdentity} onChange={(e) => setForgotIdentity(e.target.value)} required placeholder="username or email@domain.com" />
                </InputRow>
              </div>
              <button className="lp-btn-primary" type="submit" disabled={forgotLoading}>
                {forgotLoading ? <span className="lp-spinner" /> : null}
                {forgotLoading ? 'Sending code…' : 'Send OTP code'}
              </button>
              <div className="lp-hint">
                Remember your password?{' '}
                <button type="button" className="lp-link" onClick={() => { clearInfo(); setViewMode('login') }}>
                  Sign in
                </button>
              </div>
            </form>
          )}

          {viewMode === 'forgot' && resetStep === 'verify' && (
            <form onSubmit={submitOtpVerify} className="lp-form">
              <div className="lp-form-heading">Enter verification code</div>
              <div className="lp-form-sub">
                {otpEmail
                  ? <>A 6-digit code was sent to <strong>{otpEmail}</strong></>
                  : 'Check your email for the 6-digit code'}
              </div>
              <div className="lp-field">
                <label className="lp-label">6-digit OTP code</label>
                <InputRow icon={<KeyIcon />}>
                  <input
                    className="lp-input lp-input-otp"
                    value={otpCode}
                    onChange={(e) => {
                      const val = e.target.value.replace(/\D/g, '').slice(0, 6)
                      setOtpCode(val)
                    }}
                    required
                    placeholder="000000"
                    maxLength={6}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    style={{ letterSpacing: '0.35em', fontWeight: 700, fontSize: 20, textAlign: 'center' }}
                  />
                </InputRow>
              </div>
              <div className="lp-field">
                <label className="lp-label">New password</label>
                <InputRow icon={<LockIcon />}>
                  <input className="lp-input" type="password" value={otpNewPassword} onChange={(e) => setOtpNewPassword(e.target.value)} required placeholder="Min. 8 characters" autoComplete="new-password" />
                </InputRow>
              </div>
              <button className="lp-btn-primary" type="submit" disabled={resetLoading}>
                {resetLoading ? <span className="lp-spinner" /> : null}
                {resetLoading ? 'Resetting…' : 'Reset password'}
              </button>
              <div className="lp-hint">
                <button type="button" className="lp-link" onClick={() => { clearInfo(); setResetStep('request') }}>
                  Resend code
                </button>
                {' · '}
                <button type="button" className="lp-link" onClick={() => { clearInfo(); setResetStep('request'); setViewMode('login') }}>
                  Back to sign in
                </button>
              </div>
            </form>
          )}

          <div className="lp-footer">
            🔒 Protected by MMU NIDS access controls
          </div>
        </div>
      </div>
    </div>
  )
}
