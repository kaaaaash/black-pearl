import { useEffect, useRef } from 'react'
import { ArrowLeft, ArrowUpRight, BadgeCheck, CircleUserRound, LogOut, ShieldCheck } from 'lucide-react'
import GoogleSignInButton from './GoogleSignInButton'
import BrandMark from './BrandMark'
import './ProfilePage.css'

function initials(profile) {
  return String(profile?.name || profile?.email || 'OP')
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join('') || 'OP'
}

export default function ProfilePage({ profile, busy, error, onCredential, onGoogleLoadError, onSignOut, onNavigate }) {
  const titleRef = useRef(null)
  const clientId = import.meta.env.VITE_GOOGLE_CLIENT_ID?.trim()
  const secureOrigin = window.isSecureContext || ['localhost', '127.0.0.1', '::1'].includes(window.location.hostname)

  useEffect(() => { titleRef.current?.focus({ preventScroll: true }) }, [])

  return (
    <main className="profile-page">
      <a className="profile-skip-link" href="#profile-content">Skip to profile</a>
      <header className="profile-header">
        <button type="button" className="profile-brand" onClick={() => onNavigate('landing')}>
          <BrandMark className="profile-brand-icon" />
          <span className="profile-brand-copy"><span className="brand-wordmark">black pearl</span><small>OPERATOR ACCOUNT</small></span>
        </button>
        <nav aria-label="Profile navigation">
          <button type="button" onClick={() => onNavigate('dashboard')}>Dashboard</button>
          <button type="button" onClick={() => onNavigate('landing')}>Home</button>
        </nav>
      </header>

      <div className="profile-content" id="profile-content">
        <div className="profile-kicker"><span /> ACCOUNT / PROFILE</div>
        <h1 ref={titleRef} tabIndex={-1}>Your operator profile.</h1>
        <p className="profile-intro">Use Google to confirm your identity. Your sign-in stays in this browser tab and does not unlock live cluster access.</p>

        <section className="profile-card" aria-labelledby="profile-card-title">
          {profile ? (
            <>
              <div className="profile-avatar" aria-hidden="true">{initials(profile)}</div>
              <div className="profile-card-copy">
                <span className="profile-kicker">VERIFIED GOOGLE IDENTITY</span>
                <h2 id="profile-card-title">{profile.name || 'Black Pearl operator'}</h2>
                <p>{profile.email}</p>
                <span className="profile-verified"><BadgeCheck size={15} /> Email verified by Google</span>
              </div>
              <button className="profile-signout" type="button" onClick={onSignOut} disabled={busy}>
                <LogOut size={15} /> Sign out
              </button>
            </>
          ) : (
            <>
              <div className="profile-avatar profile-avatar-empty" aria-hidden="true"><CircleUserRound size={25} /></div>
              <div className="profile-card-copy">
                <span className="profile-kicker">NO OPERATOR SIGNED IN</span>
                <h2 id="profile-card-title">Sign in to set up your profile.</h2>
                <p>Black Pearl receives your verified Google name and email for this tab only.</p>
              </div>
              {clientId && secureOrigin && (
                <div className={`profile-google-slot ${busy ? 'is-busy' : ''}`} aria-busy={busy}>
                  <GoogleSignInButton clientId={clientId} onCredential={onCredential} onError={onGoogleLoadError} />
                </div>
              )}
            </>
          )}
        </section>

        {busy && <p className="profile-status" role="status">Verifying your Google account…</p>}
        {error && <p className="profile-error" role="alert">{error}</p>}

        {!profile && !clientId && (
          <div className="profile-notice" role="note">
            <ShieldCheck size={18} />
            <div><strong>Google sign-in needs a web client ID.</strong><p>Add the same Google OAuth client ID to <code>VITE_GOOGLE_CLIENT_ID</code> in <code>locker-next/.env.local</code> and <code>GOOGLE_CLIENT_ID</code> in the repository’s `.env`, then restart Vite and the Kraken API.</p></div>
          </div>
        )}
        {!profile && clientId && !secureOrigin && (
          <div className="profile-notice" role="note">
            <ShieldCheck size={18} />
            <div><strong>This address needs HTTPS for Google sign-in.</strong><p>Google allows plain HTTP only on localhost during development. The phone address `10.52.90.68:5173` needs an HTTPS domain or secure tunnel before Google sign-in can run.</p></div>
          </div>
        )}

        <div className="profile-details">
          <article><span>01 / SIGN-IN</span><h3>Google verifies the account.</h3><p>The server checks the Google ID token before showing a verified profile. The raw token is not saved or sent back to the page.</p></article>
          <article><span>02 / SESSION</span><h3>Tab-only profile.</h3><p>Name and email live in memory for this tab. Reloading or signing out clears the profile; there is no persistent account or session database yet.</p></article>
          <article><span>03 / ACCESS</span><h3>No production permissions.</h3><p>Signing in does not connect AWS or Google Cloud, authorize cluster actions, or grant access to a live environment.</p></article>
        </div>

        <footer className="profile-footer">
          <button type="button" onClick={() => onNavigate('landing')}><ArrowLeft size={14} /> Back to Black Pearl</button>
          <button type="button" onClick={() => onNavigate('privacy')}>Privacy and data use <ArrowUpRight size={14} /></button>
        </footer>
      </div>
    </main>
  )
}
