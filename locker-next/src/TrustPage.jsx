import { useEffect, useRef } from 'react'
import { ArrowLeft, ArrowUpRight, ShieldCheck } from 'lucide-react'
import BrandMark from './BrandMark'
import './TrustPage.css'

const updated = '30 November 2026'

const pages = {
  privacy: {
    eyebrow: 'PROJECT DRAFT / PRIVACY',
    title: 'Privacy, in plain language.',
    summary: 'This site presents recorded AWS EKS security activity from 30 Aug 2026. It has no persistent account database, signup form, analytics script, or live-cluster connection.',
    sections: [
      ['What this site handles', 'The dashboard shows AWS EKS security activity recorded on 30 Aug 2026. Google Cloud is not connected, so no GCP findings are shown. If you choose Google sign-in, Black Pearl receives your Google subject identifier, verified email address, and display name so it can show your profile for this browser tab. It does not request access to Gmail, Drive, or other Google services.'],
      ['Google sign-in', 'The browser sends the Google sign-in credential to the Black Pearl verifier, which checks it with Google’s published signing keys and configured web client ID. The raw credential is not saved or returned to the page. The profile stays in memory for the open tab and is cleared when you sign out or reload. There is no persistent account database or server session yet. Google processes the sign-in request under its own privacy terms.'],
      ['External font requests', 'The page requests Manrope, DM Mono, and IBM Plex Sans Condensed through Google Fonts. A browser contacts Google Fonts to retrieve the stylesheet and font files. Review Google’s privacy information and decide whether to self-host these fonts before public launch.'],
      ['Live product data', 'This site is not connected to a live Kubernetes cluster or cloud account. Do not enter secrets, production logs, or personal information here. Any future connected service needs a documented data map, retention period, access controls, and privacy contact.'],
      ['Requests and contact', 'Project contact: Aaroh Seth at aarohseth01@gmail.com. Intended jurisdiction: India. This site has no persistent profile store to search or delete; contact the project owner for questions about Google sign-in.'],
    ],
  },
  terms: {
    eyebrow: 'PROJECT DRAFT / TERMS',
    title: 'Terms for Black Pearl.',
    summary: 'These starter terms describe the current site. They are not a production service agreement.',
    sections: [
      ['Recorded security data', 'The dashboard includes AWS EKS results recorded on 30 Aug 2026. Google Cloud is not connected and has no findings recorded. This site does not monitor or protect a current cluster and must not be used to make current operational security decisions.'],
      ['No live actions', 'Buttons in the response centre only change local page state. They do not isolate workloads, revoke credentials, roll back releases, send notifications, or write to a production audit system.'],
      ['No account or payments', 'The current frontend does not provide account registration, subscriptions, purchases, or paid service features. Any future service terms, availability commitments, support terms, and refund rules need to be published before those features are offered.'],
      ['Details to complete', 'The project owner has supplied the name Aaroh Seth, contact email aarohseth01@gmail.com, and intended jurisdiction India. Confirm the legal business identity, public address, governing-law language, effective date, and final terms before public launch.'],
    ],
  },
  refunds: {
    eyebrow: 'PROJECT DRAFT / REFUNDS',
    title: 'A clear refund policy.',
    summary: 'Black Pearl does not currently sell subscriptions, accept payments, or offer paid services through this site.',
    sections: [
      ['No current purchases', 'There is nothing to purchase here, so no payment or refund can be requested through the site today.'],
      ['Before paid plans launch', 'If Black Pearl later offers a paid plan, the owner must publish the price, billing period, renewal and cancellation terms, refund eligibility, and a working support contact before taking payment.'],
      ['How requests will work', 'A real policy must explain how to submit a refund request, what information is needed to locate a transaction, how requests are reviewed, and when an approved refund is expected to appear.'],
      ['Project details to add', 'Add the legal business name, support address, applicable jurisdiction, and effective date before enabling any checkout or recurring billing.'],
    ],
  },
  cookies: {
    eyebrow: 'PROJECT DRAFT / COOKIES',
    title: 'A small cookie footprint.',
    summary: 'Black Pearl does not set its own analytics or advertising cookies. Google sign-in may use Google-managed browser cookies as part of its authentication flow.',
    sections: [
      ['What Black Pearl stores', 'The current app code does not write document.cookie, localStorage, or sessionStorage. The verified profile is held in memory for the open tab and is cleared on sign-out or reload.'],
      ['Font delivery', 'Typography is currently loaded from Google Fonts, so the browser makes requests to Google to receive font styles and files. See Google’s technical notes about how the Fonts API serves web fonts.'],
      ['Google sign-in', 'The Google Identity Services script loads on the profile page when a Google client ID is configured. Google may use its own cookies or similar browser technologies to complete authentication. Choosing not to sign in leaves the site usable without a Black Pearl profile.'],
      ['Consent banner', 'This site has no optional analytics or advertising tools. If a later release adds non-essential tracking, provide a real preference choice before those tools load and update this page.'],
      ['Before launch', 'Check the deployed site, hosting provider, Google Identity Services, fonts, and every third-party integration for cookies and similar storage. This draft describes the app behavior; deployment infrastructure may add its own storage.'],
    ],
  },
  'data-deletion': {
    eyebrow: 'PROJECT DRAFT / DATA REQUESTS',
    title: 'Data deletion requests.',
    summary: 'Google profile details are held only in the open tab; Black Pearl does not currently save them in an account database.',
    sections: [
      ['What to do on this site', 'Sign out or close/reload the tab to clear the displayed profile. The raw Google credential is not retained, and there is no stored Black Pearl account record to delete.'],
      ['Request channel', 'For a privacy or data request, contact Aaroh Seth at aarohseth01@gmail.com. This inbox must be monitored, and a persistent account deletion process must be built before Black Pearl stores user accounts.'],
      ['Project details', 'Project owner: Aaroh Seth. Intended jurisdiction: India. The owner should confirm the legal business identity, response process, and applicable timelines before public launch.'],
    ],
  },
}

function PolicyLink({ href, onNavigate, children }) {
  return <a href={href} onClick={(event) => { event.preventDefault(); onNavigate(href === '/' ? 'landing' : href.slice(1)) }}>{children}</a>
}

export default function TrustPage({ page, onNavigate }) {
  const content = pages[page] ?? pages.privacy
  const privacyContact = import.meta.env.VITE_PRIVACY_CONTACT?.trim() || 'aarohseth01@gmail.com'
  const titleRef = useRef(null)

  useEffect(() => { titleRef.current?.focus({ preventScroll: true }) }, [page])

  return (
    <main className="trust-page">
      <a className="trust-skip-link" href="#trust-content">Skip to policy content</a>
      <header className="trust-header">
        <PolicyLink href="/" onNavigate={onNavigate}><BrandMark className="trust-brand-icon" /><span className="trust-brand-copy"><span className="brand-wordmark">black pearl</span><small>SECURITY OPERATIONS</small></span></PolicyLink>
        <nav aria-label="Site navigation">
          <PolicyLink href="/" onNavigate={onNavigate}>Home</PolicyLink>
          <PolicyLink href="/dashboard" onNavigate={onNavigate}>Dashboard</PolicyLink>
          <PolicyLink href="/profile" onNavigate={onNavigate}>Profile</PolicyLink>
        </nav>
      </header>

      <div id="trust-content" className="trust-content">
        <div className="trust-eyebrow"><span />{content.eyebrow}</div>
        <h1 ref={titleRef} tabIndex={-1}>{content.title}</h1>
        <p className="trust-summary">{content.summary}</p>

        <div className="trust-draft-note" role="note">
          <ShieldCheck size={17} />
          <span><strong>Starter draft for project review.</strong> Owner contact and intended India jurisdiction are supplied; confirm legal identity and final wording before launch.</span>
        </div>

        <div className="trust-meta"><span>LAST UPDATED</span><time dateTime="2026-11-30">{updated}</time><span>·</span><span>PROJECT SITE</span></div>

        <div className="trust-sections">
          {content.sections.map(([heading, body], index) => (
            <section key={heading}>
              <span>{String(index + 1).padStart(2, '0')}</span>
              <div><h2>{heading}</h2><p>{body}</p></div>
            </section>
          ))}
        </div>

        {page === 'data-deletion' && (
          <div className="trust-request-channel">
            <span>PRIVACY CONTACT</span>
            {privacyContact
              ? <a href={`mailto:${privacyContact}?subject=Black%20Pearl%20data%20request`}>Email a data request <ArrowUpRight size={15} /></a>
              : <p>The request inbox is not configured yet. Add <code>VITE_PRIVACY_CONTACT</code> to the frontend environment before publishing a request channel.</p>}
          </div>
        )}

        {(page === 'privacy' || page === 'cookies') && (
          <p className="trust-source-link">Google Fonts delivery details: <a href="https://developers.google.com/fonts/docs/technical_considerations" target="_blank" rel="noreferrer">Google Fonts technical notes <ArrowUpRight size={13} /></a></p>
        )}

        <nav className="trust-policy-nav" aria-label="Other policies">
          <PolicyLink href="/privacy" onNavigate={onNavigate}>Privacy</PolicyLink>
          <PolicyLink href="/terms" onNavigate={onNavigate}>Terms</PolicyLink>
          <PolicyLink href="/refunds" onNavigate={onNavigate}>Refunds</PolicyLink>
          <PolicyLink href="/cookies" onNavigate={onNavigate}>Cookies</PolicyLink>
          <PolicyLink href="/data-deletion" onNavigate={onNavigate}>Data deletion</PolicyLink>
        </nav>
        <button className="trust-back" type="button" onClick={() => onNavigate('landing')}><ArrowLeft size={15} /> Back to Black Pearl</button>
      </div>

      <footer className="trust-footer"><span>BLACK PEARL / SECURITY OPERATIONS</span><span>RECORDED AWS ACTIVITY · NO LIVE CLOUD CONNECTION</span></footer>
    </main>
  )
}
