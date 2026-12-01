import { useEffect, useRef } from 'react'

let googleScriptPromise
let initializedClientId
let currentCredentialHandler

function loadGoogleIdentity() {
  if (window.google?.accounts?.id) return Promise.resolve(window.google)
  if (googleScriptPromise) return googleScriptPromise

  googleScriptPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-google-identity]')
    const script = existing || document.createElement('script')
    script.src = 'https://accounts.google.com/gsi/client'
    script.async = true
    script.defer = true
    script.dataset.googleIdentity = 'true'
    script.onload = () => window.google?.accounts?.id
      ? resolve(window.google)
      : reject(new Error('Google sign-in loaded without its identity service.'))
    script.onerror = () => reject(new Error('Google sign-in could not load. Check the internet connection and try again.'))
    if (!existing) document.head.appendChild(script)
  })

  return googleScriptPromise
}

export default function GoogleSignInButton({ clientId, onCredential, onError }) {
  const containerRef = useRef(null)
  const credentialHandlerRef = useRef(onCredential)
  const errorHandlerRef = useRef(onError)

  useEffect(() => { credentialHandlerRef.current = onCredential }, [onCredential])
  useEffect(() => { errorHandlerRef.current = onError }, [onError])

  useEffect(() => {
    let active = true
    currentCredentialHandler = (credential) => credentialHandlerRef.current?.(credential)
    window.__blackPearlGoogleCredential = (response) => {
      if (response?.credential) currentCredentialHandler?.(response.credential)
    }

    loadGoogleIdentity()
      .then((google) => {
        if (!active || !containerRef.current) return
        if (initializedClientId !== clientId) {
          google.accounts.id.initialize({
            client_id: clientId,
            callback: window.__blackPearlGoogleCredential,
            auto_select: false,
            context: 'signin',
            ux_mode: 'popup',
          })
          initializedClientId = clientId
        }
        containerRef.current.replaceChildren()
        google.accounts.id.renderButton(containerRef.current, {
          type: 'standard',
          theme: 'filled_black',
          size: 'large',
          shape: 'pill',
          text: 'continue_with',
          width: Math.max(220, Math.min(360, containerRef.current.clientWidth || 320)),
        })
      })
      .catch((error) => {
        if (active) errorHandlerRef.current?.(error.message)
      })

    return () => {
      active = false
      if (currentCredentialHandler) currentCredentialHandler = null
      containerRef.current?.replaceChildren()
    }
  }, [clientId])

  return <div className="google-signin-mount" ref={containerRef} aria-label="Continue with Google" />
}
