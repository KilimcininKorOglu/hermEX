import DOMPurify from 'isomorphic-dompurify'

// Module flags driving the shared afterSanitizeAttributes hook. They are set just
// around a sanitizeEmailBody() call so remote-image blocking is opt-in per render.
let blockRemoteImages = false
let remoteWasBlocked = false

// Single afterSanitizeAttributes hook: injects rel="noopener noreferrer" on
// target="_blank" links (CWE-1022), and, when blocking is on, neutralizes
// remote images (http/https or protocol-relative) so tracking pixels do not load.
// Inline images (cid:/data:) are kept untouched.
DOMPurify.addHook('afterSanitizeAttributes', (node) => {
  const el = node as Element
  if (el.tagName === 'A' && el.getAttribute('target') === '_blank') {
    el.setAttribute('rel', 'noopener noreferrer')
  }
  if (blockRemoteImages && el.tagName === 'IMG') {
    const src = el.getAttribute('src') || ''
    if (/^(?:https?:)?\/\//i.test(src) || /^\/api\/v1\/privacy\/image-proxy(?:\?|$)/i.test(src)) {
      remoteWasBlocked = true
      el.removeAttribute('src')
    }
  }
})

const EMAIL_SANITIZE_CONFIG = {
  ALLOWED_TAGS: [
    'html', 'body', 'head', 'style',
    'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'p', 'br', 'hr',
    'ul', 'ol', 'li', 'dl', 'dt', 'dd',
    'blockquote', 'pre', 'code',
    'a', 'img', 'figure', 'figcaption',
    'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td',
    'div', 'span', 'section', 'article', 'header', 'footer', 'nav', 'aside', 'main',
    'strong', 'b', 'em', 'i', 'u', 's', 'strike', 'del', 'ins',
    'sup', 'sub',
    'q', 'cite', 'abbr', 'acronym', 'mark',
    'details', 'summary',
  ],
  ALLOWED_ATTR: [
    'href', 'src', 'alt', 'title', 'class', 'id',
    'width', 'height', 'colspan', 'rowspan',
    'target', 'rel',
    'style',
  ],
  ALLOW_DATA_ATTR: false,
  ADD_ATTR: ['target'],
  FORBID_TAGS: ['script', 'style', 'iframe', 'form', 'input', 'button', 'object', 'embed'],
  FORBID_ATTR: ['onerror', 'onload', 'onclick', 'onmouseover', 'onfocus', 'onblur', 'onchange', 'onsubmit'],
  // Keep cid:/data: images for inline rendering; drop javascript: and the like.
  //
  // The trailing alternative admits scheme-less (relative) URLs, and the ':' in
  // its exclusion class is what makes it do only that. Without it, "javascript"
  // matches [a-z]+ and the ':' matches the exclusion, so EVERY scheme is admitted
  // and the allowlist in front of it decides nothing.
  ALLOWED_URI_REGEXP: /^(?:(?:https?|mailto|tel|cid|data):|[^a-z]|[a-z+\-.]+(?:[^a-z+\-.:]|$))/i,
}

/**
 * Sanitizes HTML content to prevent XSS attacks (strict DOMPurify config).
 */
export function sanitizeHTML(dirty: string): string {
  return DOMPurify.sanitize(dirty, EMAIL_SANITIZE_CONFIG)
}

/**
 * Sanitizes an email body and, when blockRemote is true, neutralizes remote
 * images so tracking pixels do not load on open. blockedRemote reports whether
 * anything was blocked, so the reader can offer a "show images" affordance.
 */
export function sanitizeEmailBody(dirty: string, blockRemote: boolean): { html: string; blockedRemote: boolean } {
  blockRemoteImages = blockRemote
  remoteWasBlocked = false
  try {
    const html = DOMPurify.sanitize(dirty, EMAIL_SANITIZE_CONFIG)
    return { html, blockedRemote: remoteWasBlocked }
  } finally {
    blockRemoteImages = false
  }
}

/**
 * Escapes a plain-text body so an HTML sink renders it as the text it is. A
 * text/plain message is not markup: without this, a sender's literal "<b>x</b>"
 * renders as bold, "&lt;" displays as "<", and "a < b" is parsed as a tag and
 * disappears.
 */
export function escapeTextBody(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

/**
 * Sanitizes a clipboard or drag payload before it is inserted into an editable
 * surface. A browser drops the raw fragment straight into the live DOM, so an
 * element that fires on insertion (img/onerror, svg/onload) would execute in this
 * origin before any value prop, and therefore any sanitizer call site, sees it.
 * A payload with no HTML flavour is escaped so plain text cannot introduce markup.
 */
export function sanitizeClipboard(html: string, text: string): string {
  if (html.trim() !== '') {
    return sanitizeHTML(html)
  }
  return escapeTextBody(text).replace(/\r\n|\r|\n/g, '<br>')
}

/**
 * Reports whether a URL is safe to write into an href. A relative URL has no
 * scheme and passes; a scheme is admitted only from the allowlist. Control
 * characters are dropped before the test because a URL parser ignores them, so
 * "java\tscript:" navigates exactly like "javascript:".
 */
export function isSafeLinkURL(url: string): boolean {
  const bare = Array.from(url).filter((ch) => ch.charCodeAt(0) > 0x20).join('')
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(bare)
  return !scheme || ['http', 'https', 'mailto', 'tel'].includes(scheme[1].toLowerCase())
}

/**
 * Sanitizes plain text for safe display (strips all HTML).
 */
export function sanitizeText(dirty: string): string {
  return DOMPurify.sanitize(dirty, {
    ALLOWED_TAGS: [],
    ALLOWED_ATTR: [],
  })
}
