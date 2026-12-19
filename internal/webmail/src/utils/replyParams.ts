// Reply, reply-all and forward all open the composer through a query string.
// Building it is where the rules live (subject prefixing, who ends up in Cc,
// whether the original is quoted), so it sits here as pure functions the tests
// can drive directly.

// ReplySource is the part of a read message these builders need.
export interface ReplySource {
  from: string
  fromEmail: string
  to: string[]
  cc?: string[]
  subject: string
  date: string
  content: string
}

// QuoteLabels are the localized strings the caller resolves; keeping them as
// arguments leaves these functions free of the i18n context.
export interface QuoteLabels {
  replyHeader: string // already interpolated with sender and date
  forwardedMessage: string
  from: string
  date: string
  subject: string
  to: string
}

// prefixOnce adds a prefix unless the subject already carries it, so a thread
// does not accumulate "Re: Re: Re:".
function prefixOnce(subject: string, prefix: string): string {
  return subject.startsWith(prefix) ? subject : `${prefix}${subject}`
}

// quotedBody is the reply quote: a blank line, the attribution, then the
// original message.
function quotedBody(src: ReplySource, labels: QuoteLabels): string {
  return `\n\n${labels.replyHeader}\n${src.content}`
}

function extractEmail(raw: string): string {
  const m = raw.match(/<([^>]+)>/) // "Name <addr>" carries the address in brackets
  return (m ? m[1] : raw).trim()
}

function findMatchingIdentity(src: ReplySource, ownIdentities?: string[]): string | null {
  if (!ownIdentities || ownIdentities.length === 0) return null
  const ownMap = new Map<string, string>()
  for (const addr of ownIdentities) {
    const clean = addr.trim()
    if (clean) ownMap.set(clean.toLowerCase(), clean)
  }
  const recipients = [...src.to, ...(src.cc ?? [])]
  for (const raw of recipients) {
    const match = ownMap.get(extractEmail(raw).toLowerCase())
    if (match) return match
  }
  return null
}

// replyParams builds the composer query string for a reply. omitOriginal drops
// the quote (the user's preference), and ownIdentities lets the composer
// automatically select the alias/masked address the message arrived at.
export function replyParams(
  src: ReplySource,
  labels: QuoteLabels,
  omitOriginal: boolean,
  ownIdentities?: string[],
): URLSearchParams {
  const params = new URLSearchParams({
    replyTo: src.fromEmail,
    subject: prefixOnce(src.subject, 'Re: '),
  })
  const matchedFrom = findMatchingIdentity(src, ownIdentities)
  if (matchedFrom) params.set('from', matchedFrom)
  if (!omitOriginal) params.set('body', quotedBody(src, labels))
  return params
}

// replyAllParams builds the reply-all query string. The other To recipients
// become Cc, minus the original sender (already the reply target) and the user
// themselves (including own aliases/masked addresses), so replying to all does
// not mail the account back a copy.
export function replyAllParams(
  src: ReplySource,
  labels: QuoteLabels,
  self: string | undefined,
  omitOriginal: boolean,
  ownIdentities?: string[],
): URLSearchParams {
  const selfSet = new Set<string>()
  if (self) selfSet.add(self.toLowerCase())
  for (const addr of ownIdentities ?? []) {
    const clean = addr.trim().toLowerCase()
    if (clean) selfSet.add(clean)
  }
  const others = src.to
    .map(extractEmail)
    .filter((e) => e && !selfSet.has(e.toLowerCase()) && e.toLowerCase() !== src.fromEmail.toLowerCase())

  const params = replyParams(src, labels, omitOriginal, ownIdentities)
  if (others.length > 0) params.set('cc', others.join(','))
  return params
}

// forwardParams builds the forward query string: the full original with its
// headers repeated in the body, and no recipient, since the user picks one.
export function forwardParams(src: ReplySource, labels: QuoteLabels): URLSearchParams {
  const quoted =
    `\n\n---------- ${labels.forwardedMessage} ----------\n` +
    `${labels.from}: ${src.from} <${src.fromEmail}>\n` +
    `${labels.date}: ${src.date}\n` +
    `${labels.subject}: ${src.subject}\n` +
    `${labels.to}: ${src.to.join(', ')}\n\n` +
    src.content
  return new URLSearchParams({
    subject: prefixOnce(src.subject, 'Fwd: '),
    body: quoted,
  })
}
