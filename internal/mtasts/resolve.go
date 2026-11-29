package mtasts

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"hermex/internal/ssrfguard"
)

// negativeTTL is how long the absence of a policy is remembered, so a domain
// without MTA-STS is not re-probed on every message. It is deliberately short
// (well under a typical max_age) so a freshly published policy is picked up soon.
const negativeTTL = 5 * time.Minute

// fetchTimeout bounds the TXT lookup and the HTTPS policy GET together, so a slow
// or hostile policy host cannot stall a delivery.
const fetchTimeout = 10 * time.Second

// Store persists MTA-STS policies across process restarts.
type Store interface {
	GetMTASTSCache(domain string) (body string, expires time.Time, found bool, err error)
	SetMTASTSCache(domain, body string, expires time.Time) error
}

// Resolver fetches and caches MTA-STS policies. The two lookups, the
// _mta-sts.<domain> TXT presence record and the HTTPS policy file, are injectable
// so the relay drives the real network while tests stay deterministic and offline.
type Resolver struct {
	// LookupTXT returns the TXT records of name; nil uses a deadline-bound
	// net.DefaultResolver lookup (see lookupTXTWithDeadline).
	LookupTXT func(name string) ([]string, error)
	// FetchPolicy GETs https://mta-sts.<domain>/.well-known/mta-sts.txt and returns
	// the body; nil uses fetchOverHTTPS, which requires a PKIX-valid certificate.
	FetchPolicy func(domain string) (string, error)
	// Now is the clock for cache expiry; nil uses time.Now.
	Now func() time.Time
	// Store optionally persists policies across restarts. nil keeps cache in memory only.
	Store Store

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	policy  *Policy // nil records the proven absence of a policy
	expires time.Time
}

// Lookup returns the recipient domain's MTA-STS policy, or (nil, nil) when the
// domain publishes none. A found policy is cached for its max_age and an absence
// for negativeTTL; a network or parse failure is returned without caching, so the
// caller treats it as a transient condition rather than a withdrawn policy.
func (r *Resolver) Lookup(domain string) (*Policy, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	now := r.now
	if e, ok := r.cached(domain, now()); ok {
		return e.policy, nil
	}
	if p, ok := r.loadFromStore(domain, now()); ok {
		return p, nil
	}

	// The TXT record is the cheap presence signal: no STSv1 record means the
	// domain has no policy, so the HTTPS fetch is skipped.
	present, err := r.txtPresent(domain)
	if err != nil {
		return nil, err
	}
	if !present {
		r.store(domain, nil, now().Add(negativeTTL))
		return nil, nil
	}

	fetch := r.FetchPolicy
	if fetch == nil {
		fetch = fetchOverHTTPS
	}
	body, err := fetch(domain)
	if err != nil {
		return nil, err
	}
	p, err := Parse(body)
	if err != nil {
		return nil, err
	}
	expires := now().Add(time.Duration(min(p.MaxAge, maxPolicyAge)) * time.Second)
	r.store(domain, p, expires)
	r.saveToStore(domain, body, expires)
	return p, nil
}

func (r *Resolver) loadFromStore(domain string, now time.Time) (*Policy, bool) {
	if r.Store == nil {
		return nil, false
	}
	body, expires, found, err := r.Store.GetMTASTSCache(domain)
	if err != nil || !found || now.After(expires) {
		return nil, false
	}
	p, err := Parse(body)
	if err != nil {
		return nil, false
	}
	r.store(domain, p, expires)
	return p, true
}

func (r *Resolver) saveToStore(domain, body string, expires time.Time) {
	if r.Store == nil {
		return
	}
	saveErr := r.Store.SetMTASTSCache(domain, body, expires)
	if saveErr != nil {
		return
	}
}

// maxPolicyAge is the largest max_age RFC 8461 3.2 allows, in seconds. A larger
// value is cached for this long, so a domain that relaxes its policy is seen
// within a year and the conversion to a Duration cannot overflow.
const maxPolicyAge = 31557600

func (r *Resolver) cached(domain string, now time.Time) (cacheEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[domain]
	if !ok || now.After(e.expires) {
		return cacheEntry{}, false
	}
	return e, true
}

func (r *Resolver) store(domain string, p *Policy, expires time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]cacheEntry)
	}
	// Opportunistic eviction: drop entries that have already expired, so the cache
	// holds roughly the currently-live domains rather than every domain ever looked
	// up. store runs on each cache miss, so this bounds the map without a background
	// sweep; a one-off recipient domain is reclaimed the next time any miss stores.
	now := r.now()
	for d, e := range r.cache {
		if now.After(e.expires) {
			delete(r.cache, d)
		}
	}
	r.cache[domain] = cacheEntry{policy: p, expires: expires}
}

// now reads the resolver's clock, defaulting to time.Now when Now is unset.
func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// txtResolver performs the default TXT lookup. It is a variable so a test can
// substitute a resolver that never answers, which is the condition the deadline
// exists for.
var txtResolver = net.DefaultResolver

// lookupTXTWithin resolves name under a deadline. net.LookupTXT resolves against
// context.Background and so has no deadline at all, which would let a policy host's
// nameserver that never answers hold a delivery open indefinitely. The relay worker
// is a single drainer, so that one recipient domain stalls the whole outbound queue
// behind it. Going through net.Resolver is what makes fetchTimeout reach the lookup.
func lookupTXTWithin(timeout time.Duration, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return txtResolver.LookupTXT(ctx, name)
}

// lookupTXTWithDeadline is the default TXT lookup, bounded by the same fetchTimeout
// that bounds the policy GET.
func lookupTXTWithDeadline(name string) ([]string, error) {
	return lookupTXTWithin(fetchTimeout, name)
}

// txtPresent reports whether _mta-sts.<domain> publishes an STSv1 record.
func (r *Resolver) txtPresent(domain string) (bool, error) {
	lookup := r.LookupTXT
	if lookup == nil {
		lookup = lookupTXTWithDeadline
	}
	records, err := lookup("_mta-sts." + domain)
	if err != nil {
		// A missing record is "no policy", not an error; only a real resolver
		// failure (SERVFAIL/timeout) propagates.
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return false, nil
		}
		return false, err
	}
	for _, rec := range records {
		if strings.HasPrefix(strings.TrimSpace(rec), "v=STSv1") {
			return true, nil
		}
	}
	return false, nil
}

// policyClient fetches the policy file. The host is "mta-sts." under a domain the
// recipient owns, so it is chosen by whoever the sender writes to: a guarded
// client keeps that from becoming a request into this network. It refuses
// redirects, which RFC 8461 §3.3 requires anyway ("HTTP 3xx redirects MUST NOT be
// followed"), and refuses to dial a non-public address, so pointing
// mta-sts.<domain> at an internal service reaches nothing.
var policyClient = ssrfguard.Client(false)

// fetchOverHTTPS GETs the well-known policy file. The URL is fixed to HTTPS and
// the client validates the certificate, so the policy's authenticity rests on
// PKIX exactly as RFC 8461 §3.3 requires.
func fetchOverHTTPS(domain string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	url := "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := policyClient.Do(req)
	if err != nil {
		return "", err
	}
	return readPolicyBody(resp, domain)
}

// maxPolicyBytes is the policy size bound RFC 8461 3.3 suggests.
const maxPolicyBytes = 64 * 1024

// readPolicyBody reads a fetched policy and closes the response. Only a 200 is a
// policy (RFC 8461 3.3), and a body over maxPolicyBytes is refused whole rather
// than cut, because a cut body is a policy the domain never published; a policy
// that cannot be fetched for any reason counts as none.
func readPolicyBody(resp *http.Response, domain string) (body string, err error) {
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("mtasts: policy fetch for %s: HTTP %d", domain, resp.StatusCode)
	}
	// RFC 8461 3.2: the policy is text/plain, so a host that serves user files at
	// the well-known path cannot have an HTML page read as the domain's policy.
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "text/plain" {
		return "", fmt.Errorf("mtasts: policy for %s is not served as text/plain", domain)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxPolicyBytes {
		return "", fmt.Errorf("mtasts: policy for %s exceeds %d bytes", domain, maxPolicyBytes)
	}
	return string(raw), nil
}
