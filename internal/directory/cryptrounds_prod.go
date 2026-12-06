//go:build !fastcrypt

package directory

// activeCryptRounds and activeDecoyHash enforce the full production OWASP work
// factor (600,000 SHA-512 rounds) for every production binary and standard build.
const (
	activeCryptRounds = cryptRounds
	activeDecoyHash   = decoyPasswordHash
)
