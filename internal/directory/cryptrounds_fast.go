//go:build fastcrypt

package directory

import "hermex/internal/crypt"

// activeCryptRounds lowers SHA-512 rounds to 6,000 (still strictly above
// SHA512RoundsDefault=5,000 so weak-hash upgrade paths keep exercising) when
// running tests with -tags fastcrypt.
const activeCryptRounds = 6000

var activeDecoyHash = buildFastDecoyHash()

func buildFastDecoyHash() string {
	h, err := crypt.NewSHA512("decoy-not-a-user-password", activeCryptRounds)
	if err != nil {
		panic("directory: init fast decoy hash: " + err.Error())
	}
	return h
}
