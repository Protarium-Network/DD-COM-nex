package globals

const (
	GameServerID = "1012C000"
	AccessKey    = "9af3073a"

	NEXMajor = 2
	NEXMinor = 8
	NEXPatch = 11
)

// The game NEX library version is unverified. Repeated client CONNECT packets
// with the legacy signature enabled point to modern signature mode.
var LegacyConnectionSignature = false
