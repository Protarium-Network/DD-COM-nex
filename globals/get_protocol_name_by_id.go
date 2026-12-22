package globals

import (
	aa_user "github.com/PretendoNetwork/nex-protocols-go/v2/aa-user"
	account_management "github.com/PretendoNetwork/nex-protocols-go/v2/account-management"
	datastore "github.com/PretendoNetwork/nex-protocols-go/v2/datastore"
	friends "github.com/PretendoNetwork/nex-protocols-go/v2/friends"
	match_making "github.com/PretendoNetwork/nex-protocols-go/v2/match-making"
	match_making_ext "github.com/PretendoNetwork/nex-protocols-go/v2/match-making-ext"
	matchmake_extension "github.com/PretendoNetwork/nex-protocols-go/v2/matchmake-extension"
	nat_traversal "github.com/PretendoNetwork/nex-protocols-go/v2/nat-traversal"
	ranking "github.com/PretendoNetwork/nex-protocols-go/v2/ranking"
	secure_connection "github.com/PretendoNetwork/nex-protocols-go/v2/secure-connection"
	store_manager "github.com/PretendoNetwork/nex-protocols-go/v2/storage-manager"
	ticket_granting "github.com/PretendoNetwork/nex-protocols-go/v2/ticket-granting"
)

// Basic ProtocolID
var protocolNames = map[uint16]string{
	aa_user.ProtocolID:             "AA-User",
	account_management.ProtocolID:  "Account-Management",
	datastore.ProtocolID:           "Datastore",
	friends.ProtocolID:             "Friends",
	ranking.ProtocolID:             "Ranking",
	secure_connection.ProtocolID:   "Secure-Connection",
	ticket_granting.ProtocolID:     "Ticket-Granting",
	nat_traversal.ProtocolID:       "NAT-Traversal",
	match_making.ProtocolID:        "Matchmaking",
	match_making_ext.ProtocolID:    "Matchmaking-Ext",
	matchmake_extension.ProtocolID: "Matchmaking-Extension",
	store_manager.ProtocolID:       "Store-Manager",
}

func GetProtocolNameByID(protocolID uint16) string {
	if name, ok := protocolNames[protocolID]; ok {
		return name
	}
	return "Unknown"
}
