package nex

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

	nex "github.com/PretendoNetwork/nex-go/v2"
	"github.com/PretendoNetwork/nex-go/v2/types"
	common_nat_traversal "github.com/PretendoNetwork/nex-protocols-common-go/v2/nat-traversal"
	common_secure "github.com/PretendoNetwork/nex-protocols-common-go/v2/secure-connection"
	match_making "github.com/PretendoNetwork/nex-protocols-go/v2/match-making"
	match_making_ext "github.com/PretendoNetwork/nex-protocols-go/v2/match-making-ext"
	match_making_types "github.com/PretendoNetwork/nex-protocols-go/v2/match-making/types"
	matchmake_extension "github.com/PretendoNetwork/nex-protocols-go/v2/matchmake-extension"
	nat_traversal "github.com/PretendoNetwork/nex-protocols-go/v2/nat-traversal"
	ranking "github.com/PretendoNetwork/nex-protocols-go/v2/ranking"
	ranking_constants "github.com/PretendoNetwork/nex-protocols-go/v2/ranking/constants"
	ranking_types "github.com/PretendoNetwork/nex-protocols-go/v2/ranking/types"
	secure "github.com/PretendoNetwork/nex-protocols-go/v2/secure-connection"
	storage_manager "github.com/PretendoNetwork/nex-protocols-go/v2/storage-manager"

	"github.com/Protarium-Network/DD-COM-nex/globals"
)

var nextNexUniqueID uint64
var nextGatheringID uint32
var inMemoryMatchmakeSessions = struct {
	sync.RWMutex
	sessions map[uint32]match_making_types.MatchmakeSession
}{sessions: make(map[uint32]match_making_types.MatchmakeSession)}

func StartSecureServer() {
	globals.SecureServer = nex.NewPRUDPServer()

	// The exact game NEX library version is unverified.
	globals.SecureServer.PRUDPV1Settings.LegacyConnectionSignature = globals.LegacyConnectionSignature

	globals.SecureServer.LibraryVersions.SetDefault(nex.NewLibraryVersion(globals.NEXMajor, globals.NEXMinor, globals.NEXPatch))
	// The title uses the pre-3.4 criteria layout, including SelectionMethod.
	// Keep MatchMaking independent from Main so the holder stays aligned.
	globals.SecureServer.LibraryVersions.MatchMaking = nex.NewLibraryVersion(3, 2, 0)
	globals.SecureServer.AccessKey = globals.AccessKey

	globals.SecureEndpoint = nex.NewPRUDPEndPoint(1)
	globals.SecureEndpoint.IsSecureEndPoint = true
	globals.SecureEndpoint.ServerAccount = globals.SecureServerAccount
	globals.SecureEndpoint.AccountDetailsByPID = globals.AccountDetailsByPID
	globals.SecureEndpoint.AccountDetailsByUsername = globals.AccountDetailsByUsername

	// Match the headerless structure format used by the title's LoginEx request.
	globals.SecureServer.ByteStreamSettings.UseStructureHeader = false

	globals.SecureServer.BindPRUDPEndPoint(globals.SecureEndpoint)

	globals.SecureEndpoint.OnData(func(packet nex.PacketInterface) {
		request := packet.RMCMessage()
		if request == nil {
			return
		}
		pid := uint64(packet.Sender().PID())
		fmt.Printf("[D&D] PID=%d protocol=%s (0x%02X) method=0x%02X\n", pid, globals.GetProtocolNameByID(request.ProtocolID), request.ProtocolID, request.MethodID)
		if request.ProtocolID == matchmake_extension.ProtocolID && request.MethodID == matchmake_extension.MethodAutoMatchmakeWithSearchCriteriaPostpone {
			fmt.Printf("[D&D Debug] AutoMatchmake raw parameters (%d bytes): %s\n", len(request.Parameters), hex.EncodeToString(request.Parameters))
		}
	})

	globals.SecureEndpoint.OnConnectionEnded(func(connection *nex.PRUDPConnection) {
		fmt.Printf("[D&D Secure] PID=%d disconnected\n", uint64(connection.PID()))
	})

	globals.SecureEndpoint.OnError(func(err *nex.Error) {
		globals.Logger.Errorf("[D&D Secure] %v", err)
	})

	secureProtocol := secure.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(secureProtocol)
	secureCommon := common_secure.NewCommonProtocol(secureProtocol)
	secureCommon.EnableInsecureRegister()
	secureCommon.CreateReportDBRecord = CreateReportDBRecord

	natTraversalProtocol := nat_traversal.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(natTraversalProtocol)
	natTraversalCommon := common_nat_traversal.NewCommonProtocol(natTraversalProtocol)
	// Method 0x05 is ReportNATProperties; the common handler already accepts it.
	natTraversalCommon.OnAfterReportNATProperties = func(packet nex.PacketInterface, mapping types.UInt32, filtering types.UInt32, rtt types.UInt32) {
		fmt.Printf("[D&D NAT] accepted NAT properties mapping=%d filtering=%d rtt=%d\n", uint32(mapping), uint32(filtering), uint32(rtt))
	}

	// Matchmake Extension method 0x06 creates an ephemeral session in memory.
	// Sessions disappear when the server restarts; no Postgres is required.
	matchmakeExtensionProtocol := matchmake_extension.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(matchmakeExtensionProtocol)
	matchmakeExtensionProtocol.SetHandlerCreateMatchmakeSession(func(err error, packet nex.PacketInterface, callID uint32, gathering match_making_types.GatheringHolder, message types.String, participationCount types.UInt16) (*nex.RMCMessage, *nex.Error) {
		if err != nil {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid CreateMatchmakeSession request")
		}
		if gathering.Object == nil || !gathering.Object.GatheringObjectID().Equals(types.NewString("MatchmakeSession")) {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "expected MatchmakeSession")
		}

		session := gathering.Object.(match_making_types.MatchmakeSession)
		connection := packet.Sender()
		session.Gathering.ID = types.NewUInt32(atomic.AddUint32(&nextGatheringID, 1))
		session.Gathering.OwnerPID = connection.PID()
		session.Gathering.HostPID = connection.PID()
		participantTotal := uint32(participationCount)
		if participantTotal == 0 {
			participantTotal = 1 // Matchmaking counts the session creator as a participant.
		}
		session.ParticipationCount = types.NewUInt32(participantTotal)
		if session.Gathering.MaximumParticipants == 0 {
			session.Gathering.MaximumParticipants = types.NewUInt16(4)
		}
		session.SessionKey = make(types.Buffer, 32)
		if _, randErr := rand.Read(session.SessionKey); randErr != nil {
			return nil, nex.NewError(nex.ResultCodes.Core.Unknown, "could not generate session key")
		}

		inMemoryMatchmakeSessions.Lock()
		inMemoryMatchmakeSessions.sessions[uint32(session.Gathering.ID)] = session
		inMemoryMatchmakeSessions.Unlock()
		fmt.Printf("[D&D Matchmaking] created GID=%d ownerPID=%d participationCount=%d\n", uint32(session.Gathering.ID), uint64(connection.PID()), uint32(session.ParticipationCount))

		endpoint := connection.Endpoint()
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		session.Gathering.ID.WriteTo(responseStream)
		if endpoint.LibraryVersions().MatchMaking.GreaterOrEqual("3.0.0") {
			session.SessionKey.WriteTo(responseStream)
		}
		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = matchmake_extension.ProtocolID
		response.MethodID = matchmake_extension.MethodCreateMatchmakeSession
		response.CallID = callID
		return response, nil
	})

	// AutoMatchmakeWithSearchCriteriaPostpone creates an in-memory session when no
	// compatible public session exists. This standalone server has no matchmaking DB.
	matchmakeExtensionProtocol.SetHandlerAutoMatchmakeWithSearchCriteriaPostpone(func(err error, packet nex.PacketInterface, callID uint32, criteria types.List[match_making_types.MatchmakeSessionSearchCriteria], gathering match_making_types.GatheringHolder, message types.String) (*nex.RMCMessage, *nex.Error) {
		if err != nil {
			fmt.Printf("[D&D Matchmaking] AutoMatchmake decode error: %v (criteria=%d object=%T messageLength=%d)\n", err, len(criteria), gathering.Object, len(message))
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid auto-matchmake request")
		}
		if len(criteria) > 2 || len(message) > 256 {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid auto-matchmake criteria or message")
		}
		if gathering.Object == nil || !gathering.Object.GatheringObjectID().Equals(types.NewString("MatchmakeSession")) {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "expected MatchmakeSession")
		}

		session, ok := gathering.Object.(match_making_types.MatchmakeSession)
		if !ok {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid MatchmakeSession object")
		}
		if len(session.Attributes) != 6 || len(session.Gathering.Description) > 256 || len(session.ApplicationBuffer) > 512 || len(session.UserPassword) > 32 || len(session.SessionKey) > 512 {
			fmt.Printf("[D&D Matchmaking] AutoMatchmake rejected session fields: attributes=%d description=%d appBuffer=%d password=%d sessionKey=%d\n", len(session.Attributes), len(session.Gathering.Description), len(session.ApplicationBuffer), len(session.UserPassword), len(session.SessionKey))
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid MatchmakeSession fields")
		}

		connection := packet.Sender()
		session.Gathering.ID = types.NewUInt32(atomic.AddUint32(&nextGatheringID, 1))
		session.Gathering.OwnerPID = connection.PID()
		session.Gathering.HostPID = connection.PID()
		if session.Gathering.MaximumParticipants == 0 {
			session.Gathering.MaximumParticipants = types.NewUInt16(4)
		}
		session.ParticipationCount = types.NewUInt32(1)
		if len(session.SessionKey) == 0 {
			session.SessionKey = make(types.Buffer, 32)
			if _, randErr := rand.Read(session.SessionKey); randErr != nil {
				return nil, nex.NewError(nex.ResultCodes.Core.Unknown, "could not generate session key")
			}
		}

		inMemoryMatchmakeSessions.Lock()
		inMemoryMatchmakeSessions.sessions[uint32(session.Gathering.ID)] = session
		inMemoryMatchmakeSessions.Unlock()
		fmt.Printf("[D&D Matchmaking] auto-created GID=%d ownerPID=%d criteria=%d\n", uint32(session.Gathering.ID), uint64(connection.PID()), len(criteria))

		endpoint := connection.Endpoint()
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		result := match_making_types.NewGatheringHolder()
		result.Object = session
		result.WriteTo(responseStream)

		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = matchmake_extension.ProtocolID
		response.MethodID = matchmake_extension.MethodAutoMatchmakeWithSearchCriteriaPostpone
		response.CallID = callID
		return response, nil
	})

	// BrowseMatchmakeSession returns the volatile sessions held by this process.
	matchmakeExtensionProtocol.SetHandlerBrowseMatchmakeSession(func(err error, packet nex.PacketInterface, callID uint32, criteria match_making_types.MatchmakeSessionSearchCriteria, resultRange types.ResultRange) (*nex.RMCMessage, *nex.Error) {
		if err != nil {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid BrowseMatchmakeSession request")
		}

		gatherings := types.NewList[match_making_types.GatheringHolder]()
		inMemoryMatchmakeSessions.RLock()
		for _, storedSession := range inMemoryMatchmakeSessions.sessions {
			session := storedSession
			// Never expose credentials in a browse result.
			session.SessionKey = nil
			session.UserPassword = ""
			holder := match_making_types.NewGatheringHolder()
			holder.Object = session
			gatherings = append(gatherings, holder)
		}
		inMemoryMatchmakeSessions.RUnlock()

		endpoint := packet.Sender().Endpoint()
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		gatherings.WriteTo(responseStream)
		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = matchmake_extension.ProtocolID
		response.MethodID = matchmake_extension.MethodBrowseMatchmakeSession
		response.CallID = callID
		fmt.Printf("[D&D Matchmaking] BrowseMatchmakeSession returned %d in-memory sessions\n", len(gatherings))
		return response, nil
	})

	// OpenParticipation marks an in-memory session as accepting participants.
	// The client calls this right after AutoMatchmake/CreateMatchmakeSession.
	matchmakeExtensionProtocol.SetHandlerOpenParticipation(func(err error, packet nex.PacketInterface, callID uint32, gid types.UInt32) (*nex.RMCMessage, *nex.Error) {
		if err != nil {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid OpenParticipation request")
		}

		connection := packet.Sender()
		inMemoryMatchmakeSessions.RLock()
		session, ok := inMemoryMatchmakeSessions.sessions[uint32(gid)]
		inMemoryMatchmakeSessions.RUnlock()
		if !ok {
			return nil, nex.NewError(nex.ResultCodes.RendezVous.InvalidGID, "gathering not found")
		}
		if !session.Gathering.OwnerPID.Equals(connection.PID()) {
			return nil, nex.NewError(nex.ResultCodes.RendezVous.PermissionDenied, "not the session owner")
		}
		fmt.Printf("[D&D Matchmaking] OpenParticipation GID=%d\n", uint32(gid))

		endpoint := connection.Endpoint()
		response := nex.NewRMCSuccess(endpoint, nil)
		response.ProtocolID = matchmake_extension.ProtocolID
		response.MethodID = matchmake_extension.MethodOpenParticipation
		response.CallID = callID
		return response, nil
	})

	// UpdateMatchmakeSession lets the session owner push updated attributes/state
	// (e.g. in-game progress) to the in-memory session while it is running.
	matchmakeExtensionProtocol.SetHandlerUpdateMatchmakeSession(func(err error, packet nex.PacketInterface, callID uint32, anyGathering match_making_types.GatheringHolder) (*nex.RMCMessage, *nex.Error) {
		if err != nil {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid UpdateMatchmakeSession request")
		}
		if anyGathering.Object == nil || !anyGathering.Object.GatheringObjectID().Equals(types.NewString("MatchmakeSession")) {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "expected MatchmakeSession")
		}

		update, ok := anyGathering.Object.(match_making_types.MatchmakeSession)
		if !ok {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid MatchmakeSession object")
		}
		if len(update.Attributes) != 6 || len(update.ApplicationBuffer) > 512 {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid MatchmakeSession fields")
		}

		connection := packet.Sender()
		gid := uint32(update.Gathering.ID)

		inMemoryMatchmakeSessions.Lock()
		stored, ok := inMemoryMatchmakeSessions.sessions[gid]
		if !ok {
			inMemoryMatchmakeSessions.Unlock()
			return nil, nex.NewError(nex.ResultCodes.RendezVous.InvalidGID, "gathering not found")
		}
		if !stored.Gathering.OwnerPID.Equals(connection.PID()) {
			inMemoryMatchmakeSessions.Unlock()
			return nil, nex.NewError(nex.ResultCodes.RendezVous.PermissionDenied, "not the session owner")
		}

		// Only fields the client is expected to refresh are copied; identity and
		// credentials (ID, owner, host, session key) stay as originally created.
		stored.GameMode = update.GameMode
		stored.Attributes = update.Attributes
		stored.OpenParticipation = update.OpenParticipation
		stored.ApplicationBuffer = update.ApplicationBuffer
		stored.ProgressScore = update.ProgressScore
		stored.Gathering.Description = update.Gathering.Description
		inMemoryMatchmakeSessions.sessions[gid] = stored
		inMemoryMatchmakeSessions.Unlock()
		fmt.Printf("[D&D Matchmaking] UpdateMatchmakeSession GID=%d ownerPID=%d\n", gid, uint64(connection.PID()))

		endpoint := connection.Endpoint()
		response := nex.NewRMCSuccess(endpoint, nil)
		response.ProtocolID = matchmake_extension.ProtocolID
		response.MethodID = matchmake_extension.MethodUpdateMatchmakeSession
		response.CallID = callID
		return response, nil
	})

	// MatchmakingExt::EndParticipation (0x32/0x01) is called by the client when
	// leaving/cancelling a session. It was previously unregistered, so the client
	// got no response at all and hung waiting for one.
	matchMakingExtProtocol := match_making_ext.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(matchMakingExtProtocol)
	matchMakingExtProtocol.SetHandlerEndParticipation(func(err error, packet nex.PacketInterface, callID uint32, idGathering types.UInt32, strMessage types.String) (*nex.RMCMessage, *nex.Error) {
		if err != nil || len(strMessage) > 256 {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid EndParticipation request")
		}

		connection := packet.Sender()
		inMemoryMatchmakeSessions.Lock()
		if session, ok := inMemoryMatchmakeSessions.sessions[uint32(idGathering)]; ok {
			if session.ParticipationCount > 0 {
				session.ParticipationCount--
			}
			if session.ParticipationCount == 0 {
				delete(inMemoryMatchmakeSessions.sessions, uint32(idGathering))
			} else {
				inMemoryMatchmakeSessions.sessions[uint32(idGathering)] = session
			}
		}
		inMemoryMatchmakeSessions.Unlock()
		fmt.Printf("[D&D Matchmaking] EndParticipation GID=%d PID=%d message=%q\n", uint32(idGathering), uint64(connection.PID()), string(strMessage))

		endpoint := connection.Endpoint()
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		types.NewBool(true).WriteTo(responseStream)
		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = match_making_ext.ProtocolID
		response.MethodID = match_making_ext.MethodEndParticipation
		response.CallID = callID
		return response, nil
	})

	// The title calls Store-Manager::AcquireNexUniqueID (0x6E/0x01).
	// IDs are process-local because matchmaking and persistent storage are disabled.
	storageManagerProtocol := storage_manager.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(storageManagerProtocol)
	storageManagerProtocol.SetHandlerAcquireNexUniqueID(func(err error, packet nex.PacketInterface, callID uint32, slot types.UInt8) (*nex.RMCMessage, *nex.Error) {
		// Some title builds send no decodable slot byte here. The response is a
		// UInt64 either way, so still issue an ID and let the client continue.
		endpoint := packet.Sender().Endpoint()
		uniqueID := types.NewUInt64(atomic.AddUint64(&nextNexUniqueID, 1))
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		uniqueID.WriteTo(responseStream)

		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = storage_manager.ProtocolID
		response.MethodID = storage_manager.MethodAcquireNexUniqueID
		response.CallID = callID
		return response, nil
	})

	// Ranking::GetRanking (0x70/0x09) is registered. There are no persisted
	// leaderboard rows while Postgres/matchmaking are disabled, so reply NotFound.
	rankingProtocol := ranking.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(rankingProtocol)
	rankingProtocol.SetHandlerGetRanking(func(err error, packet nex.PacketInterface, callID uint32, mode ranking_constants.RankingMode, category types.UInt32, order ranking_types.RankingOrderParam, uniqueID types.UInt64, principalID types.PID) (*nex.RMCMessage, *nex.Error) {
		endpoint := packet.Sender().Endpoint()
		result := ranking_types.NewRankingResult()
		result.RankDataList = types.List[ranking_types.RankingRankData]{}
		result.TotalCount = types.NewUInt32(0)
		result.SinceTime = types.NewDateTime(0x1F40420000)
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		result.WriteTo(responseStream)

		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = ranking.ProtocolID
		response.MethodID = ranking.MethodGetRanking
		response.CallID = callID
		return response, nil
	})

	// Matchmaking::FindBySingleID is used immediately after session creation.
	// Resolve it from the in-memory sessions above and return the NEX holder.
	matchMakingProtocol := match_making.NewProtocol()
	globals.SecureEndpoint.RegisterServiceProtocol(matchMakingProtocol)
	matchMakingProtocol.SetHandlerFindBySingleID(func(err error, packet nex.PacketInterface, callID uint32, id types.UInt32) (*nex.RMCMessage, *nex.Error) {
		if err != nil {
			return nil, nex.NewError(nex.ResultCodes.Core.InvalidArgument, "invalid FindBySingleID request")
		}
		inMemoryMatchmakeSessions.RLock()
		session, ok := inMemoryMatchmakeSessions.sessions[uint32(id)]
		inMemoryMatchmakeSessions.RUnlock()
		if !ok {
			fmt.Printf("[D&D Matchmaking] FindBySingleID GID=%d not found\n", uint32(id))
			return nil, nex.NewError(nex.ResultCodes.RendezVous.InvalidGID, "gathering not found")
		}
		fmt.Printf("[D&D Matchmaking] FindBySingleID returning GID=%d ownerPID=%d\n", uint32(id), uint64(session.Gathering.OwnerPID))

		endpoint := packet.Sender().Endpoint()
		holder := match_making_types.NewGatheringHolder()
		// FindBySingleID must return the full stored object (here, a MatchmakeSession),
		// matching the reference nex-protocols-common-go behavior. Returning only the
		// embedded Gathering sent a truncated, mis-identified object ("Gathering" instead
		// of "MatchmakeSession") that the client could misparse.
		holder.Object = session
		responseStream := nex.NewByteStreamOut(endpoint.LibraryVersions(), endpoint.ByteStreamSettings())
		types.NewBool(true).WriteTo(responseStream)
		holder.WriteTo(responseStream)
		response := nex.NewRMCSuccess(endpoint, responseStream.Bytes())
		response.ProtocolID = match_making.ProtocolID
		response.MethodID = match_making.MethodFindBySingleID
		response.CallID = callID
		return response, nil
	})

	port, err := strconv.Atoi(os.Getenv("PN_DD_SECURE_PORT"))
	if err != nil || port < 1 || port > 65535 {
		port = 60000
	}

	globals.Logger.Successf("[D&D] Secure server listening on UDP %d", port)
	globals.SecureServer.Listen(port)
}
