import SegueHelperProtocol

/// Wire types live in `SegueHelperProtocol` so the menu and the root helper
/// share one contract. These aliases are the SegueKit surface callers already
/// import. `HelperClient` is what opens the helper socket.

public typealias HelperProtocolVersion = SegueHelperProtocol.HelperProtocolVersion
public typealias HelperProtocolError = SegueHelperProtocol.HelperProtocolError
public typealias HelperErrorCode = SegueHelperProtocol.HelperErrorCode
public typealias AILayerState = SegueHelperProtocol.AILayerState
public typealias HelperMessageKind = SegueHelperProtocol.HelperMessageKind
public typealias ArmIntentName = SegueHelperProtocol.ArmIntentName
public typealias DisarmReason = SegueHelperProtocol.DisarmReason
public typealias EgressEndpoint = SegueHelperProtocol.EgressEndpoint
public typealias ArmEvidence = SegueHelperProtocol.ArmEvidence
public typealias ArmIntent = SegueHelperProtocol.ArmIntent
public typealias DisarmIntent = SegueHelperProtocol.DisarmIntent
public typealias InstallBundleRequest = SegueHelperProtocol.InstallBundleRequest
public typealias SelectExitRequest = SegueHelperProtocol.SelectExitRequest
public typealias StatusEvidence = SegueHelperProtocol.StatusEvidence
public typealias HelperProcessReport = SegueHelperProtocol.HelperProcessReport
public typealias KernelReport = SegueHelperProtocol.KernelReport
public typealias HelperErrorBody = SegueHelperProtocol.HelperErrorBody
public typealias TonoProxyKind = SegueHelperProtocol.TonoProxyKind
public typealias TonoSystemProxyReport = SegueHelperProtocol.TonoSystemProxyReport
public typealias TonoServiceDNSReport = SegueHelperProtocol.TonoServiceDNSReport
public typealias TonoHandoffFailureKind = SegueHelperProtocol.TonoHandoffFailureKind
public typealias TonoHandoffFailure = SegueHelperProtocol.TonoHandoffFailure
public typealias TonoMigrationStatus = SegueHelperProtocol.TonoMigrationStatus
public typealias HelperStatus = SegueHelperProtocol.HelperStatus
public typealias HelperEnvelope = SegueHelperProtocol.HelperEnvelope

// Release-daemon wire types (`ReleaseProtocol.swift`), same arrangement: the
// menu and the release daemon share one contract; these aliases are the
// SegueKit surface.
public typealias ReleaseProtocolVersion = SegueHelperProtocol.ReleaseProtocolVersion
public typealias ReleaseProtocolError = SegueHelperProtocol.ReleaseProtocolError
public typealias ReleaseOutcome = SegueHelperProtocol.ReleaseOutcome
public typealias ReleaseMessageKind = SegueHelperProtocol.ReleaseMessageKind
public typealias ReleaseErrorBody = SegueHelperProtocol.ReleaseErrorBody
public typealias ReleaseReport = SegueHelperProtocol.ReleaseReport
public typealias ReleaseEnvelope = SegueHelperProtocol.ReleaseEnvelope

// Privileged installer wire types (`InstallerProtocol.swift`).
public typealias InstallerProtocolVersion = SegueHelperProtocol.InstallerProtocolVersion
public typealias InstallerProtocolError = SegueHelperProtocol.InstallerProtocolError
public typealias InstallerOutcomeCode = SegueHelperProtocol.InstallerOutcomeCode
public typealias InstallerMessageKind = SegueHelperProtocol.InstallerMessageKind
public typealias InstallerErrorCode = SegueHelperProtocol.InstallerErrorCode
public typealias InstallerErrorBody = SegueHelperProtocol.InstallerErrorBody
public typealias InstallerResult = SegueHelperProtocol.InstallerResult
public typealias InstallerEnvelope = SegueHelperProtocol.InstallerEnvelope
