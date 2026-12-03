/**
 * Which end of a Defender for Endpoint DeviceNetworkEvents row is the source.
 *
 * A row names the device's end (LocalIP/LocalPort) and the peer's
 * (RemoteIP/RemotePort), not who connected to whom; the ActionType says that.
 * Both Defender parsers wrote LocalIP as the source and RemoteIP:RemotePort as
 * the destination on every row, so an `InboundConnectionAccepted` — an RDP or
 * SMB connection INTO the device from 203.0.113.9 — was stored as the device
 * connecting OUT to 203.0.113.9 on the attacker's ephemeral port. Every rule
 * keyed on source IP (an external host reaching an internal one) or on the
 * destination port (3389, 445) missed it.
 *
 * Microsoft documents the inbound ActionTypes as `Inbound…`
 * (`InboundConnectionAccepted`, and the `InboundInternetScanInspected` family):
 * the remote end is the source and the device the destination, on LocalPort.
 * `ListeningConnectionCreated` has no peer: the device is the would-be
 * destination on LocalPort. Everything else (ConnectionSuccess,
 * ConnectionFailed, ConnectionRequest, ConnectionAttempt, …) is the device
 * connecting out, as before.
 */
export interface NetworkEnds { src?: unknown; dst?: unknown; port?: unknown }

export function defenderNetworkEnds(p: Record<string, any>): NetworkEnds {
  const action = String(p.ActionType ?? "");
  if (/^Inbound/i.test(action)) return { src: p.RemoteIP, dst: p.LocalIP, port: p.LocalPort };
  if (/^Listening/i.test(action)) return { src: undefined, dst: p.LocalIP, port: p.LocalPort };
  return { src: p.LocalIP, dst: p.RemoteIP, port: p.RemotePort };
}
