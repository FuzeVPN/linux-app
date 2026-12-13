// SPDX-License-Identifier: MPL-2.0
import 'models.dart';

enum VpnNotificationEvent {
  connected,
  unexpectedDisconnection,
  importantError,
  stopRefused,
  statusUnknown,
}

/// [previous] is the last observed state before any failed status reads.
VpnNotificationEvent? vpnNotificationEventFor({
  required VpnStatus previous,
  required VpnStatus current,
  required bool initialized,
  required bool enabled,
  bool explicitStopRequested = false,
  bool unconfirmed = false,
  bool wasUnconfirmed = false,
}) {
  if (!initialized || !enabled) return null;
  if (unconfirmed) {
    return wasUnconfirmed ? null : VpnNotificationEvent.statusUnknown;
  }
  if (previous == current) return null;
  if (current == VpnStatus.connected) {
    if (previous == VpnStatus.disconnecting) {
      return explicitStopRequested ? VpnNotificationEvent.stopRefused : null;
    }
    if (wasUnconfirmed) return null;
    return VpnNotificationEvent.connected;
  }
  if (previous == VpnStatus.connected &&
      (current == VpnStatus.disconnected || current == VpnStatus.blocked)) {
    return VpnNotificationEvent.unexpectedDisconnection;
  }
  if (current == VpnStatus.error) {
    return VpnNotificationEvent.importantError;
  }
  return null;
}
