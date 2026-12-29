// SPDX-License-Identifier: MPL-2.0
import 'models.dart';
import 'platform_features.dart';

enum VpnNotificationEvent {
  connected,
  unexpectedDisconnection,
  importantError,
  stopRefused,
  statusUnknown,
}

/// [previous] is the last observed state before any failed status reads.
///
/// [anotherAccount]: the tunnel of that state, or of [current], belongs to
/// another account of this computer. Its owner starts and stops it; only the
/// answer to a stop asked for in this window is announced here.
VpnNotificationEvent? vpnNotificationEventFor({
  required VpnStatus previous,
  required VpnStatus current,
  required bool initialized,
  required bool enabled,
  bool explicitStopRequested = false,
  bool unconfirmed = false,
  bool wasUnconfirmed = false,
  bool anotherAccount = false,
}) {
  if (!initialized || !enabled) return null;
  if (anotherAccount &&
      !(explicitStopRequested && previous == VpnStatus.disconnecting)) {
    return null;
  }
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
  // Linux: a connection that failed under the kill switch, which cuts the
  // Internet too.
  if (PlatformFeatures.isLinux &&
      current == VpnStatus.blocked &&
      !explicitStopRequested &&
      const {
        VpnStatus.preparing,
        VpnStatus.connecting,
        VpnStatus.disconnecting,
      }.contains(previous)) {
    return VpnNotificationEvent.importantError;
  }
  return null;
}

/// Whether [event], still displayed by a desktop that keeps notifications,
/// describes the state observed now.
///
/// [destinationChanged]: it names a location, and the tunnel is no longer
/// known to go there.
bool vpnNotificationStillHolds(
  VpnNotificationEvent event, {
  required VpnStatus current,
  bool unconfirmed = false,
  bool anotherAccount = false,
  bool destinationChanged = false,
}) => switch (event) {
  VpnNotificationEvent.connected =>
    current == VpnStatus.connected && !anotherAccount && !destinationChanged,
  VpnNotificationEvent.stopRefused => current == VpnStatus.connected,
  VpnNotificationEvent.statusUnknown => unconfirmed,
  // An interruption stays worth reading until the VPN is back.
  VpnNotificationEvent.unexpectedDisconnection =>
    current != VpnStatus.connected,
  VpnNotificationEvent.importantError =>
    current != VpnStatus.connected && current != VpnStatus.disconnected,
};
