// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// The tunnel of the service, and why it is not connected. No reason: it is,
/// or an older service does not tell. An older service does not tell who is
/// preparing a connection either ([announces]), nor whether the user stopped
/// the VPN ([stopped]). [detoured] completes the reason interfaceLost: nothing
/// is missing, but another program takes the traffic.
typedef _TunnelInPlace = ({
  VpnProtocol? protocol,
  bool connected,
  String? reason,
  bool detoured,
  bool announces,
  bool preparing,
  bool reconnecting,
  bool resumable,
  bool protected,
  bool ownedByAnotherUser,
  bool? stopped,
});

_TunnelInPlace _tunnelInPlace(Map<Object?, Object?> status) {
  final protection = status['protection'];
  final tunnel = status['tunnel'];
  final reason = tunnel is Map && tunnel['connected'] == false
      ? tunnel['reason']
      : null;
  return (
    protocol: switch (tunnel is Map ? tunnel['protocol'] : null) {
      'wireguard' => VpnProtocol.wireGuard,
      'openvpn' => VpnProtocol.openVpn,
      _ => null,
    },
    connected: tunnel is Map && tunnel['connected'] == true,
    reason: reason is String ? reason : null,
    detoured: tunnel is Map && tunnel['detoured'] == true,
    announces: status.containsKey('preparing'),
    preparing: status['preparing'] == true,
    reconnecting: status['reconnecting'] == true,
    resumable: status['resumable'] == true,
    protected: protection is Map,
    ownedByAnotherUser:
        protection is Map && protection['ownedByAnotherUser'] == true,
    stopped: switch (status['stopped']) {
      final bool stopped => stopped,
      _ => null,
    },
  );
}

/// The tunnel that the service keeps, without any protection, although it
/// carries nothing: only a stop or another connection removes it. An older
/// service does not tell.
VpnProtocol? _unprotectedTunnel(_TunnelInPlace? service) =>
    service == null ||
        service.protected ||
        service.connected ||
        service.reason == null
    ? null
    : service.protocol;

/// Another client of the service prepares or opens a connection. An older
/// service does not tell.
bool _preparesConnection(_TunnelInPlace service) =>
    !service.connected &&
    !service.ownedByAnotherUser &&
    (service.reason == 'connecting' ||
        (service.preparing &&
            (service.protocol == null || service.reason == 'replaced')));

/// The service is bringing a tunnel back at this very moment.
bool _serviceConnects(_TunnelInPlace service) =>
    service.reconnecting &&
    service.reason == 'connecting' &&
    !service.preparing &&
    !service.ownedByAnotherUser;

/// Linux: a connection starts with requests to the API, and a tunnel that no
/// longer carries anything still catches them until they time out.
extension _SilentTunnel on AppController {
  /// Why nothing is connected, although a protection or a tunnel is in place.
  /// That the traffic is blocked is the state itself, which the page shows
  /// with this text.
  String _withoutTunnelMessage(_TunnelInPlace? service) {
    final blocked = _retainedProtectionBlocksTraffic;
    if (service != null && _preparesConnection(service)) {
      return blocked
          ? AppController._preparingElsewhereMessage
          : AppController._preparingMessage;
    }
    final cause = switch (service?.reason) {
      'serverSilent' => AppController._serverSilentMessage,
      'interfaceLost' =>
        service!.detoured
            ? AppController._detouredMessage
            : AppController._serviceReconnectsMessage,
      'replaced' => AppController._replacedMessage,
      _ => null,
    };
    return [
      ?cause,
      if (!blocked) ...[
        if (cause == null || !_retainsTunnelOnly) _partialProtectionMessage,
      ] else if (cause == null)
        AppController._interruptedUnderKillSwitch,
      if (cause == null && service != null && service.reconnecting)
        AppController._serviceReconnectsMessage,
    ].join('\n');
  }

  /// [text] without what the service says of its protection or of itself.
  String? _reasonIn(String? text) {
    final lines = text
        ?.split('\n')
        .where(
          (line) =>
              !AppController._partialProtectionMessages.contains(line) &&
              line != _partialProtectionMessage &&
              line != AppController._serviceReconnectsMessage,
        );
    return lines == null || lines.isEmpty ? null : lines.join('\n');
  }

  /// [reason] with what the protection in place lets through, if it does not
  /// block everything: nothing else says so. The notice of a change of server
  /// already gives its own reason.
  String _besidePartialProtection(String reason) {
    final notice = incompleteProtectionNotice;
    return notice == null
        ? reason
        : [
            if (reason != locationMigrationError) ?_reasonIn(reason),
            notice,
          ].join('\n');
  }

  /// The failure of the last command, which outlives what the service says.
  /// Only a connection that another client prepares comes first.
  String? _failureBeside(_TunnelInPlace? service) {
    if (!PlatformFeatures.isLinux) return _failureCause;
    final reason = _reasonIn(_failureCause);
    if (reason == null || (service != null && _preparesConnection(service))) {
      return null;
    }
    return [
      reason,
      if (!_retainedProtectionBlocksTraffic) _partialProtectionMessage,
      if (service?.reconnecting ?? false)
        AppController._serviceReconnectsMessage,
    ].join('\n');
  }

  /// That failure is on screen, or was until another client prepared its
  /// connection.
  bool get _showsFailure {
    if (errorMessage == null || _failureCause == null) return false;
    if (errorMessage == _failureCause) return true;
    final reason = _reasonIn(_failureCause);
    return PlatformFeatures.isLinux &&
        reason != null &&
        reason == _reasonIn(errorMessage);
  }

  bool get _hidesFailure => _failureCause != null && anotherClientConnects;

  /// The window still shows what the service said before.
  bool _showsFormerServiceState(_TunnelInPlace service) =>
      service.announces &&
      !service.connected &&
      (_retainsTunnelOnly != (_unprotectedTunnel(service) != null) ||
          (service.protected && _retainedProtectionProtocol == null) ||
          (_retainedProtectionProtocol != null &&
              errorMessage != null &&
              (errorMessage == _lastServiceStateMessage || _showsFailure) &&
              errorMessage !=
                  (_failureBeside(service) ?? _withoutTunnelMessage(service))));

  Future<_TunnelInPlace?> _readTunnelInPlace() async {
    if (!_serviceHoldsOptions) return null;
    final status = await _safe(
      AppController._systemService.invokeMapMethod<Object?, Object?>('status'),
    );
    return status == null ? null : _tunnelInPlace(status);
  }

  /// Runs [requests], the part of an attempt that begins with requests to the
  /// API, once nothing in place swallows them. The reason alone decides: a
  /// tunnel that is merely not connected may come back by itself. False when
  /// the attempt ended there. [forcedProtocol]: the protocol of the connection
  /// asked for, when it is not the chosen one.
  Future<bool> _withReachableApi(
    int? operationId,
    Future<void> Function() requests, {
    VpnProtocol? forcedProtocol,
  }) async {
    final tunnel = await _readTunnelInPlace();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (tunnel != null && tunnel.ownedByAnotherUser) {
      if (!await _restoreRetainedNetworkProtection(operationId: operationId) &&
          _transitionConnection(operationId, VpnStatus.error)) {
        errorMessage = _otherSessionMessage;
      }
      _notifyProtocolChange();
      return false;
    }
    if (tunnel != null &&
        (tunnel.reason == 'serverSilent' || _serviceConnects(tunnel))) {
      final refusal = await _refusalInAdvance(operationId, forcedProtocol);
      if (!_acceptConnectionOperation(operationId)) return false;
      if (refusal != null) {
        await _refuseAttempt(operationId, refusal);
        return false;
      }
      if (!await _suspendTunnelInPlace(tunnel, operationId)) return false;
    }
    // A replaced tunnel handed its protection over, and the service may be
    // between two attempts: the API is usually reachable then.
    final replaced = tunnel?.reason == 'replaced';
    final betweenAttempts =
        tunnel != null && tunnel.reconnecting && tunnel.protocol == null;
    if (tunnel == null || tunnel.preparing || !replaced && !betweenAttempts) {
      await requests();
      return true;
    }
    void Function()? refusal;
    var repeated = false;
    await ApiClient.withRequestRecovery((error) async {
      if (repeated ||
          // Once this attempt has prepared its protection, nothing of the
          // former connection is in the way.
          DaemonChannel.currentStopGenerationPrepared ||
          vpnStatus == VpnStatus.connecting ||
          vpnStatus == VpnStatus.connected ||
          !AppController._isApiTransportError(error) ||
          !_acceptConnectionOperation(operationId)) {
        return false;
      }
      repeated = true;
      final inTheWay = replaced ? tunnel : await _readTunnelInPlace();
      if (!_acceptConnectionOperation(operationId) || inTheWay == null) {
        return false;
      }
      // An attempt that caught the request may be over already.
      if (!replaced && !_serviceConnects(inTheWay)) {
        return !inTheWay.ownedByAnotherUser;
      }
      refusal = await _refusalInAdvance(operationId, forcedProtocol);
      if (!_acceptConnectionOperation(operationId)) return false;
      if (refusal != null) {
        _refusedAttempt = operationId;
        return false;
      }
      if (await _suspendTunnelInPlace(inTheWay, operationId)) return true;
      // The attempt goes on: its own preparation tells what is wrong.
      _transitionConnection(operationId, VpnStatus.preparing);
      return false;
    }, requests);
    if (refusal == null) return true;
    await _refuseAttempt(operationId, refusal!);
    return false;
  }

  /// What is already known to end the connection asked for: the tunnel in
  /// place, which may still come back by itself, is not given up for it. Null
  /// when nothing is; otherwise shows it.
  Future<void Function()?> _refusalInAdvance(
    int? operationId,
    VpnProtocol? forcedProtocol,
  ) async {
    if (_protocolForConnection(forcedProtocol: forcedProtocol) ==
        VpnProtocol.openVpn) {
      await _loadOpenVpnRuntime();
      if (!openVpnRuntimeAvailable) {
        return () => _setOpenVpnIssue(
          DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
          _linuxOpenVpnUnavailableMessage,
        );
      }
    }
    // The service says at once that the computer is offline. Its other
    // answers take longer, and change nothing here.
    final state = await _checkConnectivity().timeout(
      const Duration(seconds: 2),
      onTimeout: () => ConnectivityState.unknown,
    );
    if (state != ConnectivityState.offline) return null;
    return () {
      const code = AppController._offlineFailureCode;
      if (operationId != null) {
        _recordNativeConnectionFailure(operationId, code);
      }
      errorMessage = AppController._offlineMessage;
    };
  }

  Future<void> _refuseAttempt(int? operationId, void Function() show) async {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    show();
    await _restoreRetainedNetworkProtection(operationId: operationId);
    _notifyProtocolChange();
  }

  /// Stops [tunnel] and keeps its protection in force: the traffic stays
  /// blocked, and the service lets the API through. Nothing is stopped when
  /// the tunnel changed meanwhile. False when the attempt ended.
  Future<bool> _suspendTunnelInPlace(
    _TunnelInPlace tunnel,
    int? operationId,
  ) async {
    final protocol = tunnel.protocol!;
    if (!await _prepareConnectionNetworkProtection(
      protocol,
      operationId: operationId,
      suspends: true,
    )) {
      return false;
    }
    final now = await _readTunnelInPlace();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (now?.protocol != protocol || now?.reason != tunnel.reason) return true;
    try {
      protocol == VpnProtocol.wireGuard
          ? await _wireguard.suspendForMigration()
          : await _openVpn.suspendForMigration();
    } on PlatformException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return false;
      _recordNativeConnectionFailure(operationId, error.code);
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = protocol == VpnProtocol.wireGuard
          ? _wireGuardPlatformErrorMessage(error.code)
          : _openVpnPlatformErrorMessage(error.code);
      await _restoreRetainedNetworkProtection(operationId: operationId);
      _notifyProtocolChange();
      return false;
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    return true;
  }
}
