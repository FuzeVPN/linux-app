// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Schedule and replay a connection after an interruption or a network change.
extension _Reconnect on AppController {
  void _ignoreConnectivityEvents(Duration duration) =>
      _reconnect.ignoreEventsFor(duration);

  /// A choice made while nothing is connected nor protected is about the next
  /// connection: the former one no longer comes back.
  void _dropReconnectAfterProtocolChange() {
    if (PlatformFeatures.isLinux &&
        activeProtocol == null &&
        _retainedProtectionProtocol == null) {
      _cancelAutomaticReconnect();
    }
  }

  void _cancelAutomaticReconnect() => _reconnect.cancel();

  // Checked both when scheduling and when the timer fires. Only the user
  // may reconnect after an explicit stop or an unconfirmed disconnect.
  bool get _automaticReconnectAllowed =>
      !_disposed &&
      !_disconnectUnconfirmed &&
      !_userStoppedVpn &&
      !runtimeOwnedByAnotherUser &&
      automaticReconnectEnabled;

  /// Read at scheduling time, outside the activation's zone. A service can
  /// advance its generation while its announcement is still in the queue.
  /// A failed read cannot establish continuity. An older service may reply
  /// successfully without providing a generation at all.
  Future<({String? generation})?> _scheduledReconnectState() async {
    try {
      return (generation: await DaemonChannel.readStopGeneration());
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }

  void _scheduleAutomaticReconnect({
    Duration? delay,
    Future<({String? generation})?>? scheduledState,
  }) {
    if (!_automaticReconnectAllowed ||
        _isInstallingUpdate ||
        _isSigningOut ||
        // An attempt would start the runtime that does not exist: the tunnel
        // monitor schedules it once a runtime answers.
        _retainedProtectionRuntimeAbsent ||
        !_reconnect.canSchedule) {
      return;
    }
    final snapshot =
        scheduledState ??
        (PlatformFeatures.isLinux && _sharedTunnelService
            ? _scheduledReconnectState()
            : null);
    _reconnect.schedule(
      () => unawaited(
        PlatformFeatures.isLinux
            ? _recoverTunnel(snapshot)
            : _reconnectAfterWindowsEvent(),
      ),
      delay: delay,
    );
  }

  Future<void> _reconnectAfterWindowsEvent() async {
    final protocol = _reconnect.protocol;
    if (!_automaticReconnectAllowed ||
        protocol == null ||
        (_retainedProtectionProtocol == null &&
            (profile == null ||
                (selectedLocation == null &&
                    _knownTunnelLocationIds[protocol] == null))) ||
        _automaticReconnectInProgress ||
        // No runtime process exists: the attempt would start one. The
        // intent is kept, and the tunnel monitor schedules the attempt
        // again once a runtime answers.
        _retainedProtectionRuntimeAbsent) {
      return;
    }
    if (isConnectionBusy) {
      _scheduleAutomaticReconnect(delay: const Duration(seconds: 1));
      return;
    }
    _reconnect.countAttempt();
    await _runConnectionCommand(
      (operationId) =>
          _performAutomaticReconnect(operationId, protocol: protocol),
      initialState: VpnStatus.preparing,
    );
  }

  void _markReconnectUnconfirmed(int operationId) {
    _cancelAutomaticReconnect();
    _disconnectUnconfirmed = true;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage =
        'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';
  }

  static const _incomplete =
      'La reconnexion automatique n’a pas pu être terminée. Réessayez.';
  static const _blocked =
      'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.';

  /// [service] is the last Linux observation inside the connection command.
  Future<void> _performAutomaticReconnect(
    int operationId, {
    required VpnProtocol protocol,
    TunnelInPlace? service,
  }) async {
    final connectedSince = connectedAt;
    _automaticReconnectInProgress = true;
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    vpnProtocol = protocol;
    errorMessage = null;
    _notifyIfActive();
    try {
      final owner = await _networkProtectionOwner();
      if (!_acceptConnectionOperation(operationId)) return;
      if (owner != null) _retainedProtectionProtocol = owner;
      if (_retainedProtectionRuntimeAbsent) {
        // Preparing protection would start the missing runtime. Wait for
        // the tunnel monitor to observe it again.
        if (!await _restoreRetainedNetworkProtection(
              operationId: operationId,
              message: AppController._interruptedUnderKillSwitch,
            ) &&
            vpnStatus == VpnStatus.preparing &&
            _transitionConnection(operationId, VpnStatus.error)) {
          errorMessage ??= _incomplete;
        }
        return;
      }

      final announces = service?.announces ?? false;
      final rebuild =
          await _canRebuildFormerTunnel(protocol) &&
          (announces || _formerTunnel?.cityId == _requestedLocation?.id);
      if (!_acceptConnectionOperation(operationId)) return;
      if (service != null && announces && !service.connected) {
        await _bringTunnelBack(
          operationId,
          protocol,
          rebuild: rebuild,
          resumable: service.resumable,
        );
      } else if (rebuild &&
          protocol == VpnProtocol.wireGuard &&
          protocolPreference == VpnProtocolPreference.automatic) {
        // This network or daily window may support direct UDP again.
        await _rebuildFormerTunnel(operationId, protocol);
      } else if (protocol == VpnProtocol.openVpn &&
          _openVpnRenewalDueForReconnect) {
        // The native cache ignores certificate dates. On Linux renew only
        // for the former city. The broker keeps protection until activation.
        if (!PlatformFeatures.isLinux) {
          await _startDeviceConnection(
            forcedProtocol: protocol,
            operationId: operationId,
          );
          if (_openVpnCertificateUnansweredOperation == operationId &&
              _openVpnCertificateOnlySuspected) {
            await _replayOpenVpnProfile(operationId);
          }
        } else if (rebuild) {
          await _bringTunnelBack(
            operationId,
            protocol,
            rebuild: true,
            resumable: true,
          );
        }
      } else if (!await _resumeOrRebuild(
        operationId,
        protocol,
        owner,
        rebuild: rebuild,
      )) {
        return;
      }

      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.connected &&
          (PlatformFeatures.isLinux || activeProtocol == protocol)) {
        // The Linux automatic chain may have connected with another protocol.
        _reconnect.forgetIntent();
        errorMessage = null;
        if (profile == null && isInitialized) {
          await _reloadAfterResume(operationId);
        }
      } else {
        await _checkFailedReconnect(operationId, protocol, connectedSince);
      }
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (protocol == VpnProtocol.openVpn && error is PlatformException) {
        _rememberOpenVpnCertificateRefusal(error.code);
      }
      await _restoreNetworkStateAfterFailedDisconnect(
        protocol,
        operationId: operationId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      if (runtimeOwnedByAnotherUser) {
        _cancelAutomaticReconnect();
        errorMessage = _otherSessionMessage;
        return;
      }
      if (vpnStatus == VpnStatus.connected) {
        _reconnect.forgetIntent();
        errorMessage = null;
        if (PlatformFeatures.isLinux) {
          connectedAt = connectedSince ?? connectedAt;
        }
        return;
      }
      final code = error is PlatformException
          ? AppController._connectionFailureCode(error)
          : null;
      final advice =
          AppController._liftProtectionMessage(code) ??
          AppController._addressRefusalMessage(code) ??
          _platformFailureMessage(protocol, code);
      if (vpnStatus == VpnStatus.blocked) {
        errorMessage = advice ?? _blocked;
      } else {
        _transitionConnection(operationId, VpnStatus.error);
        errorMessage = [
          advice ?? _incomplete,
          if (PlatformFeatures.isLinux && _retainedProtectionProtocol != null)
            _partialProtectionMessage,
        ].join('\n');
      }
    } finally {
      _automaticReconnectInProgress = false;
      if (vpnStatus == VpnStatus.connected) {
        _reconnect.resetAttempts();
      } else {
        _reconnect.acceptEvents();
        _scheduleAutomaticReconnect();
      }
      _notifyIfActive();
    }
  }

  /// A window reopened under a retained lock may only now reach the API.
  /// A native replay by itself never attests a destination.
  Future<void> _reloadAfterResume(int operationId) async {
    final token = await _safe(_store.token());
    if (!_acceptConnectionOperation(operationId) || token == null) return;
    final savedLocation = await _safe(_store.selectedLocation());
    if (!_acceptConnectionOperation(operationId)) return;
    await Future.wait([refreshLocations(savedLocation), _loadProfile(token)]);
    if (_acceptConnectionOperation(operationId) && profile != null) {
      await refreshDevices();
    }
  }

  /// An unsuccessful attempt can leave the original tunnel intact.
  Future<void> _checkFailedReconnect(
    int operationId,
    VpnProtocol protocol,
    DateTime? connectedSince,
  ) async {
    final connected = await _safe(_isTunnelStillConnected(protocol));
    if (!_acceptConnectionOperation(operationId)) return;
    if (connected == true &&
        _markNativeConnected(
          protocol,
          operationId: operationId,
          cached: true,
          since: PlatformFeatures.isLinux ? connectedSince : null,
        )) {
      _reconnect.forgetIntent();
    } else if (!await _restoreRetainedNetworkProtection(
      operationId: operationId,
      fallback: _blocked,
    )) {
      if (!_acceptConnectionOperation(operationId)) return;
      if (vpnStatus == VpnStatus.preparing ||
          vpnStatus == VpnStatus.connecting) {
        _transitionConnection(operationId, VpnStatus.error);
      }
      errorMessage ??= _incomplete;
    }
    // Only the card's action replaces a revoked profile.
    if (deviceEnrollmentIssue?.kind ==
        DeviceEnrollmentIssueKind.openVpnProfileRevoked) {
      _cancelAutomaticReconnect();
    }
  }

  /// Resume without the API first. False means this path has already settled
  /// the command (or lost it), so a generic failure must not replace its state.
  Future<bool> _resumeOrRebuild(
    int operationId,
    VpnProtocol protocol,
    VpnProtocol? previousOwner, {
    required bool rebuild,
  }) async {
    if (!await _prepareConnectionNetworkProtection(
      protocol,
      operationId: operationId,
    )) {
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus == VpnStatus.connected) {
        _reconnect.forgetIntent();
      }
      return false;
    }
    if (!_transitionConnection(operationId, VpnStatus.connecting)) return false;
    var restored = false;
    try {
      restored = await _bridge(protocol).reconnect();
    } on PlatformException catch (error) {
      // Older services report stale Stealth entries as an error instead of
      // an empty cache. Every other failure keeps its native diagnosis.
      if (protocol != VpnProtocol.wireGuard ||
          _reconnect.transport != WireGuardTransport.stealth ||
          (error.code != 'stealth_entries_expired' &&
              error.code != 'stealth_entries_failed')) {
        rethrow;
      }
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    // Never open a second connection when the first one may still be up.
    final connected = restored
        ? true
        : await _safe(_isTunnelStillConnected(protocol));
    if (!_acceptConnectionOperation(operationId)) return false;
    if (connected == null) {
      _markReconnectUnconfirmed(operationId);
      return false;
    }
    if (connected) {
      return _markNativeConnected(
        protocol,
        operationId: operationId,
        cached: true,
        since: restored ? null : connectedAt,
      );
    }

    final owner = await _networkProtectionOwner();
    if (!_acceptConnectionOperation(operationId)) return false;
    final retained = owner ?? previousOwner;
    if (retained != null) {
      _retainedProtectionProtocol = retained;
    } else {
      final filters = await _readFilterBits();
      if (!_acceptConnectionOperation(operationId)) return false;
      if (!filters.absent) {
        _markReconnectUnconfirmed(operationId);
        return false;
      }
    }
    final blocked = _retainedProtectionBlocksTraffic;
    _transitionConnection(
      operationId,
      retained == null
          ? VpnStatus.disconnected
          : blocked
          ? VpnStatus.blocked
          : VpnStatus.error,
    );
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    // A restarted service has lost its OpenVPN cache. Rebuild under a lock
    // only for a confirmed destination and the current protection owner.
    if (retained != null &&
        !(rebuild &&
            owner == protocol &&
            _protection[protocol] != null &&
            _apiReachableUnderRetainedProtection)) {
      errorMessage = !blocked
          ? _partialProtectionMessage
          : _apiReachableUnderRetainedProtection
          ? AppController._interruptedUnderKillSwitch
          : 'La configuration locale de reprise est indisponible. Le kill switch bloque toujours le trafic réseau. Déconnectez-vous avant de réessayer.';
      return false;
    }
    final lostLocation =
        _formerTunnel?.cityId ?? _knownTunnelLocationIds[protocol];
    if (!rebuild &&
        lostLocation != null &&
        lostLocation != _requestedLocation?.id) {
      // A catalogue refresh may have replaced a suggested destination.
      _cancelAutomaticReconnect();
      return false;
    }
    _transitionConnection(operationId, VpnStatus.preparing);
    if (rebuild) {
      await _rebuildFormerTunnel(operationId, protocol);
    } else {
      await _startDeviceConnection(
        forcedProtocol: protocol,
        resume: _reconnect.transport,
        operationId: operationId,
      );
    }
    return true;
  }

  /// Reconnects with the profile the service holds, without the API. The
  /// attempt that asked the API already prepared the protection.
  Future<void> _replayOpenVpnProfile(int operationId) async {
    if (!_transitionConnection(operationId, VpnStatus.preparing) ||
        !_transitionConnection(operationId, VpnStatus.connecting)) {
      return;
    }
    if (await _openVpn.reconnect() &&
        _markNativeConnected(
          VpnProtocol.openVpn,
          operationId: operationId,
          cached: true,
        )) {
      // The server accepted the certificate it was suspected of refusing.
      _openVpnCertificateRefusal = null;
    }
  }
}
