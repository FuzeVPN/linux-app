// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Enroll the device and connect directly or over the selected Stealth transport.
extension _WireGuardConnection on AppController {
  /// [stealth] carries the tunnel through fuzevpnd's stealth engine: the
  /// same enrollment, then the device's stealth entries (cached or
  /// requested) and `wireguard.connectStealth`. When the API cannot be
  /// reached although the Internet works, the cached configuration and
  /// entries of this device and location connect without it;
  /// [cachedStealthOnly] goes there directly (the automatic chain, after
  /// that failure). [automaticChain] marks the chain's last step, whose
  /// tunnel failure says that every protocol failed.
  Future<ConnectionFallback?> _enrollAndConnect(
    String token, {
    required bool identityWasReset,
    bool allowOpenVpnProfileRelease = true,
    bool allowAmneziaWgRelease = true,
    int? operationId,
    bool stealth = false,
    bool cachedStealthOnly = false,
    bool automaticChain = false,
    WireGuardProfileRecord? reuseActivation,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return null;
    _invalidateDeviceSnapshots();
    _recordNativeConnectionFailure(operationId, null);
    if (stealth) _stealthAttemptOperation = operationId;
    final registrationBinding = _binding;
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    try {
      final DeviceConfiguration configuration;
      StealthEntries? stealthEntries;
      // The cache record a connection without the API uses.
      StealthCacheRecord? offlineRecord;
      if (cachedStealthOnly) {
        offlineRecord = _usableStealthCacheFor(_requestedLocation?.id);
        if (offlineRecord == null) {
          _failStealth(operationId, 'stealth_entries_expired');
          return null;
        }
        configuration = offlineRecord.configuration;
      } else {
        if (!await _mayRegister(operationId)) return null;
        // The native bridge creates and retains the private key. Dart
        // receives the public key only, then asks the API for a short,
        // complete tunnel configuration for the selected location.
        final publicKey = await _wireguard.getOrCreatePublicKey(
          accountId: profile!.userId,
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'local_identity_ready',
        );
        if (!_acceptConnectionOperation(operationId) ||
            registrationBinding != _binding) {
          return null;
        }
        DeviceConfiguration? registration;
        try {
          registration = await _wireGuardForConnection(
            token: token,
            publicKey: publicKey,
            operationId: operationId,
            identityWasReset: identityWasReset,
            reuseActivation: reuseActivation,
          );
        } catch (error) {
          if (!stealth) rethrow;
          // The API is blocked: the configuration and entries this device
          // received for this location reach the node without it.
          offlineRecord = await _stealthCacheForBlockedApi(
            error,
            operationId: operationId,
          );
          if (offlineRecord == null) rethrow;
        }
        if (offlineRecord != null) {
          configuration = offlineRecord.configuration;
        } else {
          if (registration == null) return null;
          configuration = registration;
          if (!_acceptConnectionOperation(operationId)) return null;
          if (stealth) {
            await _awaitPendingProfileWrite(VpnProtocolPreference.stealth);
            if (!_acceptConnectionOperation(operationId)) return null;
            stealthEntries = await _stealthEntriesForConnection(
              token,
              configuration,
              locationId: _requestedLocation!.id,
              operationId: operationId,
            );
            if (stealthEntries == null) return null;
            if (!_acceptConnectionOperation(operationId)) return null;
          }
        }
      }
      if (offlineRecord != null) stealthEntries = offlineRecord.entries;
      final locationId = _requestedLocation?.id;
      realDeviceLocation = _requestedLocation;
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) {
        return null;
      }
      _notifyIfActive();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_started',
      );
      // If a native attempt fails ambiguously, its cache may already contain
      // the new destination. Only a confirmed success can attest it again.
      if (!_acceptConnectionOperation(operationId)) return null;
      if (PlatformFeatures.isLinux &&
          configuration.deviceId != currentDeviceId) {
        _failDeviceChanged(operationId);
        return null;
      }
      _forgetTunnelCity(VpnProtocol.wireGuard);
      final sent = PlatformFeatures.isLinux
          ? configuration.at(locationId)
          : configuration;
      StealthEntries? connectedEntries;
      if (stealthEntries != null && locationId != null) {
        connectedEntries = await _connectStealth(
          sent,
          stealthEntries,
          // Entries are requested again on failure only while the API
          // answers.
          token: offlineRecord == null ? token : null,
          locationId: locationId,
          operationId: operationId,
        );
      } else {
        await _wireguard.connect(sent);
      }
      if (!_acceptConnectionOperation(operationId)) return null;
      // The native connect call returns success only after Windows reports the
      // WireGuard service running and the requested protections are active.
      // A second SCM query from the unelevated UI can briefly be denied even
      // though that confirmed tunnel is already carrying traffic.
      _markNativeConnected(
        VpnProtocol.wireGuard,
        operationId: operationId,
        stealth: connectedEntries != null,
      );
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_acknowledged',
      );
      if (connectedEntries != null && locationId != null) {
        await _keepStealthCache(
          configuration,
          connectedEntries,
          locationId: locationId,
        );
      }
      return null;
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      // On Linux the release reads the profiles from the server itself: a
      // list read before the OpenVPN profile existed must not prevent it.
      if (!_hasAmneziaWgProfile &&
          (_sharedDeviceBinding ||
              (_currentDevice?.hasWireGuardProfile != false &&
                  _currentDevice?.hasOpenVpnProfile != false &&
                  (_currentDevice?.hasOpenVpnProfile == null ||
                      _enrolledLocationId == null ||
                      _enrolledLocationId != _requestedLocation?.id))) &&
          allowOpenVpnProfileRelease &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_location_locked') {
        // OpenVPN still holds this device's location: the expected first
        // step of a protocol switch, so neither a failure nor an incident.
        await DiagnosticLog.record(
          area: 'wireguard',
          event: 'openvpn_profile_release_required',
          code: error.diagnosticFailureCode,
          httpStatus: error.diagnosticHttpStatus,
        );
        if (registrationBinding == _binding &&
            await _releaseOpenVpnProfileForWireGuard(
              token,
              operationId: operationId,
            ) &&
            _acceptConnectionOperation(operationId) &&
            registrationBinding == _binding) {
          return _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            allowOpenVpnProfileRelease: false,
            allowAmneziaWgRelease: allowAmneziaWgRelease,
            operationId: operationId,
            stealth: stealth,
            automaticChain: automaticChain,
          );
        }
        if (!_acceptConnectionOperation(operationId)) return null;
      }
      // The device turned out to be in another city, or to have an AmneziaWG
      // profile that this window did not know.
      if (allowAmneziaWgRelease &&
          error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_location_locked' &&
          registrationBinding == _binding &&
          _requestedLocation != null &&
          _releasesAmneziaWg(_requestedLocation!, operationId)) {
        final left = await _leaveCityToEnroll(token, operationId: operationId);
        if (!_acceptConnectionOperation(operationId)) return null;
        if (left) {
          return _enrollAndConnect(
            token,
            identityWasReset: identityWasReset,
            allowOpenVpnProfileRelease: allowOpenVpnProfileRelease,
            allowAmneziaWgRelease: false,
            operationId: operationId,
            stealth: stealth,
            automaticChain: automaticChain,
          );
        }
      }
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'device_identity_revoked' &&
          !identityWasReset &&
          _userAsked(operationId) &&
          await _recreateWireGuardIdentityForRecovery(
            operationId: operationId,
          )) {
        return _enrollAndConnect(
          token,
          identityWasReset: true,
          operationId: operationId,
          stealth: stealth,
          automaticChain: automaticChain,
        );
      }
      await _handleDeviceEnrollmentError(
        error,
        token: token,
        identityWasReset: identityWasReset,
        step: stealth
            ? VpnProtocolPreference.stealth
            : VpnProtocolPreference.wireGuard,
        operationId: operationId,
      );
      if (PlatformFeatures.isLinux && stealth) {
        await _recordUnexplainedSilence(error, operationId);
      }
      if (stealth) return null;
      return _fallbackAfterApiFailure(error, operationId);
    } on PlatformException catch (error) {
      return _nativeConnectionFailure(
        error,
        stealth ? ConnectionPlan.stealth : ConnectionPlan.wireGuard,
        nativeConnectAttempted: nativeConnectAttempted,
        operationId: operationId,
        automaticChain: automaticChain,
      );
    } catch (error) {
      return _unexpectedConnectionFailure(
        error,
        stealth ? ConnectionPlan.stealth : ConnectionPlan.wireGuard,
        nativeConnectAttempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }
}
