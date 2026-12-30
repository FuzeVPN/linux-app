// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Prepare the OpenVPN profile, track pending renewals and activate the tunnel.
extension _OpenVpnConnection on AppController {
  Future<({String deviceId, List<IpFamily>? profileIpFamilies})?>
  _ensureLogicalDevice(String token, {int? operationId}) async {
    final existingId = currentDeviceId;
    if (existingId != null && existingId.isNotEmpty) {
      // OpenVPN reuses the device without a new registration, so persist a
      // binding that an earlier attempt could not store before using it.
      if (_binding.unsaved &&
          !await _saveDeviceBinding(
            protocol: VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return null;
      }
      return (deviceId: existingId, profileIpFamilies: null);
    }

    // The existing WireGuard registration creates the one logical device.
    // It is deliberately not connected here: OpenVPN will use its profile on
    // this exact device, preserving the global two-device limit.
    _invalidateDeviceSnapshots();
    if (!await _mayRegister(operationId)) return null;
    final publicKey = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    final registration = await _registerDevice(
      token: token,
      publicKey: publicKey,
      protocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    if (registration == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    final configuration = registration.configuration;
    realDeviceLocation = _requestedLocation;
    return (
      deviceId: configuration.deviceId,
      profileIpFamilies: registration.requestedDualStack
          ? dualStackIpFamilies
          : null,
    );
  }

  Future<ConnectionFallback?> _enrollAndConnectOpenVpn(
    String token, {
    bool identityWasReset = false,
    bool automaticChain = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return null;
    _recordNativeConnectionFailure(operationId, null);
    // Automatic WireGuard fallback changes the WFP owner before any OpenVPN
    // control-plane request. The native swap keeps all non-FuzeVPN traffic
    // blocked while this process obtains the replacement activation profile.
    if ((killSwitchEnabled || _serviceHoldsOptions) &&
        _retainedProtectionProtocol != VpnProtocol.openVpn &&
        !await _prepareConnectionNetworkProtection(
          VpnProtocol.openVpn,
          operationId: operationId,
        )) {
      return null;
    }
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'profile_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    try {
      final logicalDevice = await _ensureLogicalDevice(
        token,
        operationId: operationId,
      );
      if (logicalDevice == null) return null;
      final deviceId = logicalDevice.deviceId;
      if (!_acceptConnectionOperation(operationId)) return null;
      final prepared = await _openVpnActivationForConnection(
        token: token,
        deviceId: deviceId,
        ipFamilies: logicalDevice.profileIpFamilies,
        operationId: operationId,
      );
      if (prepared == null || !_acceptConnectionOperation(operationId)) {
        return null;
      }
      // A list read before this profile existed would hide it.
      if (PlatformFeatures.isLinux) _noteDeviceProfiles(openVpn: true);
      var activation = prepared.activation;
      if (PlatformFeatures.isLinux) {
        // The profile leads to the city the device is in, which another
        // client may have changed since the list was read.
        final target = _requestedLocation!;
        final here = await _deviceIsIn(
          target,
          token: token,
          deviceId: deviceId,
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        if (!here) {
          throw const ApiException(
            statusCode: HttpStatus.conflict,
            errorCode: 'device_location_locked',
          );
        }
        activation = activation.at(target.id);
      }
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'api_activation_received',
      );
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) {
        return null;
      }
      _notifyIfActive();
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_started',
      );
      if (!_acceptConnectionOperation(operationId)) return null;
      _forgetTunnelCity(VpnProtocol.openVpn);
      await _openVpn.importAndConnect(activation);
      if (!_acceptConnectionOperation(operationId)) return null;
      // importAndConnect succeeds only after OpenVPN Core emitted CONNECTED,
      // installed network protection and imported the identity atomically.
      // Do not turn that confirmation into a false GUI error with an immediate
      // second IPC query while the broker is rotating its pipe instance.
      _markNativeConnected(VpnProtocol.openVpn, operationId: operationId);
      // A renewed certificate connected: its pending key is the active one.
      // A tunnel started with the current certificate after a failed renewal
      // keeps the pending CSR for the next attempt.
      if (prepared.renewed) await _forgetOpenVpnRenewalRequest();
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'native_connect_acknowledged',
      );
      return null;
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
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
            clearOpenVpnProfile: true,
          )) {
        await _forgetOpenVpnRenewalRequest();
        return _enrollAndConnectOpenVpn(
          token,
          identityWasReset: true,
          automaticChain: automaticChain,
          operationId: operationId,
        );
      }
      await _handleOpenVpnError(
        error,
        token: token,
        identityWasReset: identityWasReset,
        operationId: operationId,
      );
      if (!automaticChain) return null;
      return _fallbackAfterApiFailure(error, operationId);
    } on PlatformException catch (error) {
      return _nativeConnectionFailure(
        error,
        ConnectionPlan.openVpn,
        nativeConnectAttempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } catch (error) {
      return _unexpectedConnectionFailure(
        error,
        ConnectionPlan.openVpn,
        nativeConnectAttempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }

  /// Returns the activation this connection imports, and whether it is a
  /// renewed one. A certificate that expires within [AppController._openVpnRenewalWindow],
  /// has expired, was refused by the server or still has a renewal pending is
  /// renewed first, and the tunnel starts with the renewed one. Otherwise
  /// creating the profile with the active key replays the stored certificate
  /// for free, and its date decides. When a renewal that was only due fails
  /// without saying anything against the current certificate (no answer, a
  /// server error, the hourly limit, a node still applying), the tunnel
  /// starts with that certificate while it is still valid; the pending CSR
  /// stays for the next attempt.
  Future<({OpenVpnActivation activation, bool renewed})?>
  _openVpnActivationForConnection({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    String? pendingCsr;
    if (_openVpnRenewalRequestedDeviceId == deviceId) {
      pendingCsr = await _openVpn.renewCsr(
        accountId: profile!.userId,
        deviceId: deviceId,
      );
      if (!_acceptConnectionOperation(operationId)) return null;
      final marked = _openVpnRenewalCsrSha256;
      if (marked != null && marked != _csrSha256(pendingCsr)) {
        // The marked key is gone: a connection this window did not see
        // promoted it, or it was lost. Nothing is left to replay.
        await _forgetOpenVpnRenewalRequest();
        if (!_acceptConnectionOperation(operationId)) return null;
      }
    }
    var trigger = _openVpnRenewalTrigger(deviceId);
    OpenVpnActivation? current;
    // False once the server refused the active key's creation: its
    // certificate is no longer one to fall back on.
    var currentUsable = true;
    if (trigger == null) {
      try {
        current = await _currentOpenVpnActivation(
          token: token,
          deviceId: deviceId,
          ipFamilies: ipFamilies,
          operationId: operationId,
        );
        if (current == null || !_acceptConnectionOperation(operationId)) {
          return null;
        }
        trigger = _openVpnRenewalTrigger(deviceId);
        if (trigger == null) return (activation: current, renewed: false);
      } on ApiException catch (error) {
        // The server no longer recovers an expired certificate for its own
        // CSR, or keeps the profile for a key this device lost, and refuses
        // the creation: only a renewal replaces that certificate.
        if (error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'openvpn_profile_exists' ||
            !_acceptConnectionOperation(operationId)) {
          rethrow;
        }
        trigger = 'automatic';
        currentUsable = false;
      }
    }
    final operationBefore = _diagnosticOperation;
    final dateKnown = _knownOpenVpnNotAfter(deviceId) != null;
    try {
      final renewed = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        trigger: trigger,
        csrPem: pendingCsr,
        operationId: operationId,
      );
      return renewed == null ? null : (activation: renewed, renewed: true);
    } catch (error) {
      // Only a renewal that was due, not one of an expired or refused
      // certificate, and only a failure that leaves the current certificate
      // as it was.
      if (trigger != 'automatic' ||
          !currentUsable ||
          !_openVpnRenewalFailureTransient(error) ||
          !_acceptConnectionOperation(operationId)) {
        rethrow;
      }
      // The first acknowledgement invalidates the old certificate, even
      // when a later readiness poll ended in a timeout or server error.
      if (!_openVpnReplayExpected(deviceId)) {
        // Without a known date, only a renewal the server says it is
        // applying tells that this certificate is replaced.
        if (!dateKnown &&
            !(error is ApiException &&
                error.errorCode == 'openvpn_operation_pending')) {
          _openVpnCertificateUnansweredOperation = operationId;
        }
        rethrow;
      }
      OpenVpnActivation? fallback = current;
      if (fallback == null) {
        // A renewal left pending by an earlier attempt was tried first:
        // creating the profile with the active key replays its certificate
        // for free while the server still holds it. If the server stored the
        // renewal meanwhile, it refuses, and the renewal's failure stands.
        try {
          fallback = await _currentOpenVpnActivation(
            token: token,
            deviceId: deviceId,
            ipFamilies: ipFamilies,
            operationId: operationId,
          );
        } catch (refusal) {
          fallback = null;
          if (_openVpnRenewalFailureTransient(refusal)) {
            _openVpnCertificateUnansweredOperation = operationId;
          }
          if (refusal is ApiException &&
              refusal.errorCode == 'openvpn_profile_exists') {
            _openVpnCertificateUnread = false;
          }
        }
        if (!_acceptConnectionOperation(operationId)) return null;
      }
      if (fallback == null || !fallback.notAfter.isAfter(_now())) rethrow;
      // The renewal's failure is not this connection's outcome: a native
      // failure of the tunnel that follows is reported as itself.
      _diagnosticCandidate = null;
      _diagnosticOperation = operationBefore;
      return (activation: fallback, renewed: false);
    }
  }

  /// Creates the profile with the active key, which replays its stored
  /// certificate for free, and records that certificate's date.
  Future<OpenVpnActivation?> _currentOpenVpnActivation({
    required String token,
    required String deviceId,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    final csrPem = await _openVpn.getOrCreateCsr(
      accountId: profile!.userId,
      deviceId: deviceId,
    );
    if (!_acceptConnectionOperation(operationId)) return null;
    await DiagnosticLog.record(area: 'openvpn', event: 'local_identity_ready');
    final created = await _createReadyOpenVpnProfile(
      token: token,
      deviceId: deviceId,
      csrPem: csrPem,
      ipFamilies: ipFamilies,
      operationId: operationId,
    );
    if (created == null || !_acceptConnectionOperation(operationId)) {
      return null;
    }
    _openVpnCertificate = (deviceId: deviceId, notAfter: created.notAfter);
    return created;
  }

  /// A renewal failure that says nothing against the current certificate:
  /// no answer, a refusal whose reason was lost on the way, a server error,
  /// the hourly limit (from the server or still running here) or a node
  /// still applying an earlier change.
  static bool _openVpnRenewalFailureTransient(Object error) {
    if (error is IOException || error is TimeoutException) return true;
    if (error is! ApiException) return false;
    final status = error.statusCode;
    return error.observedHttpStatus == null ||
        error.unreadableBody ||
        status >= HttpStatus.internalServerError ||
        status == HttpStatus.tooManyRequests ||
        (status == HttpStatus.conflict &&
            error.errorCode == 'openvpn_operation_pending');
  }

  /// Why [deviceId]'s certificate is renewed before a tunnel uses it, in the
  /// support report's vocabulary, or null when it need not be.
  String? _openVpnRenewalTrigger(String deviceId) {
    final refusal = _openVpnCertificateRefusal;
    if (refusal != null && refusal.deviceId == deviceId) {
      return refusal.trigger;
    }
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    if (notAfter != null && !notAfter.isAfter(_now())) {
      return 'certificate_expired';
    }
    if ((notAfter != null &&
            !notAfter.isAfter(
              _now().add(AppController._openVpnRenewalWindow),
            )) ||
        _openVpnRenewalRequestedDeviceId == deviceId) {
      return 'automatic';
    }
    return null;
  }

  /// The certificate the broker would replay must be renewed first, which
  /// only the control plane can do.
  bool get _openVpnRenewalDueForReconnect {
    final deviceId = currentDeviceId;
    return profile != null &&
        deviceId != null &&
        _openVpnRenewalTrigger(deviceId) != null;
  }

  /// Only the silence of the server speaks against the certificate in use:
  /// no refusal, and no known expiry.
  bool get _openVpnCertificateOnlySuspected {
    final refusal = _openVpnCertificateRefusal;
    return refusal != null &&
        refusal.deviceId == currentDeviceId &&
        refusal.trigger == 'automatic' &&
        (_knownOpenVpnNotAfter(currentDeviceId)?.isAfter(_now()) ?? true);
  }

  DateTime? _knownOpenVpnNotAfter(String? deviceId) {
    final certificate = _openVpnCertificate;
    return certificate != null && certificate.deviceId == deviceId
        ? certificate.notAfter
        : null;
  }

  bool _openVpnCertificateKnownValid(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId)?.isAfter(_now()) ?? false;

  /// Creating the profile with the active key should replay a certificate
  /// that is still valid.
  bool _openVpnReplayExpected(String deviceId) =>
      _knownOpenVpnNotAfter(deviceId) == null
      ? _openVpnCertificateUnread &&
            _openVpnRenewalRequestedDeviceId == deviceId
      : _openVpnCertificateKnownValid(deviceId);

  // Whole days of validity left: the only certificate detail ever traced.
  int? _validityDays(DateTime? notAfter) {
    if (notAfter == null) return null;
    final remaining = notAfter.difference(_now());
    return remaining.isNegative ? 0 : remaining.inDays;
  }

  static String _csrSha256(String csrPem) =>
      sha256.convert(utf8.encode(csrPem)).toString();

  /// A server that refused this device's certificate makes the next attempt
  /// renew it instead of using it again.
  void _rememberOpenVpnCertificateRefusal(String code) {
    final trigger = AppController._openVpnCertificateRefusals[code];
    final deviceId = currentDeviceId;
    if (trigger != null && deviceId != null) {
      _openVpnCertificateRefusal = (deviceId: deviceId, trigger: trigger);
    }
  }

  /// The local identity is gone: nothing known of its certificate applies.
  void _forgetOpenVpnCertificate() {
    _openVpnCertificate = null;
    _openVpnCertificateUnread = false;
    _openVpnCertificateRefusal = null;
  }

  Future<void> _loadOpenVpnRenewalRequest() async {
    final stored = await _safe(_store.openVpnRenewalDeviceId());
    if (_disposed || stored == null) return;
    final deviceId = currentDeviceId;
    if (deviceId != null && deviceId != stored) {
      unawaited(_safe<void>(_store.clearOpenVpnRenewalDeviceId()));
      return;
    }
    final csrSha256 = await _safe(_store.openVpnRenewalCsrSha256());
    final storedByServer = await _safe(_store.openVpnRenewalStoredByServer());
    if (_disposed ||
        _openVpnRenewalRequestedDeviceId != null ||
        (currentDeviceId != null && currentDeviceId != stored)) {
      return;
    }
    _openVpnRenewalRequestedDeviceId = stored;
    _openVpnRenewalCsrSha256 = csrSha256;
    _openVpnCertificateUnread = !(storedByServer ?? false);
  }

  // A failed write keeps the marker in memory, which still covers this run.
  Future<void> _rememberOpenVpnRenewalRequest(
    String deviceId,
    String csrSha256,
  ) async {
    _openVpnRenewalRequestedDeviceId = deviceId;
    _openVpnRenewalCsrSha256 = csrSha256;
    await _safe<void>(
      _store.saveOpenVpnRenewalDeviceId(deviceId, csrSha256: csrSha256),
    );
  }

  Future<void> _forgetOpenVpnRenewalRequest() async {
    if (_openVpnRenewalRequestedDeviceId == null) return;
    _openVpnRenewalRequestedDeviceId = null;
    _openVpnRenewalCsrSha256 = null;
    _openVpnCertificateUnread = false;
    await _safe<void>(_store.clearOpenVpnRenewalDeviceId());
  }

  /// Requests a certificate for the pending key ([csrPem] when already read).
  /// The native layer promotes that key only once a tunnel using the
  /// certificate reports CONNECTED; until then a repeated request sends the
  /// same pending CSR, which the server answers for free. The marker is
  /// persisted before the request. When the server answers that the
  /// certificate it issued for that key has expired, the local identity is
  /// replaced and a single renewal with a new key follows. [trigger] is set
  /// for automatic renewals only. Failures are rethrown, with the marker and
  /// the active identity kept for the next attempt.
  Future<OpenVpnActivation?> _requestOpenVpnRenewal({
    required String token,
    required String deviceId,
    String? trigger,
    String? csrPem,
    int? operationId,
  }) async {
    final previousOperation = _diagnosticOperation;
    _diagnosticOperation = 'renew';
    final notAfter = _knownOpenVpnNotAfter(deviceId);
    await DiagnosticLog.record(
      area: 'openvpn',
      event: 'started',
      code: trigger,
      stage: 'certificate_renewal',
      count: _validityDays(notAfter),
    );
    try {
      for (var attempt = 1; ; attempt++) {
        final pendingCsr =
            csrPem ??
            await _openVpn.renewCsr(
              accountId: profile!.userId,
              deviceId: deviceId,
            );
        csrPem = null;
        if (!_acceptConnectionOperation(operationId)) return null;
        // Recorded before the request: the server may issue the certificate,
        // and revoke the previous one, without its answer ever arriving.
        await _rememberOpenVpnRenewalRequest(deviceId, _csrSha256(pendingCsr));
        if (!_acceptConnectionOperation(operationId)) return null;
        try {
          final renewed = await _openVpnProfileWithPendingRetries(
            token: token,
            deviceId: deviceId,
            csrPem: pendingCsr,
            renew: true,
            operationId: operationId,
          );
          if (renewed == null || !_acceptConnectionOperation(operationId)) {
            return null;
          }
          _openVpnCertificate = (
            deviceId: deviceId,
            notAfter: renewed.notAfter,
          );
          _openVpnCertificateRefusal = null;
          _diagnosticOperation = previousOperation;
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'completed',
            code: trigger,
            stage: 'certificate_renewal',
            count: _validityDays(renewed.notAfter),
          );
          return renewed;
        } on ApiException catch (error) {
          if (attempt > 1 ||
              error.statusCode != HttpStatus.conflict ||
              error.errorCode != 'openvpn_renewal_expired' ||
              !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          await DiagnosticLog.recordFailure(
            area: 'openvpn',
            event: 'attempt_failed',
            error: error,
            stage: 'certificate_renewal',
            attempt: attempt,
          );
          // The certificate issued for this pending key expired before any
          // tunnel used it, and the server only signs it again: both local
          // keys are discarded so that a new one obtains a certificate.
          await _openVpn.deleteProfile();
          _forgetOpenVpnCertificate();
          await _forgetOpenVpnRenewalRequest();
          if (!_acceptConnectionOperation(operationId)) return null;
        }
      }
    } on ApiException catch (error) {
      if (_acceptConnectionOperation(operationId)) {
        await DiagnosticLog.recordFailure(
          area: 'openvpn',
          event: 'certificate_renewal_failed',
          error: error,
          stage: 'certificate_renewal',
          count: _validityDays(notAfter),
        );
        _diagnosticCandidate = _apiFailureDiagnostic(
          error,
          operation: 'renew',
          stage: 'certificate_renewal',
        );
        if (error.observedHttpStatus == HttpStatus.notFound &&
            !error.unreadableBody) {
          // No profile is left to renew: the next attempt creates one.
          await _forgetOpenVpnRenewalRequest();
          _forgetOpenVpnCertificate();
        }
      }
      rethrow;
    }
  }

  /// The target OpenVPN agent polls periodically. If the API has committed the
  /// profile but has not received the target acknowledgement yet, retry the
  /// exact same CSR a bounded number of times. This is idempotent and never
  /// regenerates or exposes the native private key.
  Future<OpenVpnActivation?> _createReadyOpenVpnProfile({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    int? operationId,
  }) async {
    try {
      return await _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        ipFamilies: ipFamilies,
        operationId: operationId,
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return null;
      if (ipFamilies == null || !error.canRetryWithIpv4) rethrow;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'ipv6_profile_fallback',
        code: 'ipv6_unavailable',
      );
      return _openVpnProfileWithPendingRetries(
        token: token,
        deviceId: deviceId,
        csrPem: csrPem,
        operationId: operationId,
      );
    }
  }

  void _checkOpenVpnRetryAfter(String deviceId, _OpenVpnRetryScope scope) {
    final refusal = _heldOpenVpnRefusal(deviceId, scope);
    if (refusal != null) throw refusal.answer;
  }

  Refusal? _heldOpenVpnRefusal(String deviceId, _OpenVpnRetryScope scope) {
    _openVpnRefusals.removeWhere((_, held) => held.deadline!.passed);
    // Replaying the current certificate is free under a device rate limit,
    // but a readiness delay on the creation itself still applies.
    return _openVpnRefusals[_openVpnRefusalKey(deviceId, scope)] ??
        (scope == _OpenVpnRetryScope.creation &&
                _openVpnReplayExpected(deviceId)
            ? null
            : _openVpnRefusals[_openVpnRefusalKey(
                deviceId,
                _OpenVpnRetryScope.device,
              )]);
  }

  ({String deviceId, _OpenVpnRetryScope scope, String? locationId})
  _openVpnRefusalKey(String deviceId, _OpenVpnRetryScope scope) => (
    deviceId: deviceId,
    scope: scope,
    locationId: scope == _OpenVpnRetryScope.device ? null : _enrolledLocationId,
  );

  /// Creates the profile, or with [renew] renews its certificate.
  Future<OpenVpnActivation?> _openVpnProfileWithPendingRetries({
    required String token,
    required String deviceId,
    required String csrPem,
    List<IpFamily>? ipFamilies,
    bool renew = false,
    int? operationId,
  }) async {
    // The server holds each request for several seconds while it waits for
    // the agent, so the bound is elapsed time rather than an attempt count.
    // The attempt cap still ends the wait if the injected clock stands still.
    const pendingBudget = Duration(seconds: 45);
    const maxAttempts = 6;
    final started = _now();
    final deadline = started.add(pendingBudget);
    final scope = renew
        ? _OpenVpnRetryScope.renewal
        : _OpenVpnRetryScope.creation;
    var progressShown = false;
    try {
      for (var attempt = 1; ; attempt++) {
        if (!_acceptConnectionOperation(operationId)) return null;
        _requireConfirmed(token);
        _checkOpenVpnRetryAfter(deviceId, scope);
        try {
          return await (renew
              ? _api.renewOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                )
              : _api.createOpenVpnProfile(
                  token: token,
                  deviceId: deviceId,
                  csrPem: csrPem,
                  ipFamilies: ipFamilies,
                ));
        } on ApiException catch (error) {
          final retryAfter = error.retryAfterSeconds;
          final pending =
              error.statusCode == HttpStatus.conflict &&
              error.errorCode == 'openvpn_operation_pending';
          // A pending renewal with Retry-After (including zero) means the
          // server stored this CSR and already revoked the old certificate.
          // Keep the pending marker and key, but revoke fallback immediately.
          final csrSha256 = _csrSha256(csrPem);
          if (renew &&
              pending &&
              retryAfter != null &&
              _openVpnRenewalRequestedDeviceId == deviceId &&
              _openVpnRenewalCsrSha256 == csrSha256) {
            if (_openVpnCertificate?.deviceId == deviceId) {
              _openVpnCertificate = null;
            }
            _openVpnCertificateUnread = false;
            await _safe<void>(
              _store.markOpenVpnRenewalStoredByServer(csrSha256),
            );
          }
          final limited = error.statusCode == HttpStatus.tooManyRequests;
          final ipv6Unavailable = !renew && error.ipv6Unavailable;
          if (retryAfter != null &&
              retryAfter > 0 &&
              (limited || pending || ipv6Unavailable)) {
            final key = _openVpnRefusalKey(
              deviceId,
              limited ? _OpenVpnRetryScope.device : scope,
            );
            _openVpnRefusals[key] = Refusal(
              code: limited ? 'rate_limited' : error.errorCode,
              status: error.statusCode,
              step: VpnProtocolPreference.openVpn,
              locationId: key.locationId,
              deadline: _deadline(Duration(seconds: retryAfter)),
            );
          }
          if (!pending ||
              // A request is pending for free only in the readiness wait,
              // which always sends Retry-After, or (a creation with
              // ip_families) in the IPv6 configuration before the server
              // counts it. Otherwise another operation of this device refused
              // it after the server counted it, and would count it again.
              (retryAfter == null && (renew || ipFamilies == null))) {
            rethrow;
          }
          if (!_acceptConnectionOperation(operationId)) return null;
          // A longer Retry-After ends this interactive attempt. Shortening
          // it would repeat a request before the server allows it.
          final seconds = retryAfter ?? 3;
          final delay = Duration(seconds: seconds);
          final now = _now();
          final elapsedMs = now.difference(started).inMilliseconds;
          if (seconds < 0 ||
              seconds > 10 ||
              attempt >= maxAttempts ||
              now.add(delay).isAfter(deadline)) {
            await DiagnosticLog.record(
              area: 'openvpn',
              event: 'profile_pending_exhausted',
              attempt: attempt,
              durationMs: elapsedMs,
            );
            rethrow;
          }
          await DiagnosticLog.record(
            area: 'openvpn',
            event: 'profile_pending_wait',
            attempt: attempt,
            // The server's hint itself, absent without Retry-After. The
            // applied delay follows from consecutive wait timestamps.
            count: error.retryAfterSeconds,
            durationMs: elapsedMs,
          );
          if (!progressShown &&
              _killSwitchBlocksEverything &&
              _retainedProtectionProtocol == VpnProtocol.openVpn) {
            // Traffic is already blocked and the only action left is
            // Disconnect, which cancels this wait: say that the preparation
            // continues instead of appearing stuck.
            progressShown = true;
            errorMessage = AppController._openVpnPreparationProgressMessage;
            _notifyIfActive();
          }
          await Future<void>.delayed(delay);
        }
      }
    } finally {
      // The activation, the failure or the restored kill switch states the
      // outcome. No other command can own this notice while this one runs,
      // and an interruption (an explicit stop, a sign-out, an expiry) must
      // not leave it behind.
      if (progressShown &&
          errorMessage == AppController._openVpnPreparationProgressMessage) {
        errorMessage = null;
      }
    }
  }

  Future<void> _renewOpenVpnProfile(int operationId) async {
    final token = await _safe(_accessToken());
    if (!_acceptConnectionOperation(operationId)) return;
    _diagnosticOperation = 'renew';
    if (token != null &&
        (_isUnconfirmed(token) ||
            !await _verifyDevice(always: false, operationId: operationId))) {
      await _endUnverifiedAttempt(operationId);
      return;
    }
    final deviceId = currentDeviceId;
    if (token == null || profile == null || deviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      _notifyIfActive();
      return;
    }
    if (PlatformFeatures.isLinux) {
      // The renewed certificate opens a tunnel to the city of the device,
      // not to a city chosen since then: the window must show that one.
      _connectionStateMachine.retarget(
        operationId,
        realDeviceLocation ?? _currentDevice?.location ?? _command?.target,
      );
      final held = activeProtocol == null
          ? null
          : _heldOpenVpnRefusal(deviceId, _OpenVpnRetryScope.renewal);
      if (held != null) {
        // Nothing would be sent: the tunnel in place is not cut for it.
        if (!_transitionConnection(operationId, VpnStatus.connected)) return;
        deviceEnrollmentIssue = _waitIssue(held);
        _notifyIfActive();
        return;
      }
    }
    var nativeConnectAttempted = false;
    try {
      if (!await _suspendForOpenVpnRenewal(operationId)) return;
      final activation = await _requestOpenVpnRenewal(
        token: token,
        deviceId: deviceId,
        operationId: operationId,
      );
      if (activation == null || !_acceptConnectionOperation(operationId)) {
        return;
      }
      Location? city;
      if (PlatformFeatures.isLinux) {
        // Read once the certificate is there: another client may have moved
        // the device while it was renewed.
        city = await _deviceCityNow(token: token, deviceId: deviceId);
        if (!_acceptConnectionOperation(operationId)) return;
        if (city?.id != _enrolledLocationId) _doubtDeviceCity();
        if (city != null) _connectionStateMachine.retarget(operationId, city);
      }
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _forgetTunnelCity(VpnProtocol.openVpn);
      await _openVpn.importAndConnect(
        PlatformFeatures.isLinux ? activation.at(city?.id) : activation,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      _markNativeConnected(VpnProtocol.openVpn, operationId: operationId);
      await _forgetOpenVpnRenewalRequest();
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await _handleOpenVpnError(error, token: token, operationId: operationId);
    } on PlatformException catch (error) {
      if (nativeConnectAttempted &&
          error.code != 'runtime_owned_by_another_user' &&
          !AppController._endedAttemptCodes.contains(error.code) &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
      );
      final code = AppController._connectionFailureCode(error);
      if (nativeConnectAttempted && PlatformFeatures.isLinux) {
        // The certificate is renewed: only its tunnel failed.
        _rememberOpenVpnCertificateRefusal(error.code);
        _recordNativeConnectionFailure(operationId, code);
        errorMessage = _openVpnPlatformErrorMessage(code);
        return;
      }
      if (code != error.code) _recordNativeConnectionFailure(operationId, code);
      errorMessage = _openVpnRenewalFailureMessage(code);
    } catch (_) {
      if (nativeConnectAttempted &&
          await _recoverNativeConnection(
            VpnProtocol.openVpn,
            operationId: operationId,
          )) {
        return;
      }
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.record(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        code: 'unexpected_error',
      );
      errorMessage = _openVpnRenewalFailureMessage(null);
    } finally {
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: PlatformFeatures.isLinux && errorMessage != null
              ? null
              : _openVpnRenewalKillSwitchMessage,
        );
      }
      _notifyIfActive();
    }
  }

  static const _openVpnRenewalKillSwitchMessage =
      'Le renouvellement OpenVPN a échoué. Le kill switch bloque toujours le trafic réseau.';

  String _openVpnRenewalFailureMessage(String? code) => switch (code) {
    'runtime_owned_by_another_user' => _otherSessionMessage,
    'openvpn_signer_unavailable' =>
      'Le composant OpenVPN sécurisé n’est pas disponible.',
    AppController._excludedRangeFailureCode =>
      AppController._excludedRangeMessage,
    AppController._networkConflictFailureCode =>
      AppController._networkConflictMessage,
    _ => 'Le profil OpenVPN n’a pas pu être renouvelé.',
  };

  /// A renewal is another connection attempt: arm the OpenVPN-owned policy
  /// before stopping an existing tunnel or contacting the control plane.
  /// When OpenVPN already owns WFP, suspend its runtime without releasing
  /// the freshly prepared filters. A WireGuard stop cannot release them
  /// after the atomic owner transfer to OpenVPN. The Linux tunnel is
  /// suspended under the protection in force, never disconnected.
  Future<bool> _suspendForOpenVpnRenewal(int operationId) async {
    // The tunnel in place may not be of the protocol whose protection is in
    // force.
    final inPlace = activeProtocol == null ? await _readTunnelInPlace() : null;
    if (!_acceptConnectionOperation(operationId)) return false;
    final protocolToStop =
        activeProtocol ?? inPlace?.protocol ?? _retainedProtectionProtocol;
    if (_serviceHoldsOptions && protocolToStop == VpnProtocol.wireGuard) {
      // The service suspends a tunnel under its own protocol only. The
      // preparation below then hands the protection over to OpenVPN.
      if (!await _prepareConnectionNetworkProtection(
        VpnProtocol.wireGuard,
        operationId: operationId,
        suspends: true,
      )) {
        return false;
      }
      await _wireguard.suspendForMigration();
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    if (!await _prepareConnectionNetworkProtection(
      VpnProtocol.openVpn,
      operationId: operationId,
      suspends: protocolToStop == VpnProtocol.openVpn,
    )) {
      return false;
    }
    if (_serviceHoldsOptions) {
      if (protocolToStop == VpnProtocol.openVpn) {
        await _openVpn.suspendForMigration();
      }
    } else if (killSwitchEnabled) {
      if (protocolToStop == VpnProtocol.wireGuard) {
        await _disconnectProtocol(VpnProtocol.wireGuard);
      } else if (protocolToStop == VpnProtocol.openVpn) {
        await _openVpn.suspendForMigration();
      }
    } else {
      await _disconnectActiveTunnel();
    }
    if (!_acceptConnectionOperation(operationId)) return false;
    if (!_transitionConnection(operationId, VpnStatus.disconnected)) {
      return false;
    }
    activeProtocol = null;
    tunnelLocationId = null;
    connectedAt = null;
    return _transitionConnection(operationId, VpnStatus.preparing);
  }

  Future<void> _replaceRevokedOpenVpnProfile(int operationId) async {
    _cancelAutomaticReconnect();
    _ignoreConnectivityEvents(const Duration(seconds: 12));
    if (profile == null || currentDeviceId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = 'Connectez-vous avant de renouveler le profil OpenVPN.';
      _notifyIfActive();
      return;
    }
    try {
      if (activeProtocol != null &&
          !await _suspendForOpenVpnRenewal(operationId)) {
        return;
      }
      await _openVpn.deleteProfile();
    } catch (error) {
      if (!_transitionConnection(operationId, VpnStatus.error)) return;
      await DiagnosticLog.recordFailure(
        area: 'openvpn',
        event: 'certificate_renewal_failed',
        error: error,
        stage: 'certificate_renewal',
      );
      errorMessage = _openVpnRenewalFailureMessage(
        error is PlatformException ? error.code : null,
      );
      await _restoreRetainedNetworkProtection(
        operationId: operationId,
        message: _openVpnRenewalKillSwitchMessage,
      );
      return;
    }
    if (!_acceptConnectionOperation(operationId)) return;
    await _forgetOpenVpnRenewalRequest();
    _forgetOpenVpnCertificate();
    await _startDeviceConnection(
      forcedProtocol: VpnProtocol.openVpn,
      operationId: operationId,
    );
    // As after a retry: never leave an idle state over blocked traffic.
    if (_acceptConnectionOperation(operationId) &&
        activeProtocol == null &&
        (vpnStatus == VpnStatus.disconnected ||
            vpnStatus == VpnStatus.preparing) &&
        _retainedProtectionProtocol != null) {
      await _restoreRetainedNetworkProtection(operationId: operationId);
    }
  }
}
