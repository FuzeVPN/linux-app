// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Manage the AmneziaWG engine and the profile bound to this device and city.
extension _AmneziaWgConnection on AppController {
  /// The AmneziaWG engine fuzevpnd embeds, read once from system.hello. A
  /// service that cannot be reached leaves it unknown, read again the next
  /// time it is needed. Windows and an older service have none.
  Future<AmneziaWgEngineInfo?> _readAmneziaWgEngine() async {
    if (_amneziaWgEngineRead) return _amneziaWgEngine;
    final epoch = _serviceCapabilitiesEpoch;
    try {
      final engine = await _wireguard.amneziaWgEngine();
      if (_disposed || epoch != _serviceCapabilitiesEpoch) return null;
      _amneziaWgEngine = engine;
      _amneziaWgEngineRead = true;
      return engine;
    } catch (error) {
      _traceControllerFailure('runtime_state', 'amneziawg_engine', error);
      return null;
    }
  }

  /// The AmneziaWG profile record of [deviceId] for [userId]: the one in
  /// memory, or the store's. An unreadable record is an empty cache.
  Future<AmneziaWgProfileRecord?> _amneziaWgProfileFor({
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) async {
    final known = _amneziaWgProfileRecord;
    if (known != null &&
        known.userId == userId &&
        known.deviceId == deviceId &&
        protocolVersions.contains(known.profile.protocolVersion)) {
      return known;
    }
    if (!PlatformFeatures.isLinux) return null;
    final epoch = _serviceCapabilitiesEpoch;
    final record = await _store.amneziaWgProfile(
      userId: userId,
      deviceId: deviceId,
      protocolVersions: protocolVersions,
    );
    if (_disposed || epoch != _serviceCapabilitiesEpoch) return null;
    if (record != null) _amneziaWgProfileRecord = record;
    return record;
  }

  Future<void> _keepAmneziaWgProfile(AmneziaWgProfileRecord record) async {
    _amneziaWgProfileRecord = record;
    _rememberPrepared(record);
    try {
      await _store.saveAmneziaWgProfile(record.encode());
    } catch (error) {
      // The value is never repeated: only the failure's kind is traced.
      _traceControllerFailure('storage', 'amneziawg_cache', error);
    }
  }

  Future<void> _clearAmneziaWgProfile() async {
    _amneziaWgProfileRecord = null;
    if (!PlatformFeatures.isLinux) return;
    await _safe<void>(_store.clearAmneziaWgProfile());
  }

  /// Erases fuzevpnd's AmneziaWG key pair, and with it the AmneziaWG
  /// configuration the service would replay at startup. A service older
  /// than the protocol has neither.
  Future<void> _resetAmneziaWgIdentity() async {
    if (!PlatformFeatures.isLinux) return;
    try {
      await _wireguard.resetAmneziaWgIdentity();
    } on MissingPluginException {
      return;
    } on PlatformException catch (error) {
      if (error.code != 'not_implemented') rethrow;
    }
  }

  /// An explicit AmneziaWG connection needs the service's engine and a
  /// location the catalog offers with one of its versions: the attempt
  /// otherwise ends here, before any protection is prepared.
  Future<bool> _amneziaWgConnectionAllowed(int? operationId) async {
    final engine = await _readAmneziaWgEngine();
    if (!_acceptConnectionOperation(operationId)) return false;
    String? refusal;
    if (engine == null) {
      // Unread: the service did not answer, which its own text says.
      refusal = _amneziaWgEngineRead
          ? AppController._amneziaWgUpdateMessage
          : _wireGuardPlatformErrorMessage('broker_unavailable');
    } else {
      // The catalog may have changed since it was read: asked again.
      await refreshAmneziaWg();
      if (!_acceptConnectionOperation(operationId)) return false;
      final location = _requestedLocation!;
      if (_amneziaWgCatalog == null) {
        // Not read: the API did not answer. A profile kept for this
        // location may still connect without it.
        final userId = profile?.userId;
        final deviceId = currentDeviceId;
        final cached = userId == null || deviceId == null
            ? null
            : await _amneziaWgProfileFor(
                userId: userId,
                deviceId: deviceId,
                protocolVersions: engine.protocolVersions,
              );
        if (!_acceptConnectionOperation(operationId)) return false;
        if (cached == null || cached.locationId != location.id) {
          refusal = AppController._apiUnreachableMessage;
        }
      } else if (!_locationOffersAmneziaWg(location) ||
          _amneziaWgCatalog?.protocolVersionFor(
                location.id,
                engine.protocolVersions,
              ) ==
              null) {
        refusal = AppController._amneziaWgUnavailableMessage;
      }
    }
    if (refusal == null) return true;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = refusal;
    _notifyIfActive();
    return false;
  }

  /// Creation and attachment return the same profile. A 202 already binds
  /// this key to a quota slot, even if polling or tunnel startup fails.
  Future<AmneziaWgProfile?> _amneziaWgReadyProfile(
    String token, {
    required String? deviceId,
    required Location location,
    required String publicKey,
    required String protocolVersion,
    required bool dualStack,
    required VoidCallback onResponse,
    int? operationId,
  }) async {
    final session = _sessionEpoch;
    final userId = profile!.userId;
    var binding = _binding;
    bool sameOwner() =>
        _isCurrentSession(session, userId) && binding == _binding;
    bool current() => sameOwner() && _acceptConnectionOperation(operationId);
    _requireConfirmed(token);
    final name = deviceId == null ? await _deviceName() : null;
    if (!current()) return null;
    var cityDoubts = 0;
    Future<AmneziaWgProfileAnswer?> enroll(bool dual) async {
      if (deviceId != null) {
        return _api.attachAmneziaWgProfile(
          token: token,
          deviceId: deviceId,
          publicKey: publicKey,
          protocolVersion: protocolVersion,
          dualStack: dual,
        );
      }
      final placed = await _placeDevice(
        location,
        () => _api.createAmneziaWgDevice(
          token: token,
          name: name!,
          locationId: location.id,
          publicKey: publicKey,
          protocolVersion: protocolVersion,
          dualStack: dual,
        ),
        current: current,
      );
      cityDoubts = placed?.doubts ?? 0;
      return placed?.answer;
    }

    Future<AmneziaWgProfileAnswer> read(String id) => _api.amneziaWgProfile(
      token: token,
      deviceId: id,
      protocolVersions: [protocolVersion],
    );

    var requireDual = false;
    Future<AmneziaWgProfileAnswer?> enrollOrRead(bool dual) async {
      try {
        return await enroll(dual);
      } on ApiException catch (error) {
        if (deviceId == null ||
            !current() ||
            error.statusCode != HttpStatus.conflict ||
            error.errorCode != 'amneziawg_ipv6_profile_locked') {
          rethrow;
        }
        onResponse();
        requireDual = true;
        return read(deviceId);
      }
    }

    AmneziaWgProfileAnswer? enrolled;
    try {
      enrolled = await enrollOrRead(dualStack);
    } on ApiException catch (error) {
      if (!current()) return null;
      if (!dualStack || requireDual || !error.ipv6Unavailable) {
        rethrow;
      }
      onResponse();
      await refreshAmneziaWg();
      if (!current()) return null;
      if ((error.retryAfterSeconds ?? 0) > 0) rethrow;
      final kept = deviceId == null
          ? null
          : await _amneziaWgProfileFor(
              userId: userId,
              deviceId: deviceId,
              protocolVersions: [protocolVersion],
            );
      if (!current()) return null;
      if (kept != null &&
          kept.publicKey == publicKey &&
          kept.locationId == location.id &&
          kept.profile.configuration?.supportsIpv6 == true) {
        requireDual = true;
        enrolled = await read(kept.deviceId);
      } else {
        enrolled = await enrollOrRead(false);
      }
    }
    if (enrolled == null) return null;
    var answer = enrolled;

    onResponse();
    final id = deviceId ?? answer.profile.deviceId;
    void validate(AmneziaWgProfile value) {
      if (deviceId != null &&
          value.deviceId == id &&
          value.locationId != location.id) {
        // Attached where the device really is: the next connection reads
        // its city again and moves it.
        _amneziaWgBound = true;
        _doubtDeviceCity();
      }
      if (value.deviceId != id || value.locationId != location.id) {
        throw const ApiException(
          statusCode: HttpStatus.badGateway,
          errorCode: AppController._amneziaWgMismatchCode,
        );
      }
      if (value.ready &&
          requireDual &&
          value.configuration?.supportsIpv6 != true) {
        throw const ApiException(
          statusCode: HttpStatus.badGateway,
          errorCode: 'invalid_amneziawg_profile',
        );
      }
    }

    if (!sameOwner()) return null;
    validate(answer.profile);
    if (deviceId == null) {
      if (!await _enrollmentSessionUnchanged(operationId) || !sameOwner()) {
        return null;
      }
      _bindEnrolledDevice(id, operationId);
      binding = _binding;
      _settleDeviceCity(cityDoubts);
    } else {
      _invalidateDeviceSnapshots();
    }
    // A local Stop cannot undo a creation or an attachment the API already
    // accepted: from now on only a server change moves this device.
    _amneziaWgBound = true;
    realDeviceLocation = location;
    // Older services may not store this optional sign-in hint. The active
    // session still requires a durable current_device_id below.
    await _safe<void>(_store.saveAmneziaWgDeviceId(id));
    if (!sameOwner() ||
        binding.id != id ||
        (deviceId != null && !_acceptConnectionOperation(operationId))) {
      return null;
    }
    if ((deviceId == null || binding.unsaved) &&
        !await _saveDeviceBinding(
          protocol: VpnProtocol.wireGuard,
          operationId: operationId,
        )) {
      return null;
    }
    final clock = Stopwatch()..start();
    while (!answer.profile.ready) {
      if (!current()) return null;
      final seconds = answer.retryAfterSeconds ?? 2;
      final delay = Duration(
        seconds: seconds.clamp(
          1,
          AppController._amneziaWgActivationTimeout.inSeconds + 1,
        ),
      );
      if (clock.elapsed + delay > AppController._amneziaWgActivationTimeout) {
        throw ApiException(
          statusCode: HttpStatus.serviceUnavailable,
          errorCode: 'node_unavailable',
          retryAfterSeconds: answer.retryAfterSeconds,
        );
      }
      await Future<void>.delayed(delay);
      if (!current()) return null;
      answer = await read(id);
      if (!current()) return null;
      validate(answer.profile);
    }
    return current() ? answer.profile : null;
  }

  /// The profile kept for this account, device, location and key that
  /// connects without the API after [error] ([_cachedProfileAllowedAfter]),
  /// while the Internet works (or, under an armed protection, the service
  /// cannot tell).
  Future<AmneziaWgProfileRecord?> _amneziaWgProfileForBlockedApi(
    Object error, {
    required String publicKey,
    required String locationId,
    required List<String> protocolVersions,
    int? operationId,
  }) async {
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    if (!_cachedProfileAllowedAfter(error) ||
        userId == null ||
        deviceId == null) {
      return null;
    }
    final record = await _amneziaWgProfileFor(
      userId: userId,
      deviceId: deviceId,
      protocolVersions: protocolVersions,
    );
    if (!_acceptConnectionOperation(operationId) ||
        record == null ||
        record.locationId != locationId ||
        record.publicKey != publicKey) {
      return null;
    }
    return await _internetReachableAfter(error, operationId: operationId)
        ? record
        : null;
  }

  /// A first AmneziaWG connection creates its own logical device. Later
  /// connections attach or retrieve the profile at the bound location.
  Future<void> _enrollAndConnectAmneziaWg(
    String token, {
    required bool identityWasReset,
    bool cacheOnly = false,
    int? operationId,
  }) async {
    var nativeConnectAttempted = false;
    if (!_acceptConnectionOperation(operationId)) return;
    _invalidateDeviceSnapshots();
    _recordNativeConnectionFailure(operationId, null);
    final binding = _binding;
    final engine = _amneziaWgEngine;
    final location = _requestedLocation;
    final userId = profile?.userId;
    if (engine == null || location == null || userId == null) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage = AppController._amneziaWgUnavailableMessage;
      return;
    }
    await DiagnosticLog.record(
      area: 'wireguard',
      event: 'device_enrollment_started',
    );
    if (!_acceptConnectionOperation(operationId)) return;
    try {
      if (!await _mayRegister(operationId)) return;
      final amneziaWgKey = await _wireguard.getOrCreateAmneziaWgPublicKey(
        accountId: userId,
      );
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'local_identity_ready',
      );
      if (!_acceptConnectionOperation(operationId) || binding != _binding) {
        return;
      }
      final catalog =
          _amneziaWgCatalog ??
          (location.amneziaWg != null && _amneziaWgCatalogFailure == null
              ? AmneziaWgCatalog.fromLocations([location])
              : null);
      final protocolVersion = catalog?.protocolVersionFor(
        location.id,
        engine.protocolVersions,
      );
      AmneziaWgProfile? ready;
      final prepared = _amneziaWgProfileRecord;
      if (!identityWasReset &&
          prepared != null &&
          _freshlyPrepared(prepared) &&
          prepared.userId == userId &&
          prepared.deviceId == currentDeviceId &&
          prepared.locationId == location.id &&
          prepared.publicKey == amneziaWgKey &&
          prepared.profile.protocolVersion == protocolVersion) {
        ready = prepared.profile;
      }
      if (cacheOnly && ready == null) {
        final id = currentDeviceId;
        final cached = id == null
            ? null
            : await _amneziaWgProfileFor(
                userId: userId,
                deviceId: id,
                protocolVersions: engine.protocolVersions,
              );
        if (!_acceptConnectionOperation(operationId)) return;
        if (cached == null ||
            cached.locationId != location.id ||
            cached.deviceId != currentDeviceId ||
            cached.publicKey != amneziaWgKey ||
            cached.profile.protocolVersion != protocolVersion) {
          _recordNativeConnectionFailure(
            operationId,
            AppController._apiUnreachableFailureCode,
          );
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = AppController._apiUnreachableMessage;
          return;
        }
        ready = cached.profile;
      }
      var receivedProfile = false;
      if (ready == null) {
        try {
          if (protocolVersion == null) {
            final failure = _amneziaWgCatalogFailure;
            if (catalog == null && failure != null) throw failure;
            _transitionConnection(operationId, VpnStatus.error);
            errorMessage = AppController._amneziaWgUnavailableMessage;
            return;
          }
          ready = await _requestUnlessHeld(
            VpnProtocolPreference.amneziaWg,
            location.id,
            () => _amneziaWgReadyProfile(
              token,
              deviceId: currentDeviceId,
              location: location,
              publicKey: amneziaWgKey,
              protocolVersion: protocolVersion,
              dualStack:
                  catalog!
                      .ipFamiliesFor(location.id)
                      ?.contains(IpFamily.ipv6) ??
                  false,
              onResponse: () => receivedProfile = true,
              operationId: operationId,
            ),
          );
          if (ready == null) return;
          await DiagnosticLog.record(
            area: 'wireguard',
            event: 'api_configuration_received',
          );
        } catch (error) {
          // Never replay an older configuration over an activation in progress.
          if (receivedProfile || !_acceptConnectionOperation(operationId)) {
            rethrow;
          }
          final cached = await _amneziaWgProfileForBlockedApi(
            error,
            publicKey: amneziaWgKey,
            locationId: location.id,
            protocolVersions: engine.protocolVersions,
            operationId: operationId,
          );
          if (cached == null) rethrow;
          ready = cached.profile;
        }
        if (receivedProfile && _acceptConnectionOperation(operationId)) {
          // A ready activation remains useful even if this network rejects UDP.
          await _keepAmneziaWgProfile(
            AmneziaWgProfileRecord(
              userId: userId,
              publicKey: amneziaWgKey,
              profile: ready,
            ),
          );
        }
      }
      if (!_acceptConnectionOperation(operationId) ||
          ready.deviceId != currentDeviceId ||
          ready.locationId != location.id) {
        return;
      }
      realDeviceLocation = location;
      nativeConnectAttempted = true;
      if (!_transitionConnection(operationId, VpnStatus.connecting)) return;
      _notifyIfActive();
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_started',
      );
      if (!_acceptConnectionOperation(operationId) ||
          ready.locationId != _requestedLocation?.id) {
        return;
      }
      if (ready.deviceId != currentDeviceId) {
        _failDeviceChanged(operationId);
        return;
      }
      _forgetTunnelCity(VpnProtocol.wireGuard);
      await _wireguard.connectAmneziaWg(ready);
      if (!_acceptConnectionOperation(operationId)) return;
      _markNativeConnected(
        VpnProtocol.wireGuard,
        operationId: operationId,
        amneziaWg: true,
      );
      await DiagnosticLog.record(
        area: 'wireguard',
        event: 'native_connect_acknowledged',
      );
    } on ApiException catch (error) {
      if (!_acceptConnectionOperation(operationId)) return;
      await DiagnosticLog.recordFailure(
        area: 'wireguard',
        event: 'api_enrollment_failed',
        error: error,
        stage: 'enrollment',
      );
      final message = switch (error.errorCode) {
        'invalid_amneziawg_profile' || AppController._amneziaWgMismatchCode =>
          AppController._amneziaWgInvalidProfileMessage,
        'amneziawg_version_unsupported' ||
        'invalid_location' ||
        'invalid_ip_families' => AppController._amneziaWgUnavailableMessage,
        _ => null,
      };
      if (message != null) {
        if (!_transitionConnection(operationId, VpnStatus.error)) return;
        errorMessage = message;
        if (message == AppController._amneziaWgUnavailableMessage) {
          _recordNativeConnectionFailure(operationId, 'amneziawg_unavailable');
          unawaited(refreshAmneziaWg());
        } else if (error.errorCode != AppController._amneziaWgMismatchCode) {
          // Only this protocol is concerned: the automatic chain goes on.
          _automaticRefusals?.profile = Refusal.of(
            error,
            step: VpnProtocolPreference.amneziaWg,
            locationId: location.id,
          );
        }
        return;
      }
      await _handleDeviceEnrollmentError(
        error,
        token: token,
        identityWasReset: identityWasReset,
        step: VpnProtocolPreference.amneziaWg,
        operationId: operationId,
      );
      await _recordUnexplainedSilence(error, operationId);
    } on PlatformException catch (error) {
      await _nativeConnectionFailure(
        error,
        ConnectionPlan.amneziaWg,
        nativeConnectAttempted: nativeConnectAttempted,
        operationId: operationId,
      );
    } catch (error) {
      await _unexpectedConnectionFailure(
        error,
        ConnectionPlan.amneziaWg,
        nativeConnectAttempted: nativeConnectAttempted,
        operationId: operationId,
      );
    }
  }
}
