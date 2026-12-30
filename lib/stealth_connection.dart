// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Manage Stealth availability, cached entries, renewal and transport selection.
extension _StealthConnection on AppController {
  /// The engine fuzevpnd embeds, read once from system.hello. A service
  /// that cannot be reached leaves it unknown, and it is read again the
  /// next time it is needed. Windows and an older service have none.
  Future<StealthEngineInfo?> _readStealthEngine() {
    if (_stealthEngineRead) return Future.value(_stealthEngine);
    final epoch = _serviceCapabilitiesEpoch;
    return _stealthEngineReading ??= () async {
      try {
        final engine = await _wireguard.stealthEngine();
        if (_disposed || epoch != _serviceCapabilitiesEpoch) return null;
        _stealthEngine = engine;
        _stealthEngineRead = true;
        return engine;
      } catch (error) {
        _traceControllerFailure('runtime_state', 'stealth_engine', error);
        return null;
      } finally {
        if (epoch == _serviceCapabilitiesEpoch) _stealthEngineReading = null;
      }
    }();
  }

  bool get _stealthAvailabilityOutdated =>
      PlatformFeatures.isLinux &&
      _stealthAvailability != null &&
      _elapsed() - _stealthAvailabilityAt >= const Duration(minutes: 1);

  /// `location_ids` is the state of a moment: a full node, or one whose last
  /// report is late, comes back. An answer older than a minute is therefore
  /// asked again before it refuses a connection. An API out of reach leaves
  /// it as it is, and never holds the connection for long.
  Future<void> _refreshOutdatedStealthRefusal() async {
    if (!_stealthAvailabilityOutdated) return;
    await refreshStealthAvailability().timeout(
      const Duration(seconds: 10),
      onTimeout: () {},
    );
  }

  Future<void> _refreshStealthAvailability(int epoch, String userId) async {
    final serviceEpoch = _serviceCapabilitiesEpoch;
    bool current() =>
        serviceEpoch == _serviceCapabilitiesEpoch &&
        _isCurrentSession(epoch, userId);
    // Without an engine nothing is read, and nothing changes.
    var engineFound = false;
    try {
      final engine = await _readStealthEngine();
      if (engine == null || !current()) return;
      engineFound = true;
      final deviceId = currentDeviceId;
      if (deviceId != null) {
        await _stealthCacheFor(userId: userId, deviceId: deviceId);
        if (!current()) return;
      }
      // Under a protection that keeps this window from the API, or while
      // the runtime state is unknown, nothing is sent.
      if (_subscriptionApiBlocked ||
          (vpnStatus == VpnStatus.blocked &&
              !_apiReachableUnderRetainedProtection)) {
        return;
      }
      if (_stealthAvailabilityHeld) return;
      final token = await _accessToken();
      if (token == null || !current() || _isUnconfirmed(token)) return;
      final availability = await _api.stealthAvailability(token);
      if (!current()) return;
      // Its entries are asked now, not at the end of the wait.
      if (_stealthAvailability == null) {
        final state = _protocolPreparation;
        if (state.failures.remove(VpnProtocolPreference.stealth) != null) {
          state.timers.remove(VpnProtocolPreference.stealth)?.cancel();
        }
      }
      _stealthAvailability = availability;
      _stealthAvailabilityAt = _elapsed();
      _stealthServiceUnsupported = false;
    } on ApiException catch (error) {
      _traceControllerFailure('account', 'stealth_availability', error);
      if (!current()) return;
      if (error.observedHttpStatus == HttpStatus.notFound &&
          !error.unreadableBody) {
        _stealthServiceUnsupported = true;
        _stealthAvailability = null;
      } else if (error.statusCode == HttpStatus.conflict &&
          error.observedHttpStatus == HttpStatus.conflict &&
          error.errorCode == 'account_login_required') {
        _stealthAvailability = StealthAvailability.unavailable;
        _stealthAvailabilityAt = _elapsed();
      } else if (PlatformFeatures.isLinux) {
        final seconds =
            error.retryAfterSeconds ??
            (error.statusCode == HttpStatus.tooManyRequests ? 60 : 0);
        if (seconds > 0) {
          _stealthAvailabilityNotBefore = _deadline(
            Duration(seconds: seconds.clamp(1, 3600)),
          );
        }
      }
    } catch (error) {
      _traceControllerFailure('account', 'stealth_availability', error);
    } finally {
      if (engineFound && current()) _notifyIfActive();
    }
  }

  /// The cache record of [deviceId] for [userId]: the one in memory, or
  /// the store's. An unreadable record is an empty cache.
  Future<StealthCacheRecord?> _stealthCacheFor({
    required String userId,
    required String deviceId,
  }) async {
    final known = _stealthCache;
    if (known != null && known.userId == userId && known.deviceId == deviceId) {
      return known;
    }
    final record = await _store.stealthCache(
      userId: userId,
      deviceId: deviceId,
    );
    if (record == null ||
        _disposed ||
        profile?.userId != userId ||
        currentDeviceId != deviceId) {
      return record;
    }
    _stealthCache = record;
    _stealthEngineOutdatedVersion ??= record.engineOutdatedVersion;
    _handStealthEntriesToService();
    return record;
  }

  /// Best effort: the cache only spares API requests.
  Future<void> _saveStealthCache(StealthCacheRecord record) async {
    final former = _stealthCache?.entries;
    _stealthCache = record;
    if (!identical(former, record.entries)) _handStealthEntriesToService();
    try {
      await _store.saveStealthCache(record.encode());
    } catch (error) {
      _traceControllerFailure('storage', 'stealth_cache', error);
    }
  }

  /// The service connects again by itself with the entries of the last
  /// connection, as long as they are valid. It ignores entries that renew
  /// nothing, and an earlier service does not know the call: no failure
  /// matters here, and nothing waits for the answer.
  void _handStealthEntriesToService() {
    final record = _stealthCache;
    if (!PlatformFeatures.isLinux || record == null) return;
    unawaited(
      _safe<void>(
        _wireguard.updateStealthEntries(
          accountId: record.userId,
          configuration: record.configuration,
          entries: record.entries,
        ),
      ),
    );
  }

  Future<void> _clearStealthCache() async {
    _stealthCache = null;
    _stealthRefreshHeld = null;
    // The AmneziaWG profile belongs to the same device and account, and is
    // forgotten in the same cases (device gone or moved, sign-out).
    await _clearAmneziaWgProfile();
    // Only fuzevpnd stores one (Linux, with an engine); on Windows the key
    // does not exist.
    if (!PlatformFeatures.isLinux) return;
    _wireGuardProfileRecord = null;
    await _safe<void>(_store.clearWireGuardProfile());
    await _safe<void>(_store.clearStealthCache());
  }

  /// The API refused [version]: it is never declared again, and the cache
  /// keeps the refusal for the next start.
  Future<void> _rememberStealthEngineOutdated(String version) async {
    _stealthEngineOutdatedVersion = version;
    final record = _stealthCache;
    if (record != null && record.engineOutdatedVersion != version) {
      await _saveStealthCache(record.withEngineOutdatedVersion(version));
    }
  }

  /// While a stealth tunnel is open, renews its entries through it once
  /// their refresh_after has passed (contract: "par le tunnel ouvert").
  /// Checked when the tunnel comes up and on each healthy tunnel check,
  /// against the date so that a suspend is caught up; one renewal at
  /// a time, none inside a Retry-After, and none again for
  /// [AppController._stealthRenewalRetryDelay] after one that did not succeed.
  void _renewStealthEntriesIfDue() {
    final record = _stealthCache;
    final userId = profile?.userId;
    final engine = _stealthEngine;
    final now = _now();
    final held = _stealthRenewalNotBefore?.passed == false;
    final badRequest = _stealthBadRequest;
    if (_stealthRenewalRunning ||
        !stealthActive ||
        vpnStatus != VpnStatus.connected ||
        record == null ||
        userId == null ||
        record.userId != userId ||
        record.deviceId != currentDeviceId ||
        !record.entries.refreshDueAt(now) ||
        held ||
        _stealthRequestsHeld ||
        _stealthServiceUnsupported ||
        (engine != null &&
            (engine.version == _stealthEngineOutdatedVersion ||
                (badRequest != null &&
                    badRequest.deviceId == record.deviceId &&
                    badRequest.engineVersion == engine.version)))) {
      return;
    }
    // Held from the start: an answer that changes nothing, or a renewal
    // that never got sent, is not tried again on the next check.
    _stealthRenewalNotBefore = _deadline(
      AppController._stealthRenewalRetryDelay,
    );
    _stealthRenewalRunning = true;
    unawaited(
      _refreshStealthEntriesInBackground(
        record,
      ).whenComplete(() => _stealthRenewalRunning = false),
    );
  }

  /// Requests the entries again once refresh_after has passed, through the
  /// open tunnel. Nothing visible depends on it.
  Future<void> _refreshStealthEntriesInBackground(
    StealthCacheRecord record,
  ) async {
    final epoch = _sessionEpoch;
    final userId = record.userId;
    bool current() =>
        _isCurrentSession(epoch, userId) &&
        currentDeviceId == record.deviceId &&
        stealthActive;
    StealthEngineInfo? engine;
    try {
      engine = await _readStealthEngine();
      if (engine == null ||
          engine.version == _stealthEngineOutdatedVersion ||
          _stealthRequestsHeld ||
          !current()) {
        return;
      }
      final token = await _accessToken();
      if (token == null || !current() || _isUnconfirmed(token)) return;
      final entries = await _api.deviceStealthEntries(
        token: token,
        deviceId: record.deviceId,
        transports: engine.supportedTransports,
        engineVersion: engine.version,
      );
      if (!current()) return;
      await _saveStealthCache(
        StealthCacheRecord(
          userId: userId,
          deviceId: record.deviceId,
          locationId: record.locationId,
          engineVersion: engine.version,
          configuration: record.configuration,
          entries: entries,
          receivedAt: _now(),
          engineOutdatedVersion: _stealthEngineOutdatedVersion,
        ),
      );
    } on ApiException catch (error) {
      _traceControllerFailure('wireguard', 'stealth_refresh', error);
      if (!_isCurrentSession(epoch, userId)) return;
      _holdStealthRequestsAfter(error);
      if (engine == null) return;
      if (error.statusCode == HttpStatus.conflict &&
          error.errorCode == 'stealth_engine_outdated') {
        // The version this request declared, which the API refused: the
        // cached record may hold an older one.
        await _rememberStealthEngineOutdated(engine.version);
      } else if (error.statusCode == HttpStatus.badRequest &&
          !error.unreadableBody) {
        _stealthBadRequest = (
          deviceId: record.deviceId,
          engineVersion: engine.version,
        );
      }
    } catch (error) {
      _traceControllerFailure('wireguard', 'stealth_refresh', error);
    }
  }

  /// A 429 to an entries request: none is sent before its Retry-After (at
  /// least a second; the API's window is one minute when it says nothing).
  void _holdStealthRequestsAfter(ApiException error) {
    if (error.observedHttpStatus != HttpStatus.tooManyRequests) return;
    final seconds = (error.retryAfterSeconds ?? 60).clamp(1, 3600);
    _stealthRequestsNotBefore = _deadline(Duration(seconds: seconds));
  }

  /// An entries request would fall inside the Retry-After of a 429.
  bool get _stealthRequestsHeld => _stealthRequestsNotBefore?.passed == false;

  /// The availability would be read inside the wait the server gave.
  bool get _stealthAvailabilityHeld =>
      _stealthAvailabilityNotBefore?.passed == false;

  /// An explicit stealth connection needs the service's engine, in a
  /// version the API accepts, and a location the mode is offered on: the
  /// attempt otherwise ends here, before any protection is prepared.
  Future<bool> _stealthConnectionAllowed(int? operationId) async {
    final engine = await _readStealthEngine();
    if (!_acceptConnectionOperation(operationId)) return false;
    String? refusal;
    if (engine == null) {
      // Unread: the service did not answer, which its own text says.
      refusal = _stealthEngineRead
          ? AppController._stealthUpdateMessage
          : _wireGuardPlatformErrorMessage('broker_unavailable');
    } else if (!_stealthEngineUsable) {
      refusal = AppController._stealthUpdateMessage;
    } else if (_stealthServiceUnsupported) {
      refusal = AppController._stealthUnavailableMessage;
    } else {
      final location = _requestedLocation!;
      final userId = profile?.userId;
      final deviceId = currentDeviceId;
      if (userId != null && deviceId != null) {
        await _stealthCacheFor(userId: userId, deviceId: deviceId);
        if (!_acceptConnectionOperation(operationId)) return false;
      }
      // Which locations offer the mode, unless this one's cache is enough.
      if (_usableStealthCacheFor(location.id) == null &&
          _stealthAvailability == null) {
        await refreshStealthAvailability();
        if (!_acceptConnectionOperation(operationId)) return false;
      } else if (!_locationOffersStealth(location)) {
        await _refreshOutdatedStealthRefusal();
        if (!_acceptConnectionOperation(operationId)) return false;
      }
      if (_stealthServiceUnsupported) {
        refusal = AppController._stealthUnavailableMessage;
      } else if (!_stealthEngineUsable) {
        refusal = AppController._stealthUpdateMessage;
      } else if (!_locationOffersStealth(location)) {
        refusal = AppController._protocolNotOnServerMessage;
      }
    }
    if (refusal == null) return true;
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = refusal;
    _notifyIfActive();
    return false;
  }

  /// Whether the automatic chain's stealth step can run for the requested
  /// location: an engine the API accepts, then this device's valid cache,
  /// or ([cacheOnly] false) a location the account is offered the mode on,
  /// or the one the device was enrolled on before the chain
  /// ([enrolledLocationId]).
  Future<bool> _stealthFallbackUsable({
    required bool cacheOnly,
    required String? enrolledLocationId,
    int? operationId,
  }) async {
    final engine = await _readStealthEngine();
    if (!_acceptConnectionOperation(operationId) ||
        engine == null ||
        !_stealthEngineUsable ||
        _stealthServiceUnsupported) {
      return false;
    }
    final location = _requestedLocation;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    if (location == null ||
        userId == null ||
        !location.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return false;
    }
    if (deviceId != null) {
      await _stealthCacheFor(userId: userId, deviceId: deviceId);
      if (!_acceptConnectionOperation(operationId)) return false;
    }
    if (_usableStealthCacheFor(location.id) != null) return true;
    if (cacheOnly) return false;
    final refused = _stealthRefused;
    if (refused != null &&
        refused.deviceId == deviceId &&
        refused.locationId == location.id) {
      return false;
    }
    // location_ids only says where a new enrollment may go: on the
    // device's own location the entries request decides.
    bool offered() {
      final availability = _stealthAvailability;
      return availability != null &&
          availability.available &&
          availability.offersKnownTransport &&
          (availability.locationIds.contains(location.id) ||
              enrolledLocationId == location.id);
    }

    if (_stealthAvailability == null) {
      await refreshStealthAvailability();
    } else if (!offered()) {
      await _refreshOutdatedStealthRefusal();
    }
    return _acceptConnectionOperation(operationId) &&
        _stealthEngineUsable &&
        !_stealthServiceUnsupported &&
        offered();
  }

  /// The cache record that connects without the API after [error], or
  /// null: [error] must leave it usable ([_cachedProfileAllowedAfter]), the
  /// record be valid for this account, device and location, and the Internet
  /// work (or, under an armed protection, the service be unable to tell).
  Future<StealthCacheRecord?> _stealthCacheForBlockedApi(
    Object error, {
    int? operationId,
  }) async {
    if (!_cachedProfileAllowedAfter(error) ||
        !_stealthEngineUsable ||
        _stealthServiceUnsupported) {
      return null;
    }
    final location = _requestedLocation;
    final userId = profile?.userId;
    final deviceId = currentDeviceId;
    if (location == null || userId == null || deviceId == null) return null;
    await _stealthCacheFor(userId: userId, deviceId: deviceId);
    if (!_acceptConnectionOperation(operationId)) return null;
    final record = _usableStealthCacheFor(location.id);
    if (record == null) return null;
    return await _internetReachableAfter(error, operationId: operationId)
        ? record
        : null;
  }

  /// The stealth entries of [configuration]'s device for this connection:
  /// the cached ones until their refresh_after, otherwise requested (and
  /// cached with the configuration). A transient refusal falls back on
  /// entries still valid; the others follow the contract. Null once the
  /// failure is reported.
  Future<StealthEntries?> _stealthEntriesForConnection(
    String token,
    DeviceConfiguration configuration, {
    required String locationId,
    int? operationId,
  }) async {
    final userId = profile?.userId;
    final engine = _stealthEngine;
    if (userId == null) return null;
    if (engine == null || !_stealthEngineUsable) {
      _failStealth(operationId, AppController._stealthUpdateFailureCode);
      return null;
    }
    final deviceId = configuration.deviceId;
    await _stealthCacheFor(userId: userId, deviceId: deviceId);
    if (!_acceptConnectionOperation(operationId)) return null;
    final usable = _usableStealthCacheFor(locationId);
    if (usable != null && !usable.entries.refreshDueAt(_now())) {
      return usable.entries;
    }
    final badRequest = _stealthBadRequest;
    if (badRequest != null &&
        badRequest.deviceId == deviceId &&
        badRequest.engineVersion == engine.version) {
      // The same request was refused as malformed: never sent again.
      if (usable != null) return usable.entries;
      _failStealth(operationId, AppController._stealthUnavailableFailureCode);
      return null;
    }
    if (_stealthRequestsHeld) {
      // Inside the Retry-After of a 429: the account's shared limit is not
      // spent again.
      if (usable != null) return usable.entries;
      _failStealth(operationId, AppController._stealthRateLimitedFailureCode);
      return null;
    }
    for (var attempt = 0; ; attempt++) {
      try {
        _requireConfirmed(token);
        final entries = await _api.deviceStealthEntries(
          token: token,
          deviceId: deviceId,
          transports: engine.supportedTransports,
          engineVersion: engine.version,
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        _stealthRefused = null;
        await _saveStealthCache(
          StealthCacheRecord(
            userId: userId,
            deviceId: deviceId,
            locationId: locationId,
            engineVersion: engine.version,
            configuration: configuration,
            entries: entries,
            receivedAt: _now(),
            engineOutdatedVersion: _stealthEngineOutdatedVersion,
          ),
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        return entries;
      } on ApiException catch (error) {
        if (!_acceptConnectionOperation(operationId)) return null;
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        // Nothing was handed out nor noted: asked again once.
        if (attempt == 0 &&
            error.statusCode == HttpStatus.conflict &&
            error.observedHttpStatus == HttpStatus.conflict &&
            error.errorCode == 'account_changed_concurrently') {
          continue;
        }
        return _stealthEntriesRefused(
          error,
          token: token,
          usable: usable,
          deviceId: deviceId,
          locationId: locationId,
          engineVersion: engine.version,
          operationId: operationId,
        );
      } catch (error) {
        if (!_acceptConnectionOperation(operationId)) return null;
        // No answer: the entries still valid are tried.
        if (usable != null) return usable.entries;
        if (!AppController._isApiTransportFailure(error)) rethrow;
        await DiagnosticLog.recordFailure(
          area: 'wireguard',
          event: 'api_enrollment_failed',
          error: error,
          stage: 'enrollment',
        );
        final marker = await _apiTransportFailureMarker(
          error,
          operationId: operationId,
        );
        if (!_acceptConnectionOperation(operationId)) return null;
        // Entries this device held for this location expired, and the
        // API cannot renew them.
        _failStealth(
          operationId,
          (marker == AppController._apiBlockedFailureCode ||
                      marker == AppController._apiUnreachableFailureCode) &&
                  _expiredStealthCacheFor(locationId)
              ? 'stealth_entries_expired'
              : marker,
        );
        return null;
      }
    }
  }

  /// A refusal of `POST /v1/devices/{id}/stealth`, per the contract.
  Future<StealthEntries?> _stealthEntriesRefused(
    ApiException error, {
    required String token,
    required StealthCacheRecord? usable,
    required String deviceId,
    required String locationId,
    required String engineVersion,
    int? operationId,
  }) async {
    final observed = error.observedHttpStatus;
    final code = error.errorCode;
    if (observed == HttpStatus.notFound && !error.unreadableBody) {
      // A device removed from the account answers the same way.
      if (await _currentDeviceRemoved(operationId)) return null;
      if (!_acceptConnectionOperation(operationId)) return null;
      // Only an API older than the mode answers 404 to a device it
      // enrolled a moment ago: the mode is not offered.
      _stealthServiceUnsupported = true;
      _failStealth(
        operationId,
        AppController._stealthUnavailableFailureCode,
        error: error,
      );
      return null;
    }
    if (observed == HttpStatus.conflict &&
        (code == 'stealth_unavailable' || code == 'device_not_wireguard')) {
      // Nothing new was handed out: entries still valid keep working.
      if (code == 'stealth_unavailable' && usable != null) {
        return usable.entries;
      }
      _stealthRefused = (deviceId: deviceId, locationId: locationId);
      _failStealth(
        operationId,
        AppController._stealthUnavailableFailureCode,
        error: error,
      );
      return null;
    }
    if (observed == HttpStatus.conflict && code == 'stealth_engine_outdated') {
      await _rememberStealthEngineOutdated(engineVersion);
      if (!_acceptConnectionOperation(operationId)) return null;
      _failStealth(
        operationId,
        AppController._stealthUpdateFailureCode,
        error: error,
      );
      return null;
    }
    if (observed == HttpStatus.tooManyRequests) {
      _holdStealthRequestsAfter(error);
      if (usable != null) return usable.entries;
      _failStealth(
        operationId,
        AppController._stealthRateLimitedFailureCode,
        error: error,
      );
      return null;
    }
    // A bad or intercepted answer (a proxy, a truncated body) is no
    // refusal from the API: as for a 5xx, the cache stays usable.
    final transient =
        error.unreadableBody ||
        (observed != null && observed >= HttpStatus.internalServerError) ||
        (observed == HttpStatus.conflict &&
            code == 'account_changed_concurrently') ||
        (observed == null && code == 'invalid_stealth_response') ||
        AppController._isApiTransportError(error);
    if (transient && usable != null) return usable.entries;
    if (error.statusCode == HttpStatus.badRequest && !error.unreadableBody) {
      // An error of this application: the same request is not repeated.
      _stealthBadRequest = (deviceId: deviceId, engineVersion: engineVersion);
    }
    // Session, subscription, account and server failures: the enrollment
    // rules, unchanged.
    await _handleDeviceEnrollmentError(
      error,
      token: token,
      identityWasReset: false,
      step: VpnProtocolPreference.stealth,
      operationId: operationId,
    );
    if (PlatformFeatures.isLinux) {
      await _recordUnexplainedSilence(error, operationId);
    }
    return null;
  }

  /// Ends a stealth attempt with the text of [marker], kept over a
  /// retained kill switch.
  void _failStealth(int? operationId, String marker, {ApiException? error}) {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    if (error != null) {
      _diagnosticCandidate = _apiFailureDiagnostic(
        error,
        operation: _diagnosticOperation,
        stage: 'enrollment',
      );
    }
    deviceEnrollmentIssue = null;
    _recordNativeConnectionFailure(operationId, marker);
    errorMessage =
        _keptFailureMessage(marker) ??
        AppController._liftProtectionMessage(marker) ??
        AppController._apiUnreachableMessage;
  }

  /// `wireguard.connectStealth`, with the contract's rule when every entry
  /// failed: while the API answers ([token]), the entries are requested
  /// again at once, once per failure, and tried once more if the answer
  /// changed them. The same entries with the same credentials are not
  /// requested again before their refresh_after. Returns the entries the
  /// tunnel came up with.
  Future<StealthEntries> _connectStealth(
    DeviceConfiguration configuration,
    StealthEntries entries, {
    required String? token,
    required String locationId,
    int? operationId,
  }) async {
    try {
      await _wireguard.connectStealth(configuration, entries);
      return entries;
    } on PlatformException catch (error, stackTrace) {
      final engine = _stealthEngine;
      final userId = profile?.userId;
      final deviceId = configuration.deviceId;
      final held = _stealthRefreshHeld;
      if (token == null ||
          engine == null ||
          userId == null ||
          engine.version == _stealthEngineOutdatedVersion ||
          !const {
            'stealth_entries_failed',
            'stealth_entries_expired',
          }.contains(error.code) ||
          !_acceptConnectionOperation(operationId) ||
          _stealthRequestsHeld ||
          (error.code == 'stealth_entries_failed' &&
              held != null &&
              held.deviceId == deviceId &&
              _now().isBefore(held.until))) {
        rethrow;
      }
      final StealthEntries fresh;
      try {
        _requireConfirmed(token);
        fresh = await _api.deviceStealthEntries(
          token: token,
          deviceId: deviceId,
          transports: engine.supportedTransports,
          engineVersion: engine.version,
        );
      } catch (refreshError) {
        _traceControllerFailure('wireguard', 'stealth_entries', refreshError);
        if (refreshError is ApiException) {
          _holdStealthRequestsAfter(refreshError);
          if (refreshError.statusCode == HttpStatus.conflict &&
              refreshError.errorCode == 'stealth_engine_outdated') {
            await _rememberStealthEngineOutdated(engine.version);
          }
        }
        // The tunnel's own failure is the outcome.
        Error.throwWithStackTrace(error, stackTrace);
      }
      if (!_acceptConnectionOperation(operationId)) {
        Error.throwWithStackTrace(error, stackTrace);
      }
      await _saveStealthCache(
        StealthCacheRecord(
          userId: userId,
          deviceId: deviceId,
          locationId: locationId,
          engineVersion: engine.version,
          configuration: configuration,
          entries: fresh,
          receivedAt: _now(),
          engineOutdatedVersion: _stealthEngineOutdatedVersion,
        ),
      );
      if (error.code == 'stealth_entries_failed' &&
          fresh.sameCredentials(entries)) {
        // The API hands out a blocked entry while it stays active.
        _stealthRefreshHeld = (deviceId: deviceId, until: fresh.refreshAfter);
        Error.throwWithStackTrace(error, stackTrace);
      }
      if (!_acceptConnectionOperation(operationId)) {
        Error.throwWithStackTrace(error, stackTrace);
      }
      await _wireguard.connectStealth(configuration, fresh);
      return fresh;
    }
  }

  /// After a stealth tunnel came up: the cache keeps the configuration it
  /// used (a new enrollment may have changed it), and entries due for
  /// renewal are requested through the open tunnel.
  Future<void> _keepStealthCache(
    DeviceConfiguration configuration,
    StealthEntries entries, {
    required String locationId,
  }) async {
    final userId = profile?.userId;
    final engine = _stealthEngine;
    if (userId == null || engine == null) return;
    final record = _stealthCache;
    final sameEntries = record != null && identical(record.entries, entries);
    final candidate = StealthCacheRecord(
      userId: userId,
      deviceId: configuration.deviceId,
      locationId: locationId,
      engineVersion: sameEntries ? record.engineVersion : engine.version,
      configuration: configuration,
      entries: entries,
      receivedAt: sameEntries ? record.receivedAt : _now(),
      engineOutdatedVersion: _stealthEngineOutdatedVersion,
    );
    if (record == null || candidate.encode() != record.encode()) {
      await _saveStealthCache(candidate);
    }
    _renewStealthEntriesIfDue();
  }
}
