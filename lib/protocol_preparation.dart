// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// Background preparation never owns a connection command. In particular it
/// cannot arm protection, move a device or replace an existing identity.
class _ProtocolPreparation {
  bool devicesConfirmed = false;
  bool removed = false;
  String? stealthDeviceGone;
  final pending = <VpnProtocolPreference, Future<void>>{};
  // The cache itself owns the profiles. Forget the timestamp along with
  // the profile, including when a migration invalidates it on the same id.
  Expando<Duration> accepted = Expando();
  final delays = <VpnProtocolPreference, (Duration, ApiException)>{};
  final timers = <VpnProtocolPreference, Timer>{};

  void deviceChanged(String? id) {
    // A removal from the app or another client is deliberate. Do not spend
    // the newly freed slot by automatically replacing that device.
    removed = id == null;
    stealthDeviceGone = null;
    accepted = Expando();
    for (final timer in timers.values) {
      timer.cancel();
    }
    timers.clear();
  }

  void reset() {
    deviceChanged(null);
    removed = false;
    devicesConfirmed = false;
    pending.clear();
    delays.clear();
  }

  void dispose() => reset();
}

extension _PrepareProtocols on AppController {
  /// Only a response received in this session can replace an online POST.
  /// A persisted profile remains usable via the separate offline path.
  void _rememberPrepared(Object record) {
    if (!PlatformFeatures.isLinux || _disposed) return;
    final identity = switch (record) {
      WireGuardProfileRecord() => (
        record.userId,
        record.deviceId,
        record.locationId,
      ),
      AmneziaWgProfileRecord() => (
        record.userId,
        record.deviceId,
        record.locationId,
      ),
      _ => null,
    };
    if (identity == null ||
        identity.$1 != profile?.userId ||
        identity.$2 != currentDeviceId) {
      return;
    }
    _protocolPreparation.accepted[record] = _elapsed();
    // A GET made before the attachment may still describe a device with
    // just the other protocol. Preserve its name, location and OpenVPN.
    final row = _currentDevice;
    final wg = record is WireGuardProfileRecord;
    if (row == null ||
        row.location?.id != identity.$3 ||
        (wg ? row.hasWireGuardProfile : row.hasAmneziaWgProfile) == true) {
      return;
    }
    _invalidateDeviceSnapshots();
    devices = [
      for (final device in devices)
        if (identical(device, row))
          VpnDevice(
            deviceId: row.deviceId,
            name: row.name,
            location: row.location,
            createdAt: row.createdAt,
            hasWireGuardProfile: wg ? true : row.hasWireGuardProfile,
            hasAmneziaWgProfile: wg ? row.hasAmneziaWgProfile : true,
            hasOpenVpnProfile: row.hasOpenVpnProfile,
          )
        else
          device,
    ];
    _notifyProtocolChange();
  }

  bool _freshlyPrepared(Object? record) {
    if (!PlatformFeatures.isLinux || record == null) return false;
    final received = _protocolPreparation.accepted[record];
    if (received == null) return false;
    final age = _elapsed() - received;
    return !age.isNegative && age < const Duration(minutes: 5);
  }

  Future<void> _awaitPendingProfileWrite([
    VpnProtocolPreference step = VpnProtocolPreference.wireGuard,
  ]) async {
    final pending = _protocolPreparation.pending[step];
    if (pending != null) await pending;
  }

  void _checkPreparationRetry(VpnProtocolPreference step) {
    if (!PlatformFeatures.isLinux) return;
    final held = _protocolPreparation.delays[step];
    if (held == null) return;
    final remaining = held.$1 - _elapsed();
    if (remaining <= Duration.zero) {
      _protocolPreparation.delays.remove(step);
      return;
    }
    throw ApiException(
      statusCode: held.$2.statusCode,
      observedHttpStatus: held.$2.observedHttpStatus,
      errorCode: held.$2.errorCode,
      retryAfterSeconds:
          (remaining.inMicroseconds / Duration.microsecondsPerSecond).ceil(),
    );
  }

  void _schedulePreparation(VpnProtocolPreference step, Duration delay) {
    if (_disposed || delay <= Duration.zero) return;
    final timers = _protocolPreparation.timers;
    final epoch = _sessionEpoch;
    final owner = profile?.userId;
    timers[step]?.cancel();
    timers[step] = Timer(delay, () {
      timers.remove(step);
      if (!_isCurrentSession(epoch, owner) || !_readyToPrepare) return;
      if (step == VpnProtocolPreference.stealth &&
          _stealthAvailability == null &&
          !_stealthServiceUnsupported) {
        unawaited(refreshStealthAvailability());
      } else {
        _prepareProtocolsIfPossible();
      }
    });
  }

  bool get _readyToPrepare =>
      PlatformFeatures.isLinux &&
      isInitialized &&
      !_disposed &&
      !_isSigningOut &&
      !_isExpiringSession &&
      !_subscriptionApiBlocked &&
      !savedSessionVerificationPending &&
      _sharedDeviceBinding &&
      profile?.emailVerified == true &&
      profile!.userId.isNotEmpty &&
      _protocolPreparation.devicesConfirmed &&
      devicesReachable &&
      apiReachable &&
      !isLoadingLocations &&
      !isLoadingDevices &&
      !_connectionPreferencesPending &&
      !_locationSelectionUnavailable &&
      !isConnectionBusy &&
      !isLocationMigrationActive &&
      _trackedMigration == null &&
      !_amneziaWgHintReadPending &&
      _unsavedDeviceId == null &&
      (vpnStatus == VpnStatus.disconnected ||
          vpnStatus == VpnStatus.connected) &&
      (subscription?.hasAccess ?? true);

  /// Called when the account, device list, catalogue or network becomes
  /// available. Independent triggers share each request, including a click
  /// on Connect that arrives while the first registration is being saved.
  void _prepareProtocolsIfPossible({bool devicesConfirmed = false}) {
    if (!PlatformFeatures.isLinux || _disposed) return;
    if (devicesConfirmed) _protocolPreparation.devicesConfirmed = true;
    if (!_readyToPrepare) return;
    final target = selectedLocation;
    if (target == null ||
        !target.supportedProtocols.contains(VpnProtocol.wireGuard)) {
      return;
    }
    final id = currentDeviceId;
    if (id == null) {
      // A suggestion, a missing binding after sign-out, or an unconfirmed
      // quota never authorizes a registration. A POST by key could move an
      // existing WireGuard-only device, so defer ambiguous cases to Connect.
      if (_protocolPreparation.removed ||
          _savedLocationId != target.id ||
          devices.length >= deviceLimit ||
          devices.any((device) => device.location != null) ||
          vpnStatus != VpnStatus.disconnected) {
        return;
      }
    } else if (_enrolledLocationId != target.id) {
      return;
    }
    final owner = profile!.userId;
    final session = _sessionEpoch;
    final revision = _connectionStateMachine.generation;
    bool current() =>
        _isCurrentSession(session, owner) &&
        _isCurrentConnectionGeneration(revision) &&
        _readyToPrepare &&
        selectedLocation?.id == target.id;
    unawaited(_prepareProfiles(owner, target, current));
  }

  /// A failure affects only the preparation that observed it. In particular
  /// no stale background operation may change the foreground VPN status.
  Future<void> _prepareStep(
    VpnProtocolPreference step,
    Future<void> Function() run,
  ) {
    final state = _protocolPreparation;
    final pending = state.pending[step];
    if (pending != null) return pending;
    final held = state.delays[step];
    if (held != null && _elapsed() < held.$1) return Future.value();
    final epoch = _sessionEpoch;
    final owner = profile?.userId;
    Future<void> attempt() async {
      try {
        await run();
      } catch (error) {
        if (!_isCurrentSession(epoch, owner)) return;
        _traceControllerFailure('wireguard', 'protocol_preparation', error);
        if (AppController._isApiTransportError(error) ||
            (error is ApiException &&
                error.statusCode >= HttpStatus.internalServerError &&
                (error.retryAfterSeconds ?? 0) <= 0)) {
          // A transient failure affects only background work. A user command
          // or the next connectivity event may try again before this timer.
          _schedulePreparation(step, const Duration(minutes: 1));
          return;
        }
        if (error is! ApiException) return;
        final retry =
            error.retryAfterSeconds ??
            (error.statusCode == HttpStatus.tooManyRequests ? 60 : 0);
        if (retry <= 0) return;
        final delay = Duration(seconds: retry);
        state.delays[step] = (_elapsed() + delay, error);
        _schedulePreparation(step, delay);
      }
    }

    final work = attempt();
    state.pending[step] = work;
    return work.whenComplete(() {
      if (identical(state.pending[step], work)) state.pending.remove(step);
    });
  }

  Future<void> _prepareProfiles(
    String owner,
    Location target,
    bool Function() current,
  ) async {
    if (_wireGuardProfileRecord?.locationId != target.id ||
        !_freshlyPrepared(_wireGuardProfileRecord)) {
      await _prepareStep(
        VpnProtocolPreference.wireGuard,
        () => _prepareWireGuardProfile(owner, target, current),
      );
    }
    if (!current()) return;
    final wg = _wireGuardProfileRecord;
    if (wg == null ||
        !_freshlyPrepared(wg) ||
        wg.userId != owner ||
        wg.locationId != target.id ||
        wg.deviceId != currentDeviceId ||
        _enrolledLocationId != target.id) {
      return;
    }
    if (_stealthEngineUsable &&
        _stealthAvailability == null &&
        _stealthAvailabilityRequest == null &&
        !_stealthServiceUnsupported &&
        !_protocolPreparation.timers.containsKey(
          VpnProtocolPreference.stealth,
        )) {
      _schedulePreparation(
        VpnProtocolPreference.stealth,
        const Duration(minutes: 1),
      );
    }
    // Both operations use this same device. Do not wait up to a minute for
    // an activating AmneziaWG profile before caching the Stealth entries.
    await Future.wait([
      if ((_amneziaWgProfileRecord?.locationId != target.id ||
              !_freshlyPrepared(_amneziaWgProfileRecord)) &&
          _locationOffersAmneziaWg(target))
        _prepareStep(
          VpnProtocolPreference.amneziaWg,
          () => _prepareAmneziaProfile(wg, target, current),
        ),
      if (_stealthEngineUsable &&
          _stealthAvailability?.available == true &&
          _stealthAvailability?.offersKnownTransport == true)
        _prepareStep(
          VpnProtocolPreference.stealth,
          () => _prepareStealthEntries(wg, current),
        ),
    ]);
    if (current()) _refreshMissingDevice();
  }

  /// Re-read shared storage before a mutation and before accepting its
  /// answer. Another client can sign out or replace the binding meanwhile.
  Future<String?> _preparationToken(String? id, String locationId) async {
    final token = await _accessToken();
    if (token == null ||
        token != _profileSessionToken ||
        !await _deviceBindingUnchanged(id)) {
      return null;
    }
    final selected = await _store.selectedLocation();
    if (selected != _savedLocationId ||
        (selected != null && selected != locationId) ||
        (id != null && _enrolledLocationId != locationId)) {
      return null;
    }
    return token;
  }

  Future<void> _prepareWireGuardProfile(
    String owner,
    Location target,
    bool Function() current,
  ) async {
    final id = currentDeviceId;
    final epoch = _sessionEpoch;
    final binding = _deviceBindingEpoch;
    if (id == null && await _store.amneziaWgDeviceId() != null) return;
    if (!current() || binding != _deviceBindingEpoch) return;
    final key = await _wireguard.publicKeyForPreparation(
      accountId: owner,
      amneziaWg: false,
      deviceId: id,
    );
    final name = id == null ? await _deviceName() : null;
    final token = await _preparationToken(id, target.id);
    if (token == null || !current() || binding != _deviceBindingEpoch) return;
    final dual =
        target.supportsIpv6 &&
        (id == null || _currentDevice?.hasWireGuardProfile == false);
    Future<DeviceConfiguration> request(bool dualStack) => id == null
        ? _api.registerDevice(
            token: token,
            name: name!,
            publicKey: key,
            locationId: target.id,
            ipFamilies: dualStack ? dualStackIpFamilies : null,
          )
        : _api.attachWireGuardProfile(
            token: token,
            deviceId: id,
            publicKey: key,
            ipFamilies: dualStack ? dualStackIpFamilies : null,
          );
    DeviceConfiguration configuration;
    try {
      configuration = await request(dual);
    } on ApiException catch (error) {
      if (!dual ||
          error.statusCode != HttpStatus.serviceUnavailable ||
          error.errorCode != 'ipv6_unavailable' ||
          (error.retryAfterSeconds ?? 0) > 0 ||
          await _preparationToken(id, target.id) != token ||
          !current() ||
          binding != _deviceBindingEpoch) {
        rethrow;
      }
      configuration = await request(false);
    }
    final deviceId = configuration.deviceId;
    bool sameOwner() =>
        _isCurrentSession(epoch, owner) &&
        binding == _deviceBindingEpoch &&
        !_isRevokingCurrentDevice;
    if (!sameOwner() || deviceId.isEmpty || (id != null && id != deviceId)) {
      return;
    }
    // A click or a new selection cannot undo an accepted first registration.
    // Publish the binding to the same account only, without stealing a CLI
    // registration that completed while this request was running.
    if (id == null) {
      final verified = await _accessToken();
      if (!sameOwner() ||
          verified == null ||
          verified != _profileSessionToken) {
        return;
      }
      try {
        if (!await _store.compareAndSetCurrentDeviceId(null, deviceId)) {
          if (sameOwner()) _markDeviceListUncertain();
          return;
        }
      } catch (_) {
        if (sameOwner()) {
          currentDeviceId = deviceId;
          _unsavedDeviceId = deviceId;
          realDeviceLocation = target;
        }
        rethrow;
      }
      if (!sameOwner()) return;
      currentDeviceId = deviceId;
      realDeviceLocation = target;
      _notifyProtocolChange();
    }
    if (await _preparationToken(deviceId, target.id) == null ||
        !_isCurrentSession(epoch, owner) ||
        currentDeviceId != deviceId ||
        _isRevokingCurrentDevice ||
        isLocationMigrationActive ||
        selectedLocation?.id != target.id) {
      return;
    }
    await _keepWireGuardProfile(
      WireGuardProfileRecord(
        userId: owner,
        publicKey: key,
        locationId: target.id,
        configuration: configuration,
      ),
    );
  }

  Future<void> _prepareAmneziaProfile(
    WireGuardProfileRecord wg,
    Location target,
    bool Function() current,
  ) async {
    final versions = _amneziaWgEngine?.protocolVersions;
    final version = versions == null
        ? null
        : _amneziaWgCatalog?.protocolVersionFor(target.id, versions);
    if (version == null) return;
    final key = await _wireguard.publicKeyForPreparation(
      accountId: wg.userId,
      amneziaWg: true,
      deviceId: wg.deviceId,
    );
    final token = await _preparationToken(wg.deviceId, target.id);
    if (key == wg.publicKey || token == null || !current()) return;
    final epoch = _sessionEpoch;
    final binding = _deviceBindingEpoch;
    bool stillBound() =>
        _isCurrentSession(epoch, wg.userId) &&
        _deviceBindingEpoch == binding &&
        selectedLocation?.id == target.id &&
        _enrolledLocationId == target.id &&
        !_isRevokingCurrentDevice &&
        !isLocationMigrationActive;
    final ready = await _amneziaWgReadyProfile(
      token,
      deviceId: wg.deviceId,
      location: target,
      publicKey: key,
      protocolVersion: version,
      dualStack:
          _amneziaWgCatalog
              ?.ipFamiliesFor(target.id)
              ?.contains(IpFamily.ipv6) ??
          false,
      onResponse: () {},
      preparationCurrent: stillBound,
    );
    if (ready == null ||
        await _preparationToken(wg.deviceId, target.id) == null ||
        !stillBound()) {
      return;
    }
    await _keepAmneziaWgProfile(
      AmneziaWgProfileRecord(userId: wg.userId, publicKey: key, profile: ready),
    );
  }

  Future<void> _prepareStealthEntries(
    WireGuardProfileRecord wg,
    bool Function() current,
  ) async {
    final engine = _stealthEngine;
    if (engine == null ||
        _stealthServiceUnsupported ||
        _protocolPreparation.stealthDeviceGone == wg.deviceId ||
        _stealthRenewalRunning ||
        _stealthRequestsHeld ||
        _stealthBadRequest ==
            (deviceId: wg.deviceId, engineVersion: engine.version)) {
      return;
    }
    final cached = await _stealthCacheFor(
      userId: wg.userId,
      deviceId: wg.deviceId,
    );
    if (!current() || currentDeviceId != wg.deviceId) return;
    final usable = _usableStealthCacheFor(wg.locationId);
    if (usable != null && !usable.entries.refreshDueAt(_now())) {
      _schedulePreparation(
        VpnProtocolPreference.stealth,
        usable.entries.refreshAfter.difference(_now()),
      );
      return;
    }
    // The health check owns renewals through a live Stealth tunnel, even
    // after expiry. In every other case the session's pending request is
    // sufficient and cannot hold a later account's renewals open.
    if (stealthActive && cached?.locationId == wg.locationId) {
      _renewStealthEntriesIfDue();
      return;
    }
    final token = await _preparationToken(wg.deviceId, wg.locationId);
    if (!current() ||
        token == null ||
        !_stealthEngineUsable ||
        _stealthAvailability?.available != true ||
        _stealthRequestsHeld ||
        _stealthRenewalRunning) {
      return;
    }
    final epoch = _sessionEpoch;
    try {
      Future<StealthEntries> request() => _api.deviceStealthEntries(
        token: token,
        deviceId: wg.deviceId,
        transports: engine.supportedTransports,
        engineVersion: engine.version,
      );
      StealthEntries entries;
      try {
        entries = await request();
      } on ApiException catch (error) {
        if (error.observedHttpStatus != HttpStatus.conflict ||
            error.errorCode != 'account_changed_concurrently' ||
            (error.retryAfterSeconds ?? 0) > 0 ||
            await _preparationToken(wg.deviceId, wg.locationId) != token ||
            !current()) {
          rethrow;
        }
        entries = await request();
      }
      if (!_isCurrentSession(epoch, wg.userId) ||
          await _preparationToken(wg.deviceId, wg.locationId) == null ||
          !_isCurrentSession(epoch, wg.userId) ||
          selectedLocation?.id != wg.locationId ||
          isLocationMigrationActive ||
          _isRevokingCurrentDevice ||
          !entries.usableAt(_now())) {
        return;
      }
      _stealthRefused = null;
      _schedulePreparation(
        VpnProtocolPreference.stealth,
        entries.refreshAfter.difference(_now()),
      );
      await _saveStealthCache(
        StealthCacheRecord(
          userId: wg.userId,
          deviceId: wg.deviceId,
          locationId: wg.locationId,
          engineVersion: engine.version,
          configuration: wg.configuration,
          entries: entries,
          receivedAt: _now(),
          engineOutdatedVersion: _stealthEngineOutdatedVersion,
        ),
      );
    } on ApiException catch (error) {
      if (!_isCurrentSession(epoch, wg.userId) ||
          currentDeviceId != wg.deviceId) {
        return;
      }
      _holdStealthRequestsAfter(error);
      if (error.observedHttpStatus == HttpStatus.notFound) {
        _protocolPreparation.stealthDeviceGone = wg.deviceId;
        _stealthRefused = (deviceId: wg.deviceId, locationId: wg.locationId);
      } else if (error.errorCode == 'stealth_engine_outdated') {
        await _rememberStealthEngineOutdated(engine.version);
      } else if (error.statusCode == HttpStatus.badRequest) {
        _stealthBadRequest = (
          deviceId: wg.deviceId,
          engineVersion: engine.version,
        );
      }
      rethrow;
    }
  }
}
