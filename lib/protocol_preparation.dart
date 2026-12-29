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
  // Refusals that announced a wait, by protocol, and by server when they
  // name one: they never hold for another protocol or another server.
  final refusals = <(VpnProtocolPreference, String?), Refusal>{};
  final timers = <VpnProtocolPreference, Timer>{};
  // The failures in a row of each step. Its timer then brings the next
  // attempt, which the network coming back or the user may bring forward.
  final failures = <VpnProtocolPreference, int>{};
  final _random = Random();

  bool waitsAfterFailure(VpnProtocolPreference step) =>
      failures.containsKey(step) && timers.containsKey(step);

  /// [wait] is what the server asks for, if anything. Longer after each
  /// failure, up to half an hour, with a random part: the windows a failure
  /// stopped together do not come back together.
  Duration delayAfterFailure(VpnProtocolPreference step, Duration wait) {
    final count = failures[step] = (failures[step] ?? 0) + 1;
    if (count == 1 && wait > Duration.zero) return wait;
    final minutes = min(30, 1 << min(count - 1, 5));
    final delay = Duration(minutes: minutes) * (1 - _random.nextDouble() / 4);
    return delay > wait ? delay : wait;
  }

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
    failures.clear();
  }

  void reset() {
    deviceChanged(null);
    removed = false;
    devicesConfirmed = false;
    pending.clear();
    refusals.clear();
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
    final wg = record is WireGuardProfileRecord;
    if (_currentDevice?.location?.id != identity.$3) return;
    _noteDeviceProfiles(
      wireGuard: wg ? true : null,
      amneziaWg: wg ? null : true,
    );
  }

  /// A GET made before a profile was created, or given back, still describes
  /// the device as it was. Preserve its name, location and other profiles.
  void _noteDeviceProfiles({bool? wireGuard, bool? amneziaWg, bool? openVpn}) {
    final row = _currentDevice;
    if (row == null) return;
    wireGuard ??= row.hasWireGuardProfile;
    amneziaWg ??= row.hasAmneziaWgProfile;
    openVpn ??= row.hasOpenVpnProfile;
    if (wireGuard == row.hasWireGuardProfile &&
        amneziaWg == row.hasAmneziaWgProfile &&
        openVpn == row.hasOpenVpnProfile) {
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
            hasWireGuardProfile: wireGuard,
            hasAmneziaWgProfile: amneziaWg,
            hasOpenVpnProfile: openVpn,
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

  Refusal? _heldRefusal(VpnProtocolPreference step, String locationId) {
    final refusals = _protocolPreparation.refusals
      ..removeWhere((_, held) => held.deadline!.passed);
    return refusals[(step, null)] ?? refusals[(step, locationId)];
  }

  /// Keeps the wait the server announced with [error], if any, and returns
  /// it. A limit without a wait holds for the server's window, one minute.
  Duration? _holdRefusal(
    VpnProtocolPreference step,
    String locationId,
    ApiException error,
  ) {
    final seconds =
        error.retryAfterSeconds ??
        (error.statusCode == HttpStatus.tooManyRequests ? 60 : 0);
    if (seconds <= 0) return null;
    final wait = Duration(seconds: seconds);
    final refusal = Refusal.of(
      error,
      step: step,
      locationId: locationId,
      deadline: _deadline(wait),
    );
    _protocolPreparation.refusals[(step, refusal.locationId)] = refusal;
    return wait;
  }

  /// Sends the profile request of a connection, unless the server refused
  /// the same one and its wait is not over.
  Future<T> _requestUnlessHeld<T>(
    VpnProtocolPreference step,
    String locationId,
    Future<T> Function() request,
  ) async {
    if (!PlatformFeatures.isLinux) return request();
    final held = _heldRefusal(step, locationId);
    if (held != null) {
      // Nothing is sent: the device stays where it is known to be.
      final change = _preparedChange;
      if (change?.targetId == locationId &&
          _knownDeviceCityId != null &&
          _knownDeviceCityId != locationId) {
        change!.refused = true;
      }
      throw held.answer;
    }
    try {
      return await request();
    } on ApiException catch (error) {
      _holdRefusal(step, locationId, error);
      rethrow;
    }
  }

  void _retryPreparation(
    VpnProtocolPreference step, [
    Duration wait = Duration.zero,
  ]) => _schedulePreparation(
    step,
    _protocolPreparation.delayAfterFailure(step, wait),
  );

  /// The network is back or the user chose something: what failed is asked
  /// again at once, except where the server announced a wait.
  void _forgetPreparationFailures() {
    final state = _protocolPreparation;
    for (final step in state.failures.keys) {
      final held =
          state.refusals.entries.any(
            (it) => it.key.$1 == step && !it.value.deadline!.passed,
          ) ||
          step == VpnProtocolPreference.stealth &&
              (_stealthRequestsHeld || _stealthAvailabilityHeld);
      if (!held) state.timers.remove(step)?.cancel();
    }
    state.failures.clear();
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
    if (_deviceCityDoubtful) {
      unawaited(_readDeviceCity());
      return;
    }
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
    String locationId,
    Future<void> Function() run,
  ) {
    final state = _protocolPreparation;
    final pending = state.pending[step];
    if (pending != null) return pending;
    if (state.waitsAfterFailure(step) ||
        _heldRefusal(step, locationId) != null) {
      return Future.value();
    }
    final epoch = _sessionEpoch;
    final owner = profile?.userId;
    Future<void> attempt() async {
      try {
        await run();
        state.failures.remove(step);
      } catch (error) {
        if (!_isCurrentSession(epoch, owner)) return;
        _traceControllerFailure('wireguard', 'protocol_preparation', error);
        if (AppController._isApiTransportError(error) ||
            (error is ApiException &&
                (error.unreadableBody ||
                    error.statusCode >= HttpStatus.internalServerError) &&
                (error.retryAfterSeconds ?? 0) <= 0)) {
          _retryPreparation(step);
          return;
        }
        if (error is! ApiException) return;
        if (step == VpnProtocolPreference.wireGuard &&
            !error.unreadableBody &&
            (error.errorCode == 'device_identity_revoked' ||
                (currentDeviceId != null &&
                    error.statusCode == HttpStatus.notFound))) {
          await _confirmDeviceRemoval(() => _isCurrentSession(epoch, owner));
          return;
        }
        final wait = _holdRefusal(step, locationId, error);
        if (wait != null) _retryPreparation(step, wait);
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
    // While only the Stealth step fails, a direct profile this session
    // received is not asked again.
    bool prepared(Object? record) =>
        _freshlyPrepared(record) ||
        record != null &&
            _protocolPreparation.failures.containsKey(
              VpnProtocolPreference.stealth,
            ) &&
            _protocolPreparation.accepted[record] != null;
    if (_wireGuardProfileRecord?.locationId != target.id ||
        !prepared(_wireGuardProfileRecord)) {
      await _prepareStep(
        VpnProtocolPreference.wireGuard,
        target.id,
        () => _prepareWireGuardProfile(owner, target, current),
      );
    }
    if (!current()) return;
    final wg = _wireGuardProfileRecord;
    if (wg == null ||
        !prepared(wg) ||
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
      _retryPreparation(
        VpnProtocolPreference.stealth,
        _stealthAvailabilityNotBefore?.remaining ?? Duration.zero,
      );
    }
    // The AmneziaWG profile is never attached here: the API may then refuse
    // to move the device, so only a connection that uses it adds it.
    if (_stealthEngineUsable &&
        _stealthAvailability?.available == true &&
        _stealthAvailability?.offersKnownTransport == true) {
      await _prepareStep(
        VpnProtocolPreference.stealth,
        target.id,
        () => _prepareStealthEntries(wg, current),
      );
    }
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
        (id != null && _knownDeviceCityId != locationId)) {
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
    if (id == null) {
      if (await _store.amneziaWgDeviceId() != null) return;
      final removed = await _deviceRemovalKept();
      if (removed == true && current()) _noticeDeviceRemoved();
      if (removed != false) return;
    }
    if (!current() || binding != _deviceBindingEpoch) return;
    final key = await _wireguard.publicKeyForPreparation(
      accountId: owner,
      amneziaWg: false,
      deviceId: id,
    );
    final name = id == null ? await _deviceName() : null;
    final token = await _preparationToken(id, target.id);
    if (token == null || !current() || binding != _deviceBindingEpoch) return;
    if (id != null) {
      if (!await _deviceIsIn(target, token: token, deviceId: id) ||
          await _preparationToken(id, target.id) != token ||
          !current() ||
          binding != _deviceBindingEpoch) {
        return;
      }
    }
    final dual =
        target.supportsIpv6 &&
        (id == null || _currentDevice?.hasWireGuardProfile == false);
    Future<DeviceConfiguration?> request(bool dualStack) async {
      if (id != null) {
        return _api.attachWireGuardProfile(
          token: token,
          deviceId: id,
          publicKey: key,
          ipFamilies: dualStack ? dualStackIpFamilies : null,
        );
      }
      final placed = await _placeDevice(
        target,
        () => _api.registerDevice(
          token: token,
          name: name!,
          publicKey: key,
          locationId: target.id,
          ipFamilies: dualStack ? dualStackIpFamilies : null,
        ),
        current: () => current() && binding == _deviceBindingEpoch,
      );
      return placed?.answer;
    }

    DeviceConfiguration? configuration;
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
    if (configuration == null) return;
    final deviceId = configuration.deviceId;
    bool sameOwner() =>
        _isCurrentSession(epoch, owner) &&
        binding == _deviceBindingEpoch &&
        !_isRevokingCurrentDevice;
    if (!sameOwner() || deviceId.isEmpty || (id != null && id != deviceId)) {
      return;
    }
    // Another client may have moved the device since: this configuration
    // could then belong to either city.
    if (id != null &&
        !await _deviceIsIn(target, token: token, deviceId: deviceId)) {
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
      // The reason was lost: nothing is concluded from the status alone.
      if (error.unreadableBody) rethrow;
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
