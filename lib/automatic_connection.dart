// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// One Linux attempt may receive several profile refusals. Only the first
/// capacity rejection changes the catalogue, and only if no transport wins.
final class _AutomaticRefusals {
  _AutomaticRefusals(this.operationId);

  final int? operationId;
  Refusal? profile;
  ({DeviceEnrollmentIssue issue, Location? location})? capacity;
}

extension _AutomaticConnection on AppController {
  Future<void> _connectAutomatic(
    String token, {
    DeviceKey? resetKey,
    required int? operationId,
  }) async {
    final location = _requestedLocation!;
    final session = _sessionEpoch;
    final userId = profile!.userId;
    final binding = _binding;

    bool current() =>
        _isCurrentSession(session, userId) &&
        _acceptConnectionOperation(operationId) &&
        // A first registration or a key reset may replace this binding.
        (_binding == binding ||
            _binding.enrollment == (operationId: operationId)) &&
        _requestedLocation?.id == location.id &&
        !isLocationMigrationActive;

    final network =
        await _automaticNetwork?.forLocation(location.id) ??
        AutomaticNetworkPlan.empty;
    if (!current()) return;
    const direct = VpnProtocolPreference.wireGuard;
    const amnezia = VpnProtocolPreference.amneziaWg;
    final supportsDirect = location.supportedProtocols.contains(
      VpnProtocol.wireGuard,
    );
    final city = _enrolledLocationId;
    var mustMove = city != null && city != location.id;
    final refusals = _AutomaticRefusals(operationId);
    Refusal? directRefusal;
    var cacheOnly = false;
    WireGuardProfileRecord? activation;
    DeviceEnrollmentIssue? kept;
    ({String? message, DeviceEnrollmentIssue? issue})? ended;
    var allFailed = false;

    // Hide an intermediate error while checking the next engine. The last
    // notice is restored if there is no other usable transport.
    bool continueChain() {
      if (!current()) return false;
      if (vpnStatus != VpnStatus.error) return true;
      ended = (message: errorMessage, issue: deviceEnrollmentIssue);
      return _prepareFallback(operationId, vpnProtocol) && current();
    }

    bool startStep() {
      if (!current()) return false;
      refusals.profile = null;
      _recordNativeConnectionFailure(operationId, null);
      return _prepareFallback(operationId, vpnProtocol) && current();
    }

    Future<bool> attempt(VpnProtocolPreference step) async {
      final wireGuard = step == direct;
      // A lost registration reply must never cause a second device creation.
      if (!wireGuard && cacheOnly && currentDeviceId == null) return true;
      if (!startStep()) return false;
      ConnectionFallback? next;
      if (wireGuard) {
        next = await _enrollAndConnect(
          token,
          identityWasReset: resetKey == DeviceKey.wireGuard,
          operationId: operationId,
        );
      } else {
        await _enrollAndConnectAmneziaWg(
          token,
          identityWasReset: resetKey == DeviceKey.amneziaWg,
          operationId: operationId,
          cacheOnly: cacheOnly,
        );
        next = ConnectionFallback.afterAmneziaWg(_command?.failure);
      }
      if (!current()) return false;
      if (vpnStatus == VpnStatus.connected) {
        await network.markWorking(step);
        return false;
      }
      if (refusals.profile case final refusal?) {
        if ((wireGuard && mustMove) ||
            (currentDeviceId == null && refusal.mayHaveActed)) {
          return false;
        }
        if (wireGuard) directRefusal = refusal;
        if (const {
          'wireguard_profile_exists',
          'amneziawg_profile_exists',
          'server_full',
        }.contains(refusal.code)) {
          kept ??= deviceEnrollmentIssue;
        }
        return continueChain();
      }
      if (next == null) return false;
      if (next == ConnectionFallback.cachedStealth) {
        cacheOnly = true;
      } else if (wireGuard) {
        // A persisted activation means the API already timed out.
        activation = _wireGuardProfileRecord;
        cacheOnly = activation != null && !_freshlyPrepared(activation);
        if (await _movedSinceProfile(operationId)) {
          // A second enrollment brings the device back to the requested city.
          mustMove = true;
          return attempt(direct);
        }
      }
      if (!current()) return false;
      if (_reportHandshake(network, step) case final update?) await update;
      return continueChain();
    }

    Future<bool> stealthUsable() async =>
        supportsDirect &&
        directRefusal?.isLimit != false &&
        await _stealthFallbackUsable(
          cacheOnly: cacheOnly || directRefusal != null,
          enrolledLocationId: _enrolledLocationId,
          operationId: operationId,
        );

    _automaticRefusals = refusals;
    try {
      // Only direct WireGuard can move a device. Don't read another engine
      // before a successful first handshake.
      final first = supportsDirect && (mustMove || !network.shouldSkip(direct));
      if (first && !await attempt(direct)) return;
      final engine = _locationOffersAmneziaWg(location)
          ? await _readAmneziaWgEngine()
          : null;
      if (!current()) return;
      final supportsAmnezia =
          engine != null &&
          (_amneziaWgCatalog ?? AmneziaWgCatalog.fromLocations([location]))
                  .protocolVersionFor(location.id, engine.protocolVersions) !=
              null;
      // A refused WireGuard profile takes precedence over network hints.
      // Probe Stealth early only if no direct engine would be attempted.
      VpnProtocolPreference? preferred;
      if (supportsAmnezia &&
          (directRefusal != null || !network.shouldSkip(amnezia))) {
        preferred = amnezia;
      } else if (!first && await stealthUsable()) {
        preferred = VpnProtocolPreference.stealth;
      }
      if (!current()) return;
      final order = TransportPolicy.linuxFallbacks(
        wireGuardPending: supportsDirect && !first,
        amneziaAvailable: supportsAmnezia,
        preferred: preferred,
      );
      for (final step in order) {
        if (step != VpnProtocolPreference.stealth) {
          if (!await attempt(step)) return;
          continue;
        }
        // Only a new enrollment can change a negative initial check.
        if (preferred != step && !await stealthUsable()) continue;
        if (!startStep()) return;
        await _enrollAndConnect(
          token,
          identityWasReset: false,
          operationId: operationId,
          stealth: true,
          cachedStealthOnly: cacheOnly || directRefusal != null,
          automaticChain: true,
          reuseActivation: activation,
        );
        final failure = _command?.failure;
        allFailed = failure == AppController._automaticChainFailureCode;
        if (refusals.profile == null &&
            !AppController._stealthOnlyFailures.contains(failure)) {
          return;
        }
        if (!continueChain()) return;
      }
      if (!current()) return;
      if (allFailed) {
        _recordNativeConnectionFailure(
          operationId,
          AppController._automaticChainFailureCode,
        );
        ended = (
          message: AppController._allProtocolsFailedMessage,
          issue: null,
        );
      }
      ended ??= (
        message: AppController._amneziaWgUnavailableMessage,
        issue: null,
      );
    } finally {
      _automaticRefusals = null;
      if (_acceptConnectionOperation(operationId) &&
          vpnStatus != VpnStatus.connected) {
        if (ended case final last? when vpnStatus == VpnStatus.preparing) {
          _transitionConnection(operationId, VpnStatus.error);
          errorMessage = last.message;
          deviceEnrollmentIssue = last.issue;
        }
        final failure = _command?.failure;
        if (kept != null &&
            current() &&
            failure != AppController._offlineFailureCode &&
            AppController._liftProtectionMessage(failure) == null) {
          deviceEnrollmentIssue ??= kept;
        }
        if (refusals.capacity case final rejected?) {
          _refreshAfterCapacityRejection(rejected.issue, rejected.location);
        }
      }
    }
  }

  Future<void> _keepWireGuardProfile(WireGuardProfileRecord record) async {
    if (!PlatformFeatures.isLinux ||
        record.userId != profile?.userId ||
        record.deviceId != currentDeviceId) {
      return;
    }
    _wireGuardProfileRecord = record;
    _rememberPrepared(record);
    try {
      await _store.saveWireGuardProfile(record.encode());
    } catch (error) {
      _traceControllerFailure('storage', 'wireguard_cache', error);
    }
  }

  Future<DeviceConfiguration?> _wireGuardForConnection({
    required String token,
    required String publicKey,
    required int? operationId,
    required bool identityWasReset,
    required WireGuardProfileRecord? reuseActivation,
  }) async {
    final userId = profile!.userId;
    final node = _requestedLocation!.id;
    final deviceId = currentDeviceId;
    final session = _sessionEpoch;
    bool current() =>
        _isCurrentSession(session, userId) &&
        _acceptConnectionOperation(operationId) &&
        _requestedLocation?.id == node;
    bool matches(WireGuardProfileRecord record) =>
        deviceId != null &&
        deviceId == currentDeviceId &&
        _currentDevice?.hasWireGuardProfile != false &&
        (_enrolledLocationId == null || _enrolledLocationId == node) &&
        record.matches(
          userId: userId,
          deviceId: deviceId,
          locationId: node,
          publicKey: publicKey,
        );
    final prepared = reuseActivation ?? _wireGuardProfileRecord;
    if (PlatformFeatures.isLinux &&
        !identityWasReset &&
        prepared != null &&
        matches(prepared) &&
        (reuseActivation != null || _freshlyPrepared(prepared))) {
      if (reuseActivation == null) _unaskedProfileOperation = operationId;
      return prepared.configuration;
    }
    try {
      final result = await _requestUnlessHeld(
        VpnProtocolPreference.wireGuard,
        node,
        () => _registerDevice(
          token: token,
          publicKey: publicKey,
          protocol: VpnProtocol.wireGuard,
          operationId: operationId,
        ),
      );
      if (PlatformFeatures.isLinux && result != null && current()) {
        await _keepWireGuardProfile(
          WireGuardProfileRecord(
            userId: userId,
            publicKey: publicKey,
            locationId: node,
            configuration: result.configuration,
          ),
        );
      }
      return result?.configuration;
    } catch (error) {
      if (!PlatformFeatures.isLinux ||
          identityWasReset ||
          deviceId == null ||
          !current() ||
          !_cachedProfileAllowedAfter(error) ||
          _currentDevice?.hasWireGuardProfile == false ||
          (_enrolledLocationId != null && _enrolledLocationId != node)) {
        rethrow;
      }
      final cached = prepared != null && matches(prepared)
          ? prepared
          : await _safe(
              _store.wireGuardProfile(
                userId: userId,
                deviceId: deviceId,
                locationId: node,
                publicKey: publicKey,
              ),
            );
      if (!current() || cached == null || !matches(cached)) rethrow;
      if (!await _internetReachableAfter(error, operationId: operationId) ||
          !current() ||
          !matches(cached)) {
        rethrow;
      }
      _wireGuardProfileRecord = cached;
      return cached.configuration;
    }
  }
}
