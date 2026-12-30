// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

extension _EnrollmentFailure on ApiException {
  bool get ipv6Unavailable =>
      statusCode == HttpStatus.serviceUnavailable &&
      errorCode == 'ipv6_unavailable';
  bool get canRetryWithIpv4 => ipv6Unavailable && (retryAfterSeconds ?? 0) <= 0;
}

/// One local binding, including the interval with no device. Replacing it
/// invalidates outstanding work even if the same id later comes back.
final class _DeviceBinding {
  _DeviceBinding(this.id);

  final String? id;
  bool unsaved = false;
  String? get storedId => unsaved ? null : id;
  String? get unsavedId => unsaved ? id : null;

  // Only an enrollment by this command can change devices mid-chain.
  ({int? operationId})? enrollment;

  Future<bool> save(
    SecureStore store, {
    required bool shared,
    String? expected,
  }) async {
    if (shared) return store.compareAndSetCurrentDeviceId(expected, id!);
    await store.saveCurrentDeviceId(id!);
    return true;
  }
}

/// The device of this computer and its city, as the window last read them,
/// are only a copy. The `fuzevpn` command shares both, and a request stopped
/// before its answer may still have moved the device. Linux checks them
/// before a connection instead of assuming them.
extension _DeviceCity on AppController {
  void _bindEnrolledDevice(String id, int? operationId) {
    currentDeviceId = id;
    _binding.enrollment = (operationId: operationId);
  }

  bool get _deviceCityDoubtful => _deviceCityChecks < _deviceCityDoubts;

  /// The city of this device, or null while it is unknown or in doubt.
  String? get _knownDeviceCityId =>
      _deviceCityDoubtful ? null : _enrolledLocationId;

  /// This computer has no device any more: it was removed from the account.
  bool get _deviceRemoved =>
      currentDeviceId == null &&
      _deviceRemovedFrom != null &&
      _deviceRemovedFrom == profile?.userId;

  void _doubtDeviceCity() {
    if (!PlatformFeatures.isLinux) return;
    _deviceCityDoubts++;
    // An activation received a moment ago may be the one of the former city.
    _protocolPreparation.accepted = Expando();
  }

  /// [doubts] is the count when the request that settles the city was sent:
  /// a doubt raised since then stands.
  void _settleDeviceCity(int doubts) {
    if (doubts > _deviceCityChecks) _deviceCityChecks = doubts;
  }

  /// Compares the device and the city this attempt relies on with the shared
  /// store and, only when they may have changed, with the account. An API out
  /// of reach therefore never prevents a connection from a kept profile that
  /// nothing calls into question. [always]: this attempt needs the list in any
  /// case, for a request that names no city or to leave the one of the device.
  /// False when the list was needed and could not be read: nothing is
  /// forgotten, and the caller must not go on.
  Future<bool> _verifyDevice({required bool always, int? operationId}) async {
    if (!PlatformFeatures.isLinux || profile == null) return true;
    var needed = false;
    if (_sharedDeviceBinding) {
      try {
        final stored = await _store.currentDeviceId();
        if (!_acceptConnectionOperation(operationId)) return false;
        needed = (stored ?? _binding.unsavedId) != currentDeviceId;
      } catch (error) {
        if (!_acceptConnectionOperation(operationId)) return false;
        // The service compares the device again before it uses it.
        _traceControllerFailure('storage', 'device_binding_storage', error);
      }
    }
    needed =
        needed || (currentDeviceId != null && (always || _deviceCityDoubtful));
    if (!needed &&
        (currentDeviceId == null ||
            _currentDevice != null ||
            _amneziaWgEngine == null)) {
      return true;
    }
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId)) return false;
    return !needed ||
        (devicesReachable &&
            !isLoadingDevices &&
            (currentDeviceId == null ||
                (_currentDevice != null && !_deviceCityDoubtful)));
  }

  /// The account is out of reach and cannot say where this device is. A
  /// connection that the user asks for goes on with what this computer
  /// received for that city, when it is the last one known: a server that no
  /// longer has this device does not answer, and nothing else is risked.
  Future<bool> _keptProfileRemains(
    VpnProtocol? protocol,
    int? operationId,
  ) async {
    final city = _requestedLocation?.id;
    final owner = profile?.userId;
    final id = currentDeviceId;
    if (!_acceptConnectionOperation(operationId) ||
        !_userAsked(operationId) ||
        !_deviceListUnreachable ||
        protocol != VpnProtocol.wireGuard ||
        owner == null ||
        id == null ||
        _enrolledLocationId != city ||
        !await _deviceBindingUnchanged(id)) {
      return false;
    }
    bool chosen(VpnProtocolPreference protocol) =>
        protocolPreference == protocol ||
        protocolPreference == VpnProtocolPreference.automatic;
    if (chosen(VpnProtocolPreference.wireGuard)) {
      if (_wireGuardProfileRecord?.locationId == city) return true;
      final key = await _safe(
        _wireguard.publicKeyForPreparation(
          accountId: owner,
          amneziaWg: false,
          deviceId: id,
        ),
      );
      if (key != null &&
          await _safe(
                _store.wireGuardProfile(
                  userId: owner,
                  deviceId: id,
                  locationId: city!,
                  publicKey: key,
                ),
              ) !=
              null) {
        return true;
      }
    }
    if (chosen(VpnProtocolPreference.stealth)) {
      await _stealthCacheFor(userId: owner, deviceId: id);
      if (_usableStealthCacheFor(city) != null) return true;
    }
    if (chosen(VpnProtocolPreference.amneziaWg)) {
      final engine = await _readAmneziaWgEngine();
      final kept = engine == null
          ? null
          : await _safe(
              _amneziaWgProfileFor(
                userId: owner,
                deviceId: id,
                protocolVersions: engine.protocolVersions,
              ),
            );
      return kept?.locationId == city;
    }
    return false;
  }

  /// The server stayed silent for a profile received a moment ago, which this
  /// attempt used without asking for it again. `fuzevpn` may have moved the
  /// device since, unannounced. True when the account says so: a request then
  /// brings it back.
  Future<bool> _movedSinceProfile(int? operationId) async {
    final used = _unaskedProfileOperation;
    _unaskedProfileOperation = null;
    if (used == null ||
        used != operationId ||
        !_acceptConnectionOperation(operationId) ||
        !const {
          'tunnel_handshake_timeout',
          'stealth_entries_failed',
        }.contains(_command?.failure)) {
      return false;
    }
    final city = _requestedLocation?.id;
    final id = currentDeviceId;
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (!devicesReachable || isLoadingDevices) {
      // The next attempt asks for the profile instead.
      _protocolPreparation.accepted = Expando();
      return false;
    }
    return currentDeviceId == id && _enrolledLocationId != city;
  }

  /// Ends an attempt whose device could not be verified. A tunnel that is up
  /// and a protection already in place stay as they are.
  Future<void> _endUnverifiedAttempt(int? operationId) async {
    if (!_acceptConnectionOperation(operationId)) return;
    const message = AppController._deviceUnverifiedMessage;
    if (activeProtocol != null) {
      await _restoreNetworkStateAfterFailedDisconnect(
        activeProtocol,
        operationId: operationId,
      );
    } else {
      _transitionConnection(operationId, VpnStatus.error);
      if (_retainedProtectionProtocol != null) {
        await _restoreRetainedNetworkProtection(
          operationId: operationId,
          message: message,
        );
      }
    }
    if (!_acceptConnectionOperation(operationId)) return;
    errorMessage = _besidePartialProtection(message);
    _notifyProtocolChange();
  }

  /// The device this attempt obtained a configuration for is no longer the
  /// one of this computer: that configuration must not be used.
  void _failDeviceChanged(int? operationId) {
    if (!_transitionConnection(operationId, VpnStatus.error)) return;
    _recordNativeConnectionFailure(
      operationId,
      AppController._deviceChangedCode,
    );
    errorMessage = AppController._deviceChangedMessage;
  }

  /// While the city is in doubt, nothing is prepared: one list settles it,
  /// and its success calls the preparation again.
  Future<void> _readDeviceCity() => _deviceCityReading ??= _refreshDevices(
    background: true,
  ).whenComplete(() => _deviceCityReading = null);

  /// Attaching a key names no city: the configuration received is the one of
  /// the city the device is in at that moment.
  Future<bool> _deviceIsIn(
    Location target, {
    required String token,
    required String deviceId,
  }) async {
    final city = await _deviceCityNow(token: token, deviceId: deviceId);
    if (city?.id == target.id) return true;
    _doubtDeviceCity();
    return false;
  }

  /// Where the account says this device is at this moment.
  Future<Location?> _deviceCityNow({
    required String token,
    required String deviceId,
  }) async {
    _requireConfirmed(token);
    final device = (await _api.devices(
      token,
    )).devices.where((item) => item.deviceId == deviceId).firstOrNull;
    if (device == null) {
      _doubtDeviceCity();
      throw const ApiException(
        statusCode: HttpStatus.notFound,
        errorCode: 'not_found',
      );
    }
    return device.location;
  }

  /// Attachment never moves a device. A registration can, so announce the
  /// city before every POST, including a retry without IPv6.
  Future<({DeviceConfiguration answer, int doubts})?> _requestWireGuardProfile({
    required String token,
    required Location target,
    required String publicKey,
    required String? attachTo,
    required String? name,
    required bool dual,
    required bool Function() current,
  }) async {
    final families = dual ? dualStackIpFamilies : null;
    if (attachTo != null) {
      final answer = await _api.attachWireGuardProfile(
        token: token,
        deviceId: attachTo,
        publicKey: publicKey,
        ipFamilies: families,
      );
      return (answer: answer, doubts: 0);
    }
    return _placeDevice(
      target,
      () => _api.registerDevice(
        token: token,
        name: name!,
        publicKey: publicKey,
        locationId: target.id,
        ipFamilies: families,
      ),
      current: current,
    );
  }

  /// Sends [request], which lets the API place this device in [target]. The
  /// service is told first, so that it never brings back by itself a
  /// connection to the former city. Null, and nothing sent, once [current]
  /// no longer holds. The city is settled with `doubts` only by the caller
  /// that accepts the answer.
  Future<({T answer, int doubts})?> _placeDevice<T>(
    Location target,
    Future<T> Function() request, {
    required bool Function() current,
  }) async {
    if (!PlatformFeatures.isLinux) return (answer: await request(), doubts: 0);
    final known = _knownDeviceCityId;
    try {
      await _announceDeviceCity(target.id);
    } on PlatformException catch (error) {
      if (AppController._endedAttemptCodes.contains(error.code)) rethrow;
    } catch (_) {
      // An older service, or one that does not answer, changes nothing.
    }
    if (!current()) return null;
    // Until its answer is accepted, this request leaves the city uncertain.
    // An unknown city is not made more so.
    final moves = known != null && known != target.id;
    if (moves || _deviceCityDoubtful) _doubtDeviceCity();
    final doubts = _deviceCityDoubts;
    final prepared = _preparedChange;
    final change = prepared?.targetId == target.id ? prepared : null;
    change?.refused = false;
    Future<void> stays() async {
      if (known == null) return;
      if (moves) _settleDeviceCity(doubts);
      await _safe<void>(_announceDeviceCity(known));
    }

    bool? sent;
    try {
      final answer = await ApiClient.withDispatchReport(
        (value) => sent = value || (sent ?? false),
        request,
      );
      return (answer: answer, doubts: doubts);
    } catch (error) {
      if (sent == false) {
        // Nothing left this computer: the device is where it was. Without
        // Internet, the former city is no more reachable than the new one.
        await stays();
        if (change != null) {
          change.refused =
              await _classifyApiFailure(error) != ConnectivityState.offline;
        }
      } else if (error is! ApiException) {
        rethrow;
      } else if (error.errorCode == 'location_migration_pending') {
        // A move of this device is already running, and only its end says
        // where it leads.
        if (!moves) _doubtDeviceCity();
      } else if (_refusedPlacement(error)) {
        change?.refused = true;
        await stays();
      }
      rethrow;
    }
  }

  /// Gives back the AmneziaWG profile of this computer, which keeps its device
  /// in its city, once the tunnel is stopped. The next AmneziaWG connection
  /// attaches another one in [target]. [validate] runs right before the
  /// request, and throws once the change is no longer wanted.
  ///
  /// A device that had nothing else leaves the account with its profile:
  /// [currentDeviceId] is then null, and this computer can be registered again
  /// in [target]. Throws when the device stays where it is.
  Future<void> _releaseAmneziaWgProfile(
    String token,
    Location target, {
    required Future<void> Function() validate,
    required int? operationId,
  }) async {
    final prepared = _preparedChange;
    final change = prepared?.targetId == target.id ? prepared : null;
    await validate();
    final row = _currentDevice;
    final keepsDevice =
        row?.hasWireGuardProfile == true || row?.hasOpenVpnProfile == true;
    const unavailable = ApiException(
      statusCode: HttpStatus.serviceUnavailable,
      errorCode: 'service_unavailable',
    );
    // Reading the list of a device that left ends the change kept in memory.
    void noteDeparture() {
      if (currentDeviceId != null || change == null) return;
      _preparedChange = change
        ..deviceId = null
        ..released = true;
    }

    try {
      if (row?.hasWireGuardProfile == false && row?.hasOpenVpnProfile == true) {
        // The API only moves a device that has a WireGuard profile.
        await _attachWireGuardProfile(token, validate);
      }
      await _requestAmneziaWgRelease(token, validate);
      if (keepsDevice) {
        _releasedDevice = null;
        return;
      }
      _doubtDeviceCity();
      if (!_acceptConnectionOperation(operationId)) return;
      await refreshDevices();
      noteDeparture();
      if (_deviceCityDoubtful) throw unavailable;
    } catch (error) {
      if (!_acceptConnectionOperation(operationId)) rethrow;
      var failure = error;
      if (_releasedDevice?.confirmed == false) {
        // The answer was lost: the list tells what is left. Once it is read,
        // nothing says any more that the account is out of reach.
        await refreshDevices();
        noteDeparture();
        if (_releasedDevice == null) failure = unavailable;
      }
      change?.refused =
          await _classifyApiFailure(failure, operationId: operationId) !=
          ConnectivityState.offline;
      if (identical(failure, error)) rethrow;
      throw failure;
    }
  }

  Future<void> _attachWireGuardProfile(
    String token,
    Future<void> Function() validate,
  ) async {
    final deviceId = currentDeviceId!;
    final key = await _wireguard.getOrCreatePublicKey(
      accountId: profile!.userId,
    );
    await validate();
    await ApiClient.withDeviceMutationGuard(
      validate,
      () => _api.attachWireGuardProfile(
        token: token,
        deviceId: deviceId,
        publicKey: key,
      ),
    );
    await validate();
    _noteDeviceProfiles(wireGuard: true);
  }

  Future<void> _requestAmneziaWgRelease(
    String token,
    Future<void> Function() validate,
  ) async {
    final deviceId = currentDeviceId!;
    final userId = profile?.userId;
    final session = _sessionEpoch;
    // A list read meanwhile may already have shown that the device left.
    bool same() =>
        _isCurrentSession(session, userId) &&
        (currentDeviceId ?? deviceId) == deviceId;
    _releasingAmneziaWg = true;
    _releasedDevice = (id: deviceId, confirmed: false);
    bool? sent;
    try {
      try {
        await ApiClient.withDispatchReport(
          (value) => sent = value || (sent ?? false),
          () => ApiClient.withDeviceMutationGuard(
            validate,
            () => _api.revokeAmneziaWgProfile(token: token, deviceId: deviceId),
          ),
        );
      } on ApiException catch (error) {
        // The API itself no longer knows it.
        if (error.observedHttpStatus != HttpStatus.notFound ||
            error.errorCode != 'not_found') {
          rethrow;
        }
      }
      // A stop received meanwhile does not bring the profile back.
      if (!same()) return;
      _releasedDevice = (id: deviceId, confirmed: true);
      _invalidateDeviceSnapshots();
      await _forgetAmneziaWg();
    } catch (error) {
      if (sent == false ||
          (error is ApiException && _refusedPlacement(error))) {
        _releasedDevice = null;
      } else if (same()) {
        // The next connection reads the list again.
        _doubtDeviceCity();
      }
      rethrow;
    } finally {
      _releasingAmneziaWg = false;
    }
  }

  /// The list just read tells what became of the profile given back.
  Future<void> _settleAmneziaWgRelease() async {
    final released = _releasedDevice!;
    _releasedDevice = null;
    if (released.confirmed ||
        (currentDeviceId != null && currentDeviceId != released.id)) {
      return;
    }
    final row = devices
        .where((device) => device.deviceId == released.id)
        .firstOrNull;
    if (row == null || row.hasAmneziaWgProfile == false) {
      await _forgetAmneziaWg();
    }
  }

  /// The account no longer has the AmneziaWG profile of this computer: its
  /// activation and its key are of no use. The protection in place stays.
  Future<void> _forgetAmneziaWg() async {
    _amneziaWgBound = false;
    _noteDeviceProfiles(amneziaWg: false);
    await _clearAmneziaWgProfile();
    await _safe<void>(_store.clearAmneziaWgDeviceId());
    try {
      await _resetAmneziaWgIdentity();
    } catch (error) {
      // The API then refuses the former key, and the user can replace it.
      _traceControllerFailure('storage', 'amneziawg_cache', error);
    }
  }

  Future<void> _announceDeviceCity(String locationId) =>
      _wireguard.deviceMoved(locationId).timeout(const Duration(seconds: 5));

  /// Whether the server refused for good to place the device. A failure that
  /// may hide an accepted request (a gateway, a server error) does not count.
  static bool _refusedPlacement(ApiException error) {
    final status = error.observedHttpStatus;
    if (status == null || error.unreadableBody) return false;
    return (status >= HttpStatus.badRequest &&
            status < HttpStatus.internalServerError) ||
        (status == HttpStatus.serviceUnavailable &&
            const {
              'node_unavailable',
              'ipv6_unavailable',
              'server_full',
              'capacity_unavailable',
              'target_unavailable',
              'openvpn_signer_unavailable',
            }.contains(error.errorCode));
  }

  /// `fuzevpn login` can store the session of another account while a request
  /// runs. The device it created belongs to the former account: it must not
  /// become the one of this computer.
  Future<bool> _enrollmentSessionUnchanged(int? operationId) async {
    if (!_sharedDeviceBinding) return true;
    final epoch = _sessionEpoch;
    final verified = await _safe(_accessToken());
    if (_disposed || epoch != _sessionEpoch) return false;
    if (verified != null && verified == _profileSessionToken) return true;
    if (operationId != null && _acceptConnectionOperation(operationId)) {
      _transitionConnection(operationId, VpnStatus.error);
      errorMessage =
          'La liste de vos appareils ne peut pas être chargée pour le moment.';
    }
    return false;
  }

  /// After a refusal of the server that may mean that this device left the
  /// account: only a list read with success confirms it. The protection
  /// stays, and only the user adds this computer again.
  ///
  /// [keyRevoked]: the refusal concerned the key of this computer. With a
  /// readable list and no bound device, it says the same thing.
  Future<bool> _currentDeviceRemoved(
    int? operationId, {
    bool keyRevoked = false,
  }) async {
    if (!PlatformFeatures.isLinux || (currentDeviceId == null && !keyRevoked)) {
      return false;
    }
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId) ||
        !devicesReachable ||
        isLoadingDevices ||
        currentDeviceId != null) {
      return false;
    }
    if (!_deviceRemoved) {
      final kept = await _safe(_keepDeviceRemoval(null));
      if (!_acceptConnectionOperation(operationId)) return false;
      if (kept == false) {
        _failDeviceChanged(operationId);
        return true;
      }
    }
    _showDeviceRemoved(operationId);
    return true;
  }

  /// The device [stored] of this computer left the account: keeps that for
  /// every client, then clears the binding. False when another client has
  /// just bound a device, which this must not undo.
  Future<bool> _keepDeviceRemoval(String? stored) async {
    final account = profile!.userId;
    _deviceRemovedFrom = account;
    if (await _store.currentDeviceId() != stored) {
      _deviceRemovedFrom = null;
      return false;
    }
    var written = false;
    try {
      await _store.saveDeviceRemoved(account);
      written = true;
    } catch (error) {
      // An earlier service refuses this key: this window remembers it.
      _traceControllerFailure('storage', 'device_binding_storage', error);
    }
    if (await _store.compareAndSetCurrentDeviceId(stored, null)) return true;
    _deviceRemovedFrom = null;
    if (written) await _safe<void>(_store.clearDeviceRemoved());
    return false;
  }

  /// Whether this computer was removed from the account and the user has not
  /// asked for a connection since. Null when the store cannot tell.
  Future<bool?> _deviceRemovalKept() async {
    final account = profile?.userId;
    if (account != null && _deviceRemovedFrom == account) return true;
    try {
      return await _store.deviceRemoved() == account;
    } catch (error) {
      _traceControllerFailure('storage', 'device_binding_storage', error);
      return null;
    }
  }

  /// The API has confirmed the device of a connection the user asked for:
  /// this computer is no longer removed. After a failure, the next such
  /// connection tries again.
  Future<void> _endDeviceRemoval(int? operationId) async {
    final account = profile?.userId;
    if (!PlatformFeatures.isLinux ||
        account == null ||
        operationId == null ||
        operationId != _userOperation) {
      return;
    }
    try {
      if (await _store.deviceRemoved() == account) {
        await _store.clearDeviceRemoved();
      }
    } catch (error) {
      _traceControllerFailure('storage', 'device_binding_storage', error);
    }
  }

  bool _userAsked(int? operationId) =>
      !PlatformFeatures.isLinux ||
      (operationId != null && operationId == _userOperation);

  /// Whether this attempt may give this computer a device, read before its
  /// key is created. One that the user did not ask for never undoes a
  /// removal: it ends there, and also when the store cannot tell.
  Future<bool> _mayRegister(int? operationId) async {
    if (currentDeviceId != null || _userAsked(operationId)) return true;
    final removed = await _deviceRemovalKept();
    if (!_acceptConnectionOperation(operationId)) return false;
    if (removed == false) return true;
    if (removed == true) {
      _showDeviceRemoved(operationId);
    } else if (_transitionConnection(operationId, VpnStatus.error)) {
      errorMessage = _wireGuardPlatformErrorMessage('storage_error');
    }
    return false;
  }

  void _showDeviceRemoved(int? operationId) {
    _cancelAutomaticReconnect();
    _transitionConnection(operationId, VpnStatus.error);
    errorMessage = null;
    deviceEnrollmentIssue = _deviceRemovedIssue;
  }

  /// True as well for an account that never had this computer: the device that
  /// another account left bound here is absent from its list too.
  static const _deviceRemovedIssue = DeviceEnrollmentIssue(
    kind: DeviceEnrollmentIssueKind.deviceRemoved,
    title: 'Appareil non enregistré',
    message:
        'Cet ordinateur n’est pas enregistré dans votre compte. Cliquez sur Connecter pour l’ajouter.',
  );

  /// Says the same while nothing connects. The state of the VPN and any other
  /// notice stay as they are.
  void _noticeDeviceRemoved() {
    if (_disposed ||
        currentDeviceId != null ||
        _connectionCommand != null ||
        vpnStatus == VpnStatus.connected ||
        deviceEnrollmentIssue != null) {
      return;
    }
    deviceEnrollmentIssue = _deviceRemovedIssue;
    _notifyProtocolChange();
  }

  /// The API refused the key or the device of this computer to the background
  /// preparation. Only a list read with success confirms the removal, which is
  /// then kept: nothing registers this computer again by itself.
  Future<void> _confirmDeviceRemoval(bool Function() current) async {
    final binding = _binding;
    await _refreshDevices(background: true);
    if (!current() ||
        !devicesReachable ||
        isLoadingDevices ||
        currentDeviceId != null) {
      return;
    }
    if (!_deviceRemoved &&
        (binding != _binding ||
            await _safe(_keepDeviceRemoval(null)) != true ||
            !current())) {
      return;
    }
    _noticeDeviceRemoved();
  }

  /// The service answered that the device of this computer is no longer the
  /// one the command used. That is not a stop: nothing else is held back.
  Future<void> _endAfterDeviceChange(
    int operationId, {
    required bool userAsked,
  }) async {
    if (!_acceptConnectionOperation(operationId)) return;
    await refreshDevices();
    if (!_acceptConnectionOperation(operationId) ||
        vpnStatus == VpnStatus.connected) {
      return;
    }
    deviceEnrollmentIssue = null;
    if (userAsked) {
      errorMessage = AppController._deviceChangedMessage;
    } else if (errorMessage == AppController._deviceChangedMessage) {
      errorMessage = _retainedProtectionBlocksTraffic
          ? 'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.'
          : null;
    }
  }
}
