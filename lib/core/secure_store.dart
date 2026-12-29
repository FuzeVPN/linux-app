// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';

import 'amneziawg_models.dart';
import 'daemon_channel.dart';
import 'diagnostic_log.dart';

import 'models.dart';
import 'platform_features.dart';
import 'split_tunnel.dart';
import 'wireguard_profile.dart';

export 'wireguard_profile.dart';

class SecuritySettings {
  const SecuritySettings({
    required this.killSwitch,
    required this.dnsProtection,
    required this.webRtcProtection,
    required this.automaticReconnect,
  });

  static const secureDefaults = SecuritySettings(
    killSwitch: true,
    dnsProtection: true,
    webRtcProtection: true,
    automaticReconnect: true,
  );

  final bool killSwitch;
  final bool dnsProtection;
  final bool webRtcProtection;
  final bool automaticReconnect;

  SecuritySettings copyWith({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? automaticReconnect,
  }) => SecuritySettings(
    killSwitch: killSwitch ?? this.killSwitch,
    dnsProtection: dnsProtection ?? this.dnsProtection,
    webRtcProtection: webRtcProtection ?? this.webRtcProtection,
    automaticReconnect: automaticReconnect ?? this.automaticReconnect,
  );

  String toStorageValue() =>
      'v3|${killSwitch ? 1 : 0}|${dnsProtection ? 1 : 0}|'
      '${webRtcProtection ? 1 : 0}|'
      '${automaticReconnect ? 1 : 0}';

  static SecuritySettings? tryParse(String? value) {
    final parts = value?.split('|');
    if (parts == null) return null;
    if (parts.length == 5 && parts.first == 'v3') {
      final values = parts.skip(1).map(_parseBoolean).toList();
      if (values.any((value) => value == null)) return null;
      return SecuritySettings(
        killSwitch: values[0]!,
        dnsProtection: values[1]!,
        webRtcProtection: values[2]!,
        automaticReconnect: values[3]!,
      );
    }
    if (parts.length == 6 && parts.first == 'v2') {
      final values = parts.skip(1).map(_parseBoolean).toList();
      if (values.any((value) => value == null)) return null;
      return SecuritySettings(
        killSwitch: values[0]!,
        dnsProtection: values[1]!,
        webRtcProtection: values[3]!,
        automaticReconnect: values[4]!,
      );
    }
    if (parts.length == 5 && parts.first == 'v1') {
      final values = parts.skip(1).map(_parseBoolean).toList();
      if (values.any((value) => value == null)) return null;
      return SecuritySettings(
        killSwitch: values[0]!,
        dnsProtection: values[1]!,
        webRtcProtection: true,
        automaticReconnect: values[3]!,
      );
    }
    return null;
  }

  static bool? _parseBoolean(String value) => switch (value) {
    '1' => true,
    '0' => false,
    _ => null,
  };
}

class SecureStore {
  static const _token = 'access_token';
  static const _renewableSession = 'renewable_session';
  static const _selectedLocation = 'selected_location';
  static const _themeMode = 'theme_mode';
  static const _vpnProtocol = 'vpn_protocol';
  static const _appLanguage = 'app_language';
  static const _killSwitch = 'kill_switch';
  static const _dnsProtection = 'dns_protection';
  static const _automaticReconnect = 'automatic_reconnect';
  static const _autoConnectOnLaunch = 'auto_connect_on_launch';
  static const _windowsNotifications = 'windows_notifications';
  static const _favoriteLocations = 'favorite_locations';
  static const _recentLocations = 'recent_locations';
  static const _securitySettings = 'security_settings';
  static const _splitTunnelSettings = 'split_tunnel_settings';
  static const _currentDeviceId = 'current_device_id';
  // An opaque hint for the retained AmneziaWG identity. The authenticated
  // device list has to confirm ownership and the active profile before use.
  static const _amneziaWgDeviceId = 'amneziawg_device_id';
  // The account whose device on this computer was removed. It outlives the
  // session: nothing registers this computer in that account again before the
  // user asks for a connection.
  static const _deviceRemoved = 'device_removed';
  static const _migrationId = 'location_migration_id';
  static const _migrationDeviceId = 'location_migration_device_id';
  static const _migrationTargetLocationId =
      'location_migration_target_location_id';
  static const _migrationUserId = 'location_migration_user_id';
  static const _migrationState = 'location_migration_state';
  // The OpenVPN renewal marker shares the migration record: both mark a
  // server operation to resume for a device after a restart, neither holds a
  // secret, and the native store only accepts its fixed key list.
  static const _openVpnRenewalDevice = 'openvpn_renewal_device';
  static const _openVpnRenewalCsr = 'openvpn_renewal_csr_sha256';
  static const _openVpnRenewalStored = 'openvpn_renewal_stored_csr_sha256';
  static const _openVpnEntries = [
    _openVpnRenewalDevice,
    _openVpnRenewalCsr,
    _openVpnRenewalStored,
  ];
  // One JSON record (StealthCacheRecord): stealth entries carry bearer
  // secrets, which the contract keeps with the WireGuard key.
  static const _stealthCache = 'stealth_cache';
  static const _maxStealthCacheBytes = 64 * 1024;
  static const _wireGuardProfile = 'wireguard_profile';
  static const _maxWireGuardProfileBytes = 16 * 1024;
  // One JSON record (AmneziaWgProfileRecord): the profile carries the
  // node's header protection key, which the contract keeps in protected
  // storage.
  static const _amneziaWgProfile = 'amneziawg_profile';
  static const _maxAmneziaWgProfileBytes = 16 * 1024;
  static const _channel = DaemonChannel('store');
  // Serializes the record's read-modify-write updates.
  Future<void> _migrationStateUpdates = Future.value();

  /// The renewable session's access token when one is stored, else the
  /// classic session token.
  Future<String?> token() async =>
      (await renewableSession())?.accessToken ?? await _read(_token);

  /// Stores a classic session, which replaces any renewable one: removed
  /// last, so that a write that fails leaves the former session.
  Future<void> saveToken(String value) async {
    await _write(_token, value);
    await _delete(_renewableSession);
  }

  Future<void> clearToken() async {
    await _delete(_renewableSession);
    await _delete(_token);
  }

  Future<RenewableSession?> renewableSession() async {
    final value = await _read(_renewableSession);
    return value == null ? null : RenewableSession.decode(value);
  }

  /// One atomic replacement of the record (fuzevpnd replaces the file
  /// atomically, like the Windows secure store).
  Future<void> saveRenewableSession(RenewableSession value) =>
      _write(_renewableSession, value.encode());

  /// Returns to the classic session, whose token stays stored.
  Future<void> clearRenewableSession() => _delete(_renewableSession);
  Future<String?> selectedLocation() => _read(_selectedLocation);
  Future<void> saveSelectedLocation(String value) =>
      _write(_selectedLocation, value);

  /// A completed remote move must never overwrite a later CLI selection. A
  /// null [value] removes the choice, which needs a non-null [expected].
  Future<bool> compareAndSetSelectedLocation(String? expected, String? value) =>
      _compareAndSet(_selectedLocation, expected, value);
  Future<String?> themeMode() => _read(_themeMode);
  Future<void> saveThemeMode(String value) => _write(_themeMode, value);
  Future<String?> vpnProtocol() => _read(_vpnProtocol);
  Future<void> saveVpnProtocol(String value) => _write(_vpnProtocol, value);
  Future<String?> appLanguage() => _read(_appLanguage);
  Future<void> saveAppLanguage(String value) => _write(_appLanguage, value);
  Future<String?> killSwitch() => _read(_killSwitch);
  Future<void> saveKillSwitch(bool value) =>
      _write(_killSwitch, value ? 'true' : 'false');
  Future<String?> dnsProtection() => _read(_dnsProtection);
  Future<void> saveDnsProtection(bool value) =>
      _write(_dnsProtection, value ? 'true' : 'false');
  Future<String?> automaticReconnect() => _read(_automaticReconnect);
  Future<void> saveAutomaticReconnect(bool value) =>
      _write(_automaticReconnect, value ? 'true' : 'false');
  Future<String?> autoConnectOnLaunch() => _read(_autoConnectOnLaunch);
  Future<void> saveAutoConnectOnLaunch(bool value) =>
      _write(_autoConnectOnLaunch, value ? 'true' : 'false');
  Future<String?> windowsNotifications() => _read(_windowsNotifications);
  Future<void> saveWindowsNotifications(bool value) =>
      _write(_windowsNotifications, value ? 'true' : 'false');
  Future<List<String>> favoriteLocationIds() async =>
      _decodeLocationIds(await _read(_favoriteLocations));
  Future<void> saveFavoriteLocationIds(Iterable<String> values) =>
      _write(_favoriteLocations, _encodeLocationIds(values));
  Future<List<String>> recentLocationIds() async =>
      _decodeLocationIds(await _read(_recentLocations));
  Future<void> saveRecentLocationIds(Iterable<String> values) =>
      _write(_recentLocations, _encodeLocationIds(values));
  Future<SecuritySettings> securitySettings() async {
    // A failed read is not an absent value: never overwrite an unreadable
    // record with legacy settings or a weaker default.
    final storedValue = await _read(_securitySettings);
    final stored = SecuritySettings.tryParse(storedValue);
    if (stored != null) {
      return storedValue!.startsWith('v3|')
          ? stored
          : _migrateSecuritySettings(storedValue, stored);
    }
    if (storedValue != null) {
      throw const FormatException('Préférences de sécurité illisibles.');
    }

    return _migrateSecuritySettings(null, await _legacySecuritySettings());
  }

  /// The remaining legacy preferences, migrated once. IPv6 protection is no
  /// longer a preference: it is mandatory in the native tunnel layer.
  /// WebRTC did not have a legacy key, so it receives the secure default.
  Future<SecuritySettings> _legacySecuritySettings() async {
    final legacyValues = await Future.wait([
      _readLegacySetting(killSwitch),
      _readLegacySetting(dnsProtection),
      _readLegacySetting(automaticReconnect),
    ]);
    return SecuritySettings(
      killSwitch: legacyValues[0] != 'false',
      dnsProtection: legacyValues[1] != 'false',
      webRtcProtection: true,
      automaticReconnect: legacyValues[2] != 'false',
    );
  }

  /// Returns the settings that stand. The record is shared with the
  /// `fuzevpn` command on Linux: what it wrote since [stored] was read wins.
  Future<SecuritySettings> _migrateSecuritySettings(
    String? stored,
    SecuritySettings value,
  ) async {
    try {
      if (!PlatformFeatures.isLinux) {
        await saveSecuritySettings(value);
      } else if (!await _compareAndSet(
        _securitySettings,
        stored,
        value.toStorageValue(),
      )) {
        return SecuritySettings.tryParse(await _read(_securitySettings)) ??
            value;
      }
    } catch (_) {
      // Reading remains possible even if the one-time migration cannot be
      // committed. The controller will still use the recovered values.
    }
    return value;
  }

  /// Linux: applies [change] to the record as it is now, so that what the
  /// `fuzevpn` command wrote meanwhile is kept. An unreadable record starts
  /// from all protections on and is repaired by this write; a store that
  /// does not answer refuses the change.
  Future<SecuritySettings> updateSecuritySettings(
    SecuritySettings Function(SecuritySettings saved) change,
  ) async {
    for (var attempt = 0; attempt < 4; attempt++) {
      final raw = await _read(_securitySettings);
      final next = change(
        raw == null
            ? await _legacySecuritySettings()
            : SecuritySettings.tryParse(raw) ?? SecuritySettings.secureDefaults,
      );
      if (await _compareAndSet(_securitySettings, raw, next.toStorageValue())) {
        return next;
      }
    }
    throw StateError('Concurrent security settings update');
  }

  Future<void> saveSecuritySettings(SecuritySettings value) =>
      _write(_securitySettings, value.toStorageValue());

  /// Absent means never configured: split tunneling stays off. A present
  /// but unreadable record is an error, never silently replaced.
  Future<SplitTunnelSettings> splitTunnelSettings() async {
    final stored = await _read(_splitTunnelSettings);
    if (stored == null) return SplitTunnelSettings.disabled;
    final parsed = SplitTunnelSettings.tryParse(
      stored,
      strict: PlatformFeatures.isLinux,
    );
    if (parsed == null) {
      throw const FormatException('Réglages du tunnel fractionné illisibles.');
    }
    return parsed;
  }

  /// Replay the edit if the CLI has updated the same record. Compare the
  /// original bytes, including how the other client encoded the JSON.
  Future<SplitTunnelSettings> updateSplitTunnelSettings(
    SplitTunnelSettings before,
    SplitTunnelSettings after,
  ) async {
    for (var attempt = 0; attempt < 4; attempt++) {
      final raw = await _read(_splitTunnelSettings);
      final current = raw == null
          ? SplitTunnelSettings.disabled
          : SplitTunnelSettings.tryParse(raw, strict: true);
      if (current == null) {
        throw const FormatException(
          'Réglages du tunnel fractionné illisibles.',
        );
      }
      final next = current.applyEdits(before: before, after: after);
      if (await _compareAndSet(
        _splitTunnelSettings,
        raw,
        next.toStorageValue(),
      )) {
        return next;
      }
    }
    throw StateError('Concurrent split-tunnel settings update');
  }

  Future<String?> _readLegacySetting(Future<String?> Function() reader) async {
    try {
      return await reader();
    } catch (_) {
      // Linux: a failed read must not become the value the migration writes.
      if (PlatformFeatures.isLinux) rethrow;
      return null;
    }
  }

  Future<String?> currentDeviceId() => _read(_currentDeviceId);
  Future<void> saveCurrentDeviceId(String value) =>
      _write(_currentDeviceId, value);
  Future<void> clearCurrentDeviceId() => _delete(_currentDeviceId);

  /// Never replace a newer CLI binding between reading it and committing a
  /// refresh, a registration or a removal. A null value means deletion.
  Future<bool> compareAndSetCurrentDeviceId(String? expected, String? value) =>
      _compareAndSet(_currentDeviceId, expected, value);

  Future<bool> _compareAndSet(
    String key,
    String? expected,
    String? value,
  ) async =>
      await _channel.invokeMethod<bool>('compareAndSet', {
        'key': key,
        'expected': expected,
        'value': value,
      }) ==
      true;

  Future<String?> amneziaWgDeviceId() => _read(_amneziaWgDeviceId);
  Future<void> saveAmneziaWgDeviceId(String value) =>
      _write(_amneziaWgDeviceId, value);
  Future<void> clearAmneziaWgDeviceId() => _delete(_amneziaWgDeviceId);

  Future<String?> deviceRemoved() => _read(_deviceRemoved);
  Future<void> saveDeviceRemoved(String userId) =>
      _write(_deviceRemoved, userId);
  Future<void> clearDeviceRemoved() => _delete(_deviceRemoved);

  Future<void> saveWireGuardProfile(String value) async {
    if (utf8.encode(value).length > _maxWireGuardProfileBytes) {
      throw const FormatException('Profil WireGuard trop volumineux.');
    }
    await _write(_wireGuardProfile, value);
  }

  Future<void> clearWireGuardProfile() => _delete(_wireGuardProfile);

  Future<WireGuardProfileRecord?> wireGuardProfile({
    required String userId,
    required String deviceId,
    required String locationId,
    required String publicKey,
  }) async {
    try {
      final value = await _read(_wireGuardProfile);
      if (value == null ||
          utf8.encode(value).length > _maxWireGuardProfileBytes) {
        return null;
      }
      return WireGuardProfileRecord.decode(
        value,
        userId: userId,
        deviceId: deviceId,
        locationId: locationId,
        publicKey: publicKey,
      );
    } catch (_) {
      // Older services do not expose this key. Regular enrollment remains
      // possible whenever the API answers.
      return null;
    }
  }

  /// The raw stealth cache record, or null. See [stealthCache].
  Future<String?> readStealthCache() => _read(_stealthCache);

  /// Replaces the stealth cache record (fuzevpnd refuses values over
  /// 64 KiB; checked here first, without repeating the value).
  Future<void> saveStealthCache(String value) async {
    if (utf8.encode(value).length > _maxStealthCacheBytes) {
      throw const FormatException('Cache du mode furtif trop volumineux.');
    }
    await _write(_stealthCache, value);
  }

  Future<void> clearStealthCache() => _delete(_stealthCache);

  /// The stealth cache of [deviceId] for [userId]. A record that cannot be
  /// read, or that belongs to another account or device, is an empty cache:
  /// it only spares API requests, and the API remains the source.
  Future<StealthCacheRecord?> stealthCache({
    required String userId,
    required String deviceId,
  }) async {
    final String? value;
    try {
      value = await readStealthCache();
    } catch (_) {
      return null;
    }
    return StealthCacheRecord.decode(value, userId: userId, deviceId: deviceId);
  }

  /// Replaces the AmneziaWG profile record.
  Future<void> saveAmneziaWgProfile(String value) async {
    if (utf8.encode(value).length > _maxAmneziaWgProfileBytes) {
      throw const FormatException('Profil AmneziaWG trop volumineux.');
    }
    await _write(_amneziaWgProfile, value);
  }

  Future<void> clearAmneziaWgProfile() => _delete(_amneziaWgProfile);

  /// The AmneziaWG profile of [deviceId] for [userId]: null when absent,
  /// unreadable, of another account or device, or no longer understood.
  Future<AmneziaWgProfileRecord?> amneziaWgProfile({
    required String userId,
    required String deviceId,
    required List<String> protocolVersions,
  }) async {
    final String? value;
    try {
      value = await _read(_amneziaWgProfile);
    } catch (error) {
      await DiagnosticLog.recordFailure(
        area: 'storage',
        event: 'failed',
        error: error,
        stage: 'amneziawg_cache',
      );
      return null;
    }
    return AmneziaWgProfileRecord.decode(
      value,
      userId: userId,
      deviceId: deviceId,
      protocolVersions: protocolVersions,
    );
  }

  Future<StoredLocationMigration?> locationMigration() async {
    final state = await _read(_migrationState);
    if (state != null) {
      final value = jsonDecode(state);
      if (value is! Map<String, dynamic> ||
          value['version'] != 1 ||
          !value.containsKey('migration')) {
        throw const FormatException(
          'Reprise de changement de serveur invalide.',
        );
      }
      final migration = value['migration'];
      if (migration == null) return null;
      if (migration is! Map<String, dynamic>) {
        throw const FormatException(
          'Reprise de changement de serveur invalide.',
        );
      }
      final fields = ['id', 'device', 'target', 'user'];
      if (fields.any(
        (key) =>
            migration[key] is! String || (migration[key] as String).isEmpty,
      )) {
        throw const FormatException(
          'Reprise de changement de serveur incomplète.',
        );
      }
      return StoredLocationMigration(
        migrationId: migration['id'] as String,
        deviceId: migration['device'] as String,
        targetLocationId: migration['target'] as String,
        userId: migration['user'] as String,
        selectionAtStart: migration['selection'] as String?,
        retryNotBefore: migration['retry_not_before'] == null
            ? null
            : DateTime.parse(migration['retry_not_before'] as String),
        retryDelay: switch (int.tryParse(migration['retry_delay'] ?? '')) {
          final seconds? => Duration(seconds: seconds),
          null => null,
        },
      );
    }
    final values = await Future.wait([
      _read(_migrationId),
      _read(_migrationDeviceId),
      _read(_migrationTargetLocationId),
      _read(_migrationUserId),
    ]);
    if (values.any((value) => value == null || value.isEmpty)) return null;
    return StoredLocationMigration(
      migrationId: values[0]!,
      deviceId: values[1]!,
      targetLocationId: values[2]!,
      userId: values[3]!,
    );
  }

  Future<void> saveLocationMigration(StoredLocationMigration value) =>
      _updateMigrationState((state) async {
        state['migration'] = _encodeMigration(value);
        return true;
      }, keepUnreadable: false);

  Future<void> clearLocationMigration() async {
    // Keep an atomic tombstone so incomplete legacy cleanup cannot resurrect
    // an older migration on the next launch.
    await _updateMigrationState((state) async {
      state['migration'] = null;
      return true;
    }, keepUnreadable: false);
    for (final key in [
      _migrationId,
      _migrationDeviceId,
      _migrationTargetLocationId,
      _migrationUserId,
    ]) {
      try {
        await _delete(key);
      } catch (_) {
        // The authoritative tombstone has already committed the deletion.
      }
    }
  }

  /// The device whose OpenVPN renewal was requested but whose renewed
  /// certificate has not connected yet. Only identifiers are stored.
  Future<String?> openVpnRenewalDeviceId() async {
    final value = await _openVpnRecord();
    final deviceId = value?[_openVpnRenewalDevice];
    return deviceId is String && deviceId.isNotEmpty ? deviceId : null;
  }

  /// The SHA-256 of the pending CSR that renewal was requested for, when the
  /// marker recorded it.
  Future<String?> openVpnRenewalCsrSha256() async {
    final value = await _openVpnRecord();
    final fingerprint = value?[_openVpnRenewalCsr];
    return value?[_openVpnRenewalDevice] is String && _isSha256(fingerprint)
        ? fingerprint as String
        : null;
  }

  /// Whether the server said that it stored that renewal, which revokes the
  /// certificate it replaces.
  Future<bool> openVpnRenewalStoredByServer() async {
    final value = await _openVpnRecord();
    final fingerprint = value?[_openVpnRenewalStored];
    return _isSha256(fingerprint) && fingerprint == value?[_openVpnRenewalCsr];
  }

  Future<void> markOpenVpnRenewalStoredByServer(String csrSha256) =>
      _updateMigrationState((state) async {
        if (state[_openVpnRenewalCsr] != csrSha256 ||
            state[_openVpnRenewalStored] == csrSha256) {
          return false;
        }
        state[_openVpnRenewalStored] = csrSha256;
        return true;
      }, keepUnreadable: true);

  Future<void> saveOpenVpnRenewalDeviceId(
    String deviceId, {
    String? csrSha256,
  }) => _updateMigrationState((state) async {
    if (state[_openVpnRenewalDevice] == deviceId &&
        state[_openVpnRenewalCsr] == csrSha256) {
      return false;
    }
    await _commitLegacyMigration(state);
    state[_openVpnRenewalDevice] = deviceId;
    if (csrSha256 == null) {
      state.remove(_openVpnRenewalCsr);
    } else {
      state[_openVpnRenewalCsr] = csrSha256;
    }
    return true;
  }, keepUnreadable: true);

  Future<void> clearOpenVpnRenewalDeviceId() =>
      _updateMigrationState((state) async {
        final device = state.remove(_openVpnRenewalDevice);
        final fingerprint = state.remove(_openVpnRenewalCsr);
        state.remove(_openVpnRenewalStored);
        return device != null || fingerprint != null;
      }, keepUnreadable: true);

  Future<Map<String, dynamic>?> _openVpnRecord() async {
    final state = await _read(_migrationState);
    if (state == null) return null;
    final value = jsonDecode(state);
    if (value is! Map<String, dynamic> || value['version'] != 1) {
      throw const FormatException('Reprise de changement de serveur invalide.');
    }
    return value;
  }

  static bool _isSha256(Object? value) =>
      value is String && RegExp(r'^[0-9a-f]{64}$').hasMatch(value);

  /// A first write of the record commits the legacy migration it would
  /// otherwise hide.
  Future<void> _commitLegacyMigration(Map<String, dynamic> state) async {
    if (state.containsKey('migration')) return;
    final legacy = await locationMigration();
    state['migration'] = legacy == null ? null : _encodeMigration(legacy);
  }

  /// Applies [update] to the record and writes it when [update] reports a
  /// change. With [keepUnreadable], an unreadable record is never replaced
  /// (a renewal marker never discards a migration); otherwise the migration
  /// replaces it, as it always did. Every entry this version knows is kept;
  /// entries an earlier version wrote and this one no longer reads are not
  /// written again.
  Future<void> _updateMigrationState(
    Future<bool> Function(Map<String, dynamic> state) update, {
    required bool keepUnreadable,
  }) {
    final result = _migrationStateUpdates.then((_) async {
      Map<String, dynamic> state;
      try {
        final stored = await _read(_migrationState);
        final value = stored == null ? null : jsonDecode(stored);
        if (stored != null &&
            (value is! Map<String, dynamic> || value['version'] != 1)) {
          throw const FormatException(
            'Reprise de changement de serveur invalide.',
          );
        }
        state = value == null ? {'version': 1} : value as Map<String, dynamic>;
      } catch (_) {
        if (keepUnreadable) rethrow;
        state = {'version': 1};
      }
      if (!await update(state)) return;
      await _write(
        _migrationState,
        jsonEncode({
          'version': 1,
          'migration': state['migration'],
          for (final key in _openVpnEntries)
            if (state[key] case final String value) key: value,
        }),
      );
    });
    _migrationStateUpdates = result.then<void>((_) {}, onError: (_) {});
    return result;
  }

  static Map<String, String> _encodeMigration(StoredLocationMigration value) =>
      {
        'id': value.migrationId,
        'device': value.deviceId,
        'target': value.targetLocationId,
        'user': value.userId,
        'selection': ?value.selectionAtStart,
        'retry_not_before': ?value.retryNotBefore?.toUtc().toIso8601String(),
        'retry_delay': ?value.retryDelay?.inSeconds.toString(),
      };

  static String _encodeLocationIds(Iterable<String> values) => values
      .where((value) => value.isNotEmpty && !value.contains('\n'))
      .toSet()
      .join('\n');
  static List<String> _decodeLocationIds(String? value) =>
      value
          ?.split('\n')
          .where((item) => item.isNotEmpty)
          .toSet()
          .toList(growable: false) ??
      const [];
  Future<String?> _read(String key) =>
      _channel.invokeMethod<String>('read', {'key': key});
  Future<void> _write(String key, String value) =>
      _channel.invokeMethod<void>('write', {'key': key, 'value': value});
  Future<void> _delete(String key) =>
      _channel.invokeMethod<void>('delete', {'key': key});
}
