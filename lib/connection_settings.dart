// SPDX-License-Identifier: MPL-2.0
part of 'app_controller.dart';

/// The options the Linux service holds for the connection in progress. They
/// may differ from the saved settings, which apply to the next connection:
/// only a disconnection gives up an option in force.
class _OptionsInForce {
  const _OptionsInForce({
    required this.killSwitch,
    required this.dnsProtection,
    required this.webRtcProtection,
    required this.splitTunnelMode,
  });

  /// From `system.status.protection`. The three flags read false while the
  /// firewall table is not `enforced`, which gives none of them up.
  factory _OptionsInForce.fromStatus(Map<Object?, Object?> protection) {
    bool held(String flag) =>
        protection[flag] != false || protection['enforced'] == false;
    return _OptionsInForce(
      killSwitch: held('killSwitch'),
      dnsProtection: held('dnsProtection'),
      webRtcProtection: held('webRtcProtection'),
      splitTunnelMode: switch (protection['splitTunnel']) {
        final String mode => mode,
        _ => 'off',
      },
    );
  }

  final bool killSwitch;
  final bool dnsProtection;
  final bool webRtcProtection;
  final String splitTunnelMode;
}

/// What this window knows of the two saved records and of the options of the
/// connection in progress.
class _ConnectionSettings {
  /// Each record was read at least once by this window: a later failure
  /// keeps these values instead of the default ones.
  bool securityRead = false;
  bool splitTunnelRead = false;

  /// The store did not answer the last read: unlike an unreadable record, the
  /// saved values may still come.
  bool securityOutOfReach = false;
  bool splitTunnelOutOfReach = false;
  bool get outOfReach => securityOutOfReach || splitTunnelOutOfReach;

  /// Why the last read of a record failed, null after a successful one.
  String? securityReadError;
  String? splitTunnelReadError;

  _OptionsInForce? inForce;

  /// The split tunnel in force, ranges included: the service reports its mode
  /// only. Null when this window did not see it chosen.
  SplitTunnelSettings? splitTunnelInForce;

  void released() {
    inForce = null;
    splitTunnelInForce = null;
  }
}

extension _SavedConnectionSettings on AppController {
  /// The bridges talk to the real service, which holds the options.
  bool get _serviceHoldsOptions =>
      PlatformFeatures.isLinux && _sharedTunnelService;

  /// The kill switch of this connection stops all the traffic, not only the
  /// DNS and the listed addresses as an inclusion does.
  bool get _killSwitchBlocksEverything {
    if (!_serviceHoldsOptions) return killSwitchEnabled;
    final held = _connectionSettings.inForce;
    return (held?.killSwitch ?? killSwitchEnabled) &&
        (held?.splitTunnelMode ?? splitTunnel.effectiveMode) != 'include';
  }

  /// What the running service holds. Null from a service without this status.
  Future<({_OptionsInForce? inForce, bool reconnecting, bool keepsOptions})?>
  _readServiceOptions() async {
    final Map<Object?, Object?>? status;
    try {
      status = await AppController._systemService
          .invokeMapMethod<Object?, Object?>('status');
    } on PlatformException catch (error) {
      if (error.code == 'not_implemented') return null;
      rethrow;
    }
    if (status == null) return null;
    final protection = status['protection'];
    if (protection != null && protection is! Map) {
      throw const FormatException('État de protection réseau invalide.');
    }
    return (
      inForce: protection is Map
          ? _OptionsInForce.fromStatus(protection)
          : null,
      reconnecting: status['reconnecting'] == true,
      // The service that reports `preparing` also adds what is in force to
      // the options it receives.
      keepsOptions: status.containsKey('preparing'),
    );
  }

  /// Gives the bridges the options of this attempt, the same ones for its
  /// preparation and its connection. False when nothing has to be prepared:
  /// no protection in force, no attempt of the service to stop, and the kill
  /// switch saved off.
  Future<bool> _chooseConnectionOptions() async {
    final service = await _readServiceOptions();
    final held = service?.inForce;
    var security = _securitySettings;
    var split = splitTunnel;
    if (held == null) {
      _connectionSettings.splitTunnelInForce = split;
    } else if (service!.keepsOptions) {
      if (!split.isActive || held.splitTunnelMode == 'off') {
        _connectionSettings.splitTunnelInForce = SplitTunnelSettings.disabled;
      }
    } else {
      // An older service replaces its options by those it receives.
      security = security.copyWith(
        killSwitch: security.killSwitch || held.killSwitch,
        dnsProtection: security.dnsProtection || held.dnsProtection,
        webRtcProtection: security.webRtcProtection || held.webRtcProtection,
      );
      split = held.splitTunnelMode == 'off'
          ? SplitTunnelSettings.disabled
          : _connectionSettings.splitTunnelInForce ?? split;
      _connectionSettings.splitTunnelInForce = split;
    }
    _connectionSettings.inForce = _OptionsInForce(
      killSwitch: security.killSwitch || (held?.killSwitch ?? false),
      dnsProtection: security.dnsProtection || (held?.dnsProtection ?? false),
      webRtcProtection:
          security.webRtcProtection || (held?.webRtcProtection ?? false),
      splitTunnelMode: !split.isActive || held?.splitTunnelMode == 'off'
          ? 'off'
          : held?.splitTunnelMode ?? split.effectiveMode,
    );
    _sendNetworkProtection(security, split);
    return service == null ||
        held != null ||
        service.reconnecting ||
        security.killSwitch;
  }

  void _sendNetworkProtection(
    SecuritySettings security,
    SplitTunnelSettings split,
  ) {
    _wireguard.configureNetworkProtection(
      killSwitch: security.killSwitch,
      dnsProtection: security.dnsProtection,
      webRtcProtection: security.webRtcProtection,
    );
    _openVpn.configureNetworkProtection(
      killSwitch: security.killSwitch,
      dnsProtection: security.dnsProtection,
      webRtcProtection: security.webRtcProtection,
    );
    _wireguard.configureSplitTunnel(split);
    _openVpn.configureSplitTunnel(split);
  }

  /// Reads both records again, after the changes this window is writing: the
  /// `fuzevpn` command shares them, and a tunnel already up keeps its own
  /// options.
  Future<void> _reloadSavedSettings() {
    final reload = _securitySettingsWriteQueue.then((_) async {
      if (_disposed) return;
      await _loadSecuritySettings();
      if (_disposed) return;
      await _loadSplitTunnelSettings();
      if (_disposed) return;
      _configureNativeNetworkProtection();
      // Also ends the attempt this reading precedes, if there is one.
      if (!automaticReconnectEnabled) _cancelAutomaticReconnect();
    });
    _securitySettingsWriteQueue = reload;
    return reload;
  }

  /// Nothing is in force any more once an attempt ends without a tunnel nor a
  /// protection: what it chose must not be taken for the options of the next
  /// connection, which `fuzevpn` may open with others.
  void _forgetUnusedOptions() {
    if (activeProtocol == null &&
        _retainedProtectionProtocol == null &&
        VpnProtocol.values.every(
          (protocol) => _nativeProtectionPresence[protocol] == false,
        )) {
      _connectionSettings.released();
    }
  }

  /// Remembers what is in force before the saved settings are compared to it.
  Future<void> _observeOptionsInForce() async {
    if (!_serviceHoldsOptions) return;
    final saved = splitTunnel;
    final service = await _safe(_readServiceOptions());
    if (_disposed || service == null) return;
    _noteOptionsInForce(service.inForce, saved);
  }

  /// [saved]: the split tunnel record known when [held] was read.
  void _noteOptionsInForce(_OptionsInForce? held, SplitTunnelSettings saved) {
    if (held == null) {
      _connectionSettings.released();
      return;
    }
    _connectionSettings.inForce = held;
    // The connection was made elsewhere, or before this window opened: the
    // record read until now is the one it was made with.
    if (_connectionSettings.splitTunnelRead &&
        saved.effectiveMode == held.splitTunnelMode) {
      _connectionSettings.splitTunnelInForce ??= saved;
    }
  }

  bool _storeDidNotAnswer(Object error) =>
      error is PlatformException && error.code.startsWith('broker_');

  Future<void> _loadSecuritySettings() async {
    final clock = Stopwatch()..start();
    _traceControllerPhase('startup', 'preferences_security', 'begin');
    try {
      final saved = await _store.securitySettings();
      if (_disposed) return;
      _applySecuritySettings(saved);
      _connectionSettings
        ..securityRead = true
        ..securityOutOfReach = false
        ..securityReadError = null;
      securitySettingsError = null;
      _traceControllerPhase(
        'startup',
        'preferences_security',
        'completed',
        durationMs: clock.elapsedMilliseconds,
      );
    } catch (error) {
      if (_disposed) return;
      _traceControllerFailure(
        'startup',
        'preferences_security',
        error,
        durationMs: clock.elapsedMilliseconds,
      );
      _connectionSettings.securityOutOfReach = _storeDidNotAnswer(error);
      final known = _connectionSettings.securityRead;
      if (!known) {
        _applySecuritySettings(SecuritySettings.secureDefaults);
        _traceControllerPhase(
          'startup',
          'preferences_security',
          'fallback',
          code: 'secure_defaults',
        );
      }
      securitySettingsError = _connectionSettings.securityReadError =
          (error is PlatformException
              ? AppController._linuxServiceMessage(error.code)
              : null) ??
          (known
              ? 'Les réglages de sécurité enregistrés sont illisibles. Les derniers réglages lus restent utilisés.'
              : 'Les réglages de sécurité enregistrés sont illisibles. Les protections par défaut restent activées.');
    }
  }

  /// Split tunneling fails safe: an unreadable record leaves it off, so every
  /// destination keeps using the VPN, unless this window read it before.
  Future<void> _loadSplitTunnelSettings() async {
    try {
      final saved = await _store.splitTunnelSettings();
      if (_disposed) return;
      splitTunnel = saved;
      _connectionSettings
        ..splitTunnelRead = true
        ..splitTunnelOutOfReach = false
        ..splitTunnelReadError = null;
      splitTunnelSettingsError = null;
    } catch (error) {
      if (_disposed) return;
      _connectionSettings.splitTunnelOutOfReach = _storeDidNotAnswer(error);
      final known = _connectionSettings.splitTunnelRead;
      if (!known) splitTunnel = SplitTunnelSettings.disabled;
      if (error is! FormatException && !PlatformFeatures.isLinux) return;
      splitTunnelSettingsError = _connectionSettings.splitTunnelReadError =
          (error is PlatformException
              ? AppController._linuxServiceMessage(error.code)
              : null) ??
          (known
              ? 'Les réglages du tunnel fractionné enregistrés sont illisibles. Les derniers réglages lus restent utilisés.'
              : 'Les réglages du tunnel fractionné enregistrés sont illisibles. Il reste désactivé.');
    }
  }
}
