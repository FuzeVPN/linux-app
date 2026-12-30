// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'models.dart';
import 'service_status.dart';
import 'transport_policy.dart';

enum RecoveryStep { reconcile, observe, takeOver, act }

/// Retry timing for one interruption. The caller decides whether a tunnel
/// may be resumed and takes the service snapshot before arming the timer.
final class ReconnectSchedule {
  ReconnectSchedule({required this.linux, required this._elapsed});

  final bool linux;
  final Duration Function() _elapsed;
  static const _delays = [3, 6, 12, 24, 48];
  static const _restartLimit = 5;
  static const observationInterval = Duration(seconds: 5);
  static const _serviceHeadStart = Duration(minutes: 1);
  Duration? _serviceTriesSince;
  Duration? _silentSince;
  Duration? _networkTestedAt;

  void forgetSilence() => _silentSince = null;

  void missedEvents() {
    _serviceTriesSince = null;
    cancelTimer();
  }

  /// Both observations of an attempt use this decision. Never replay over a
  /// replacement tunnel, even when the window still shows a live connection.
  RecoveryStep stepFor(
    TunnelInPlace service, {
    required bool tunnelUp,
    required bool migrating,
  }) {
    if (service.ownedByAnotherUser ||
        (service.connected &&
            service.protocol != null &&
            service.protocol != _protocol)) {
      return RecoveryStep.reconcile;
    }
    if (tunnelUp) {
      return service.preparing ? RecoveryStep.observe : RecoveryStep.act;
    }
    if (!service.reconnecting) _serviceTriesSince = null;
    final silent =
        service.reason == 'serverSilent' || service.reason == 'replaced';
    if (!silent) forgetSilence();
    if (migrating) return RecoveryStep.observe;
    if (!service.announces) return RecoveryStep.act;
    if (service.preparing) return RecoveryStep.observe;
    if (service.reconnecting) {
      final since = _serviceTriesSince ??= _elapsed();
      return _elapsed() - since < _serviceHeadStart
          ? RecoveryStep.observe
          : RecoveryStep.takeOver;
    }
    if (service.reason == 'connecting' || service.reason == 'interfaceLost') {
      return RecoveryStep.observe;
    }
    if (silent) {
      final since = _silentSince ??= _elapsed();
      if (_elapsed() - since < observationInterval) return RecoveryStep.observe;
    }
    return RecoveryStep.act;
  }

  /// A takeover needs fresh evidence. Limit probes to one per minute.
  bool beginNetworkTest() {
    final now = _elapsed();
    final tested = _networkTestedAt;
    if (tested != null && now - tested < _serviceHeadStart) return false;
    _networkTestedAt = now;
    return true;
  }

  Timer? _timer;
  Duration _ignoreUntil = Duration.zero;
  int _attempts = 0;
  int _restarts = 0;
  VpnProtocol? _protocol;
  WireGuardTransport _transport = WireGuardTransport.direct;

  VpnProtocol? get protocol => _protocol;
  WireGuardTransport get transport => _transport;
  bool get scheduled => _timer != null;
  bool get ignoringEvents => _elapsed() < _ignoreUntil;
  bool get initialAttemptsExhausted => _attempts >= _delays.length;
  bool get canSchedule =>
      !scheduled && _protocol != null && (linux || !initialAttemptsExhausted);

  /// The Linux cycle continues indefinitely. Only its fifth scheduled
  /// failure represents the outage. A terminal failure is always reported.
  bool get deferDiagnostic =>
      scheduled &&
      (!initialAttemptsExhausted || (linux && _attempts > _delays.length));

  void remember(VpnProtocol protocol, WireGuardTransport transport) {
    _protocol = protocol;
    _transport = protocol == VpnProtocol.wireGuard
        ? transport
        : WireGuardTransport.direct;
  }

  void forgetIntent() {
    _protocol = null;
    _transport = WireGuardTransport.direct;
  }

  void ignoreEventsFor(Duration duration) {
    final candidate = _elapsed() + duration;
    if (candidate > _ignoreUntil) _ignoreUntil = candidate;
  }

  void acceptEvents() => _ignoreUntil = _elapsed();

  void schedule(void Function() run, {Duration? delay}) {
    if (!canSchedule) return;
    final wait =
        delay ??
        (initialAttemptsExhausted
            ? const Duration(minutes: 5)
            : Duration(seconds: _delays[_attempts]));
    _timer = Timer(wait, () {
      _timer = null;
      run();
    });
  }

  /// Missed announcements require a fresh observation. They do not prove
  /// that the user stopped the VPN.
  void cancelTimer() {
    _timer?.cancel();
    _timer = null;
  }

  void countAttempt() => _attempts++;
  void resetAttempts() => _attempts = 0;
  void resetRestartLimit() => _restarts = 0;

  /// A failed adapter may generate its own network hints. Once the budget is
  /// spent, leave the current timer alone. A system resume starts anew.
  Duration? restartForEvent({required bool resumed}) {
    if (resumed) {
      resetRestartLimit();
    } else {
      if (_restarts >= _restartLimit) return null;
      _restarts++;
    }
    cancelTimer();
    resetAttempts();
    return Duration(seconds: resumed ? 2 : 3);
  }

  void lost(VpnProtocol protocol, WireGuardTransport transport) {
    remember(protocol, transport);
    resetAttempts();
    resetRestartLimit();
    acceptEvents();
  }

  void cancel() {
    cancelTimer();
    forgetIntent();
    resetAttempts();
    resetRestartLimit();
  }
}
