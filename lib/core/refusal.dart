// SPDX-License-Identifier: MPL-2.0
import 'dart:io' show HttpStatus;

import 'api_client.dart';
import 'models.dart';

/// Time that only goes forward, whatever happens to the clock of this
/// computer.
Duration Function() monotonicClock() {
  final stopwatch = Stopwatch()..start();
  return () => stopwatch.elapsed;
}

/// The end of a wait the server or this application announced.
///
/// It is over as soon as one of two measures says so: the time elapsed,
/// which a clock set back never lengthens, or the date, which goes on while
/// the computer sleeps.
class RetryDeadline {
  RetryDeadline(Duration wait, {required this._now, required this._elapsed})
    : _date = _now().add(wait),
      _instant = _elapsed() + wait;

  final DateTime Function() _now;
  final Duration Function() _elapsed;
  final DateTime _date;
  final Duration _instant;

  Duration get remaining {
    final byDate = _date.difference(_now());
    final byTime = _instant - _elapsed();
    final left = byDate < byTime ? byDate : byTime;
    return left.isNegative ? Duration.zero : left;
  }

  bool get passed => remaining == Duration.zero;

  /// The whole seconds to announce.
  int get seconds =>
      (remaining.inMicroseconds / Duration.microsecondsPerSecond).ceil();
}

/// The two keys of this computer the server knows.
enum DeviceKey { wireGuard, amneziaWg }

/// What was refused, by its scope: the protocol whose request it answers,
/// the server it is about if it is about one, and how long it holds.
///
/// The account is not kept here: every refusal is forgotten with it.
class Refusal {
  const Refusal({
    required this.code,
    this.status,
    this.observedStatus,
    this.step,
    this.locationId,
    this.deadline,
  });

  Refusal.of(ApiException error, {this.step, String? locationId, this.deadline})
    : code = error.errorCode,
      status = error.statusCode,
      observedStatus = error.observedHttpStatus,
      locationId = namesServer(error) ? locationId : null;

  /// Refusals of one server: another one may accept the same request.
  static const _serverCodes = {
    'node_unavailable',
    'server_full',
    'capacity_unavailable',
    'ipv6_unavailable',
  };

  static bool namesServer(ApiException error) =>
      _serverCodes.contains(error.errorCode);

  final String code;
  final int? status;
  final int? observedStatus;

  /// Never [VpnProtocolPreference.automatic]: the step of the chain whose
  /// request was refused.
  final VpnProtocolPreference? step;

  /// Null when the refusal holds for every server.
  final String? locationId;
  final RetryDeadline? deadline;

  /// The key the request carried. Stealth carries WireGuard.
  DeviceKey? get key => switch (step) {
    VpnProtocolPreference.wireGuard ||
    VpnProtocolPreference.stealth => DeviceKey.wireGuard,
    VpnProtocolPreference.amneziaWg => DeviceKey.amneziaWg,
    _ => null,
  };

  /// Too many requests for now: what was received earlier stays valid.
  bool get isLimit => status == HttpStatus.tooManyRequests;

  /// The server failed while it handled the request, which it may have
  /// carried out before. Out of room, it registered nothing.
  bool get mayHaveActed =>
      (status ?? HttpStatus.internalServerError) >=
          HttpStatus.internalServerError &&
      code != 'capacity_unavailable' &&
      code != 'ipv6_unavailable';

  /// The same answer again, with the time left to wait.
  ApiException get answer => ApiException(
    statusCode: status ?? 0,
    observedHttpStatus: observedStatus,
    errorCode: code,
    retryAfterSeconds: deadline?.seconds,
  );
}
