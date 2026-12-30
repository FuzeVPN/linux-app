// SPDX-License-Identifier: MPL-2.0

/// Orders user commands and Linux service announcements by receipt time.
/// A slow event handler may deliver an announcement much later.
final class ServiceEventTimeline {
  ServiceEventTimeline({required this._now, required this._elapsed});

  final DateTime Function() _now;
  final Duration Function() _elapsed;
  late final DateTime _origin = _now().subtract(_elapsed());
  DateTime? _lastTimestamp;
  DateTime? _lastConnectRequest;
  final List<_OwnDisconnect> _ownDisconnects = [];

  DateTime? get lastConnectRequest => _lastConnectRequest;

  /// One monotonic clock for the socket reader and user commands. Even events
  /// in the same clock tick retain their order across a wall-clock correction.
  DateTime timestamp() {
    final previous = _lastTimestamp;
    final now = _origin.add(_elapsed());
    return _lastTimestamp = previous != null && !now.isAfter(previous)
        ? previous.add(const Duration(microseconds: 1))
        : now;
  }

  void recordConnectRequest() => _lastConnectRequest = timestamp();

  void clearDisconnects() => _ownDisconnects.clear();

  bool _isCurrent(DateTime arrival) {
    final request = _lastConnectRequest;
    return request == null || !arrival.isBefore(request);
  }

  bool hasCurrentArrival(List<DateTime> arrivals) => arrivals.any(_isCurrent);

  /// The service may announce a disconnect before the command returns,
  /// including when the reply is lost.
  Future<void> sendDisconnect(Future<void> Function() disconnect) async {
    final now = timestamp();
    // Keep spans well past their grace period for late delivery.
    _ownDisconnects.removeWhere((span) {
      final ended = span.endedAt;
      return ended != null &&
          now.difference(ended) > const Duration(minutes: 10);
    });
    if (_ownDisconnects.length >= 32) _ownDisconnects.removeAt(0);
    final span = _OwnDisconnect(now);
    _ownDisconnects.add(span);
    try {
      await disconnect();
    } finally {
      span.endedAt = timestamp();
    }
  }

  /// Returns true if a legacy service announced a current stop from elsewhere.
  /// Consume every local echo, even in a batch that includes an external stop.
  bool consumeLegacyStops(List<DateTime> arrivals) {
    var externalStop = false;
    for (final arrival in arrivals) {
      if (_isCurrent(arrival) && !_consumeOwnDisconnect(arrival)) {
        externalStop = true;
      }
    }
    return externalStop;
  }

  bool _consumeOwnDisconnect(DateTime arrival) {
    final index = _ownDisconnects.indexWhere((span) {
      if (arrival.isBefore(span.sentAt)) return false;
      final ended = span.endedAt;
      return ended == null ||
          arrival.difference(ended) < const Duration(seconds: 5);
    });
    if (index < 0) return false;
    _ownDisconnects.removeAt(index);
    return true;
  }
}

class _OwnDisconnect {
  _OwnDisconnect(this.sentAt);

  final DateTime sentAt;
  DateTime? endedAt;
}
