// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'models.dart';

/// One local polling window for a server change. Pausing the window does
/// not cancel the remote operation or shorten an API Retry-After.
final class MigrationPolling {
  MigrationPolling({required this._now, required this._elapsed});

  static const _window = Duration(minutes: 2);
  final DateTime Function() _now;
  final Duration Function() _elapsed;
  Timer? _timer;
  Duration? _deadline;
  Duration? _retryAt;
  bool _paused = false;
  int _epoch = 0;

  int get epoch => _epoch;
  bool get paused => _paused;
  bool get scheduled => _timer?.isActive ?? false;
  bool get retryPending => _retryAt != null && _elapsed() < _retryAt!;

  /// Wall time crosses restarts. Once restored, only elapsed time counts.
  /// A clock set back must not extend the wait beyond the announced delay.
  void restart({StoredLocationMigration? marker}) {
    stopTimer();
    final now = _elapsed();
    _paused = false;
    _deadline = now + _window;
    if (marker == null) return;
    var remaining = marker.retryNotBefore?.difference(_now());
    final announced = marker.retryDelay;
    if (remaining != null && announced != null && remaining > announced) {
      remaining = announced;
    }
    _retryAt = remaining != null && remaining > Duration.zero
        ? now + remaining
        : null;
  }

  StoredLocationMigration deferRetry(
    StoredLocationMigration marker,
    Duration wait,
  ) {
    _retryAt = _elapsed() + wait;
    return marker.withRetryNotBefore(_now().add(wait), wait);
  }

  /// False when the next allowed request would exceed the polling window.
  bool schedule(int seconds, void Function() poll) {
    stopTimer();
    final now = _elapsed();
    final deadline = _deadline ??= now + _window;
    final requested = Duration(seconds: seconds < 1 ? 1 : seconds);
    final remaining = (_retryAt ?? now) - now;
    final wait = remaining > requested ? remaining : requested;
    if (now + wait > deadline) return false;
    final epoch = _epoch;
    _timer = Timer(wait, () {
      if (epoch == _epoch) poll();
    });
    return true;
  }

  /// A manual poll and a scheduled one consume the same retry deadline.
  void beginPoll() {
    stopTimer();
    _retryAt = null;
  }

  /// Wake the refresh button at the deadline without issuing another GET.
  void pause(void Function() onRetryAvailable) {
    stopTimer();
    _paused = true;
    final until = _retryAt;
    if (until == null) return;
    final remaining = until - _elapsed();
    if (remaining > Duration.zero) {
      _timer = Timer(remaining, onRetryAvailable);
    }
  }

  void stopTimer() {
    _timer?.cancel();
    _timer = null;
  }

  /// Invalidate in-flight replies. A failed sign-out can still resume the
  /// same move, so only discard its deadlines when the move itself is cleared.
  void cancel({bool clear = false}) {
    _epoch++;
    stopTimer();
    if (!clear) return;
    _paused = false;
    _deadline = null;
    _retryAt = null;
  }
}
