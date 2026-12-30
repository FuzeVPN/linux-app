// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import '../brand_config.dart';
import 'browser_auth.dart';
import 'diagnostic_log.dart';
import 'models.dart';

enum BrowserSignInStatus {
  idle,
  openingBrowser,
  waitingForBrowser,
  completingSignIn,
}

/// One browser authorization. Keep it alive while the account accepts the
/// session so that cancellation during that work still belongs to this run.
/// Always call [dispose] in the caller's finally block.
class BrowserSignIn {
  BrowserSignIn({
    required this._auth,
    required this._launch,
    required this._exchange,
    required this._showWindow,
    required this._onStatus,
  });

  final BrowserAuth _auth;
  final Future<bool> Function(Uri) _launch;
  final Future<AuthSession> Function({
    required String code,
    required Uri redirectUri,
    required String codeVerifier,
  })
  _exchange;
  final Future<void> Function() _showWindow;
  final void Function(BrowserSignInStatus) _onStatus;

  final _cancellation = Completer<void>();
  final _clock = Stopwatch();
  BrowserAuthAttempt? _attempt;
  Uri? _authorizationUri;
  BrowserSignInStatus _status = BrowserSignInStatus.idle;
  String _stage = 'browser_auth_listener';

  bool get canceled => _cancellation.isCompleted;
  String get stage => _stage;

  Future<AuthSession> authenticate(BrowserAuthPageTexts pageTexts) async {
    if (canceled) throw BrowserAuthException.canceled;
    if (_status != BrowserSignInStatus.idle) {
      throw StateError('Browser authorization already started.');
    }
    _clock.start();
    _publish(BrowserSignInStatus.openingBrowser);
    _begin('browser_auth_listener');
    _auth.pageTexts = pageTexts;
    final attempt = await _beforeDeadline(_listen());
    _trace('completed');

    final url = attempt.authorizationUri(
      BrandConfig.portalWindowsConnect,
      BrandConfig.desktopClientId,
    );
    _authorizationUri = url;
    _begin('browser_auth_open');
    if (!await _beforeDeadline(_open(url))) {
      throw BrowserAuthException.launchFailed;
    }
    _trace('completed');

    _publish(BrowserSignInStatus.waitingForBrowser);
    _begin('browser_auth_callback');
    final code = await _beforeDeadline(attempt.callback);
    _authorizationUri = null;
    _trace('completed');

    _publish(BrowserSignInStatus.completingSignIn);
    _begin('browser_auth_exchange');
    // A one-use code cannot be retried after a lost response.
    final session = await _beforeDeadline(
      _exchange(
        code: code,
        redirectUri: attempt.redirectUri,
        codeVerifier: attempt.codeVerifier,
      ),
    );
    _trace('completed');
    // The deadline ends with the exchange. Restoring the window and saving
    // the accepted session can continue past it.
    await _browserWork(_showWindow());
    return session;
  }

  Future<BrowserAuthAttempt> _listen() async {
    final attempt = await _auth.start();
    // Binding may finish after cancellation or expiry. Own the listener
    // before checking the deadline so either path can close it.
    if (canceled) {
      await attempt.dispose();
      throw BrowserAuthException.canceled;
    }
    _attempt = attempt;
    return attempt;
  }

  Future<T> _browserWork<T>(Future<T> work) => Future.any([
    work,
    _cancellation.future.then<T>((_) => throw BrowserAuthException.canceled),
  ]);

  Future<T> _beforeDeadline<T>(Future<T> work) async {
    final remaining = _auth.timeout - _clock.elapsed;
    final value = await _browserWork(work).timeout(
      remaining > Duration.zero ? remaining : Duration.zero,
      onTimeout: () => throw BrowserAuthException.timeout,
    );
    if (canceled) throw BrowserAuthException.canceled;
    if (_clock.elapsed >= _auth.timeout) throw BrowserAuthException.timeout;
    return value;
  }

  Future<bool> _open(Uri url) async {
    try {
      return await _launch(url).timeout(const Duration(seconds: 10));
    } on BrowserAuthException {
      rethrow;
    } catch (_) {
      // Platform messages can contain the complete authorization URL.
      throw BrowserAuthException.launchFailed;
    }
  }

  bool get _waiting =>
      !canceled && _status == BrowserSignInStatus.waitingForBrowser;

  /// Report the launch result only while this same callback is still pending.
  Future<bool> reopen(void Function(bool opened) onResult) async {
    final url = _authorizationUri;
    if (url == null || !_waiting) return false;
    bool opened;
    try {
      opened = await _browserWork(_open(url));
    } catch (_) {
      opened = false;
    }
    if (!_waiting) return false;
    onResult(opened);
    return opened;
  }

  /// Returns true only for the cancellation that invalidates the session.
  bool cancel() {
    if (canceled) return false;
    _cancellation.complete();
    _authorizationUri = null;
    unawaited(_attempt?.cancel());
    return true;
  }

  Future<void> dispose() async {
    if (!canceled) _cancellation.complete();
    _authorizationUri = null;
    final attempt = _attempt;
    _attempt = null;
    if (attempt != null) await attempt.dispose();
    _publish(BrowserSignInStatus.idle);
  }

  void _publish(BrowserSignInStatus status) {
    _status = status;
    _onStatus(status);
  }

  void _begin(String stage) {
    // A status listener can synchronously cancel the operation.
    if (canceled) throw BrowserAuthException.canceled;
    _stage = stage;
    _trace('begin');
  }

  void _trace(String event) {
    unawaited(
      DiagnosticLog.record(area: 'account', stage: _stage, event: event),
    );
  }
}
