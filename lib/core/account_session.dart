// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'api_client.dart';
import 'models.dart';
import 'secure_store.dart';
import 'session_renewal.dart';

/// Binds the displayed account to the credential confirmed by /me. The
/// renewal queue owns storage. This object decides which reads still belong
/// to that account when another client replaces the stored session.
final class AccountSession {
  AccountSession(this._sessions, this._store, this._api);

  final SessionRenewal _sessions;
  final SecureStore _store;
  final ApiClient _api;
  int _epoch = 0;
  int get epoch => _epoch;
  String? _token;
  String? get token => _token;
  Future<void>? _writing;
  bool get writing => _writing != null;
  ({String token, Future<String?> result})? _check;
  ({String token, Object error})? _failure;

  /// Invalidate outstanding checks immediately. A sign-out still needs the
  /// confirmed token until the conditional deletion actually succeeds.
  int advance() {
    bind(_token);
    return ++_epoch;
  }

  void bind(String? token) {
    _token = token;
    _failure = null;
    _check = null;
  }

  /// The CLI can even restore the original session during a lookup. The
  /// only other accepted change without /me is our own local renewal.
  bool acceptStored(String token) {
    final known = _token;
    if (known == null) return false;
    if (token == known) {
      if (_check?.token != token) _check = null;
      return true;
    }
    if (!_sessions.isSameSession(known, token)) return false;
    bind(token);
    return true;
  }

  Future<void> save(String token) async {
    final writing = _writing = _sessions.save(token);
    try {
      await writing;
    } finally {
      if (identical(_writing, writing)) _writing = null;
    }
  }

  Future<void> waitForWrite() async {
    try {
      await _writing;
    } catch (_) {
      // The sign-in reports its own failure. Local cleanup still has to run.
    }
  }

  /// Drain a concurrent sign-in before deleting its credential. On Linux
  /// the CLI may have replaced it while the VPN was stopping. The renewal
  /// queue checks the confirmed token and need not wait for remote logout.
  Future<bool> signOut({required bool linux}) async {
    if (writing) await waitForWrite();
    try {
      await _sessions.signOut(
        waitForServer: !linux,
        expectedToken: linux ? _token : null,
      );
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<void> clearStoredBinding(
    String? deviceId, {
    required bool shared,
  }) async {
    if (!shared) {
      await _store.clearCurrentDeviceId();
    } else if (deviceId != null) {
      await _store.compareAndSetCurrentDeviceId(deviceId, null);
    }
  }

  bool recognizes(String token) => _sessions.isSameSession(token, _token);

  /// A failed lookup can explain only the request that used that credential.
  Never reject(String token) {
    final failure = _failure;
    if (failure != null && failure.token == token) throw failure.error;
    throw const ApiException(
      statusCode: HttpStatus.conflict,
      errorCode: 'session_replaced',
    );
  }

  /// Share a lookup only for the same credential. A late reply cannot
  /// replace a newer account or release its pending check.
  Future<String?> verify(
    String token, {
    required String? Function(UserProfile) verified,
    required Future<void> Function() refused,
  }) {
    final pending = _check;
    if (pending != null && pending.token == token) return pending.result;
    // Reserve the check before invoking the API, including synchronous hooks.
    final completion = Completer<String?>();
    _check = (token: token, result: completion.future);
    bool current() => identical(_check?.result, completion.future);

    Future<String?> lookup() async {
      final UserProfile owner;
      try {
        owner = await _api.me(token);
      } catch (error) {
        if (!current()) return null;
        _failure = (token: token, error: error);
        if (error is! ApiException || !error.rejectsSession) return token;
        // A refusal only applies if the same credential is still stored.
        final stored = await _store.token().catchError((Object _) => null);
        if (!current()) return null;
        if (stored != token) return token;
        await refused();
        return null;
      }
      if (!current()) return null;
      _failure = null;
      return verified(owner);
    }

    completion.complete(
      lookup().whenComplete(() {
        if (current()) _check = null;
      }),
    );
    return completion.future;
  }
}
